"""KITSUNE analysis worker (acceptance criteria 15-19).

Per cycle and per tenant with queued work:
  * analyse only when the tenant's status is "active_analysis" (inside a window, not
    paused, provider healthy). Breaks and pauses leave the queue untouched, and
    deterministic detection never waits for this worker (criterion 16);
  * claim a small batch (FOR UPDATE SKIP LOCKED, so several workers can't take the same item);
  * for each item: open a run, let the provider work through the ToolBox, validate its
    output, store the run, write the audit record, mark the item.

Everything happens in the tenant's database context, so RLS applies throughout
(criterion 15).
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import set_db_context
from app.ids import new_id, utcnow
from app.kitsune.anthropic_provider import ProviderError
from app.kitsune.output import validate_finding
from app.kitsune.providers import PROMPT_TEMPLATE_VERSION, Provider
from app.kitsune.queue import PRIORITY
from app.kitsune.schedule import KitsuneState, ProviderHealth, compute_state, parse_windows
from app.kitsune.tools import ToolBox
from app.models import KitsuneRun, KitsuneSchedule

log = logging.getLogger("ehs.kitsune.worker")

BATCH_SIZE = 10
MAX_ATTEMPTS = 3
CLAIM_TIMEOUT = timedelta(minutes=15)


@dataclass
class CycleStats:
    tenants_with_work: int = 0
    tenants_analysed: int = 0
    limited: int = 0  # tenants that hit the daily run limit this cycle
    runs: dict[str, int] = field(default_factory=dict)


def _tenant_state(session: Session, tenant_id: str, now: datetime, provider: Provider | None) -> KitsuneState:
    sch = session.get(KitsuneSchedule, tenant_id)
    windows = parse_windows(sch.windows) if sch else []
    tz = sch.timezone if sch else "Europe/Sarajevo"
    health = ProviderHealth.OK if provider is not None else ProviderHealth.DOWN
    return compute_state(now, windows, tz, bool(sch and sch.paused), health)


def _skip_unwanted(session: Session, tenant_id: str, now: datetime) -> int:
    """Mark pending items the cost controls exclude (below the minimum severity, or older than
    the max age) as skipped, so they are never analysed and don't count as waiting."""
    s = get_settings()
    res = session.execute(text(
        "UPDATE kitsune_queue SET state = 'skipped' WHERE tenant_id = :t AND state = 'pending' "
        "AND (priority > :maxp OR enqueued_at < :oldest)"),
        {"t": tenant_id, "maxp": PRIORITY[s.kitsune_min_severity],
         "oldest": now - timedelta(hours=s.kitsune_max_age_hours)})
    return res.rowcount or 0


def _runs_left_today(session: Session, tenant_id: str, now: datetime, provider: Provider) -> int:
    """The daily limit caps spending, so it applies to paid providers and counts only their runs.

    Mock runs cost nothing: they neither use up the limit nor are held back by it, so switching
    from the mock to Claude doesn't leave Claude waiting for the mock's runs to age out."""
    if provider.name == "mock":
        return BATCH_SIZE
    limit = get_settings().kitsune_daily_run_limit
    done = session.scalar(text(
        "SELECT count(*) FROM kitsune_runs WHERE tenant_id = :t AND started_at > :since "
        "AND model_provider <> 'mock'"),
        {"t": tenant_id, "since": now - timedelta(hours=24)}) or 0
    return max(limit - done, 0)


def _claim(session: Session, tenant_id: str, now: datetime, limit: int = BATCH_SIZE) -> list[tuple[str, str, int]]:
    # Return items abandoned by a crashed worker to the queue first.
    session.execute(text(
        "UPDATE kitsune_queue SET state = 'pending', claimed_at = NULL "
        "WHERE tenant_id = :t AND state = 'in_progress' AND claimed_at < :cutoff"),
        {"t": tenant_id, "cutoff": now - CLAIM_TIMEOUT})
    _skip_unwanted(session, tenant_id, now)
    rows = session.execute(text(
        "SELECT id, event_id, attempts FROM kitsune_queue WHERE tenant_id = :t AND state = 'pending' "
        "ORDER BY priority, enqueued_at LIMIT :n FOR UPDATE SKIP LOCKED"),
        {"t": tenant_id, "n": min(limit, BATCH_SIZE)}).all()
    if rows:
        session.execute(text(
            "UPDATE kitsune_queue SET state = 'in_progress', claimed_at = :now, attempts = attempts + 1 "
            "WHERE tenant_id = :t AND id = ANY(:ids)"),
            {"t": tenant_id, "now": now, "ids": [r.id for r in rows]})
    return [(r.id, r.event_id, r.attempts + 1) for r in rows]


def _finish_item(session: Session, tenant_id: str, item_id: str, ok: bool, attempts: int) -> str:
    state = "done" if ok else ("dead_letter" if attempts >= MAX_ATTEMPTS else "pending")
    session.execute(text(
        "UPDATE kitsune_queue SET state = :s, claimed_at = NULL WHERE tenant_id = :t AND id = :id"),
        {"s": state, "t": tenant_id, "id": item_id})
    return state


def analyse_item(session: Session, tenant_id: str, item_id: str, event_id: str, attempts: int,
                 provider: Provider, now: datetime) -> str:
    """One run for one queued event. Returns the run status."""
    actor = f"{provider.name}:{provider.model_id}"
    template = getattr(provider, "prompt_template_version", PROMPT_TEMPLATE_VERSION)
    run = KitsuneRun(id=new_id(), tenant_id=tenant_id, queue_item_id=item_id, status="running",
                     model_provider=provider.name, model_id=provider.model_id,
                     prompt_template_version=template, input_refs=[event_id], tool_calls=[])
    session.add(run)
    session.flush()
    tools = ToolBox(session, tenant_id, run.id, actor, now=now)
    tools.see([event_id])

    errors: list[str] = []
    finding = None
    try:
        with session.begin_nested():  # a provider/tool failure must not take the run record with it
            raw = provider.analyze(event_id, tools)
        finding, errors = validate_finding(raw, tools.seen_event_ids)
        status = "succeeded" if finding else "rejected_output"
    except Exception as exc:  # provider failure: record it, retry later
        # Class name and our own short reason only: provider messages are never stored.
        reason = exc.reason if isinstance(exc, ProviderError) else None
        log.warning("KITSUNE run %s failed: %s %s", run.id, exc.__class__.__name__, reason or "")
        errors = [f"provider error: {exc.__class__.__name__}" + (f" ({reason})" if reason else "")]
        status = "failed"

    tools.write_audit()
    run.status = status
    run.tool_calls = tools.calls
    run.output = finding.model_dump() if finding else {"errors": errors}
    run.finished_at = utcnow()
    item_state = _finish_item(session, tenant_id, item_id, status == "succeeded", attempts)
    audit.record(
        session, tenant_id=tenant_id, actor_type="kitsune", actor_id=actor, action="kitsune.run",
        outcome="success" if status == "succeeded" else "failure",
        target_type="security_event", target_id=event_id,
        details={"run_id": run.id, "status": status, "tool_calls": len(tools.calls),
                 "refused_tool_calls": sum(c["outcome"] == "refused" for c in tools.calls),
                 "errors": errors[:5], "queue_state": item_state,
                 "prompt_template_version": template,
                 "usage": getattr(provider, "last_usage", None)},
    )
    session.flush()
    return status


def run_cycle(session: Session, provider: Provider | None, now: datetime | None = None,
              commit: bool = True) -> CycleStats:
    """One pass over all tenants with queued work. Commits per item when commit=True."""
    now = now or utcnow()
    stats = CycleStats()
    set_db_context(session)
    tenants = [r[0] for r in session.execute(text("SELECT tenant_id FROM ehs_kitsune_tenants_with_work(:before)"),
                                             {"before": now - CLAIM_TIMEOUT})]
    stats.tenants_with_work = len(tenants)
    for tenant_id in tenants:
        set_db_context(session, tenant_id=tenant_id)
        if provider is None or _tenant_state(session, tenant_id, now, provider) is not KitsuneState.ACTIVE:
            continue
        left = _runs_left_today(session, tenant_id, now, provider)
        if left <= 0:
            _skip_unwanted(session, tenant_id, now)
            if commit:
                session.commit()
            log.warning("KITSUNE daily run limit reached for tenant %s; queue waits", tenant_id)
            stats.limited += 1
            continue
        stats.tenants_analysed += 1
        claimed = _claim(session, tenant_id, now, limit=left)
        if commit:
            session.commit()
        for item_id, event_id, attempts in claimed:
            set_db_context(session, tenant_id=tenant_id)
            status = analyse_item(session, tenant_id, item_id, event_id, attempts, provider, now)
            stats.runs[status] = stats.runs.get(status, 0) + 1
            if commit:
                session.commit()
    set_db_context(session)
    return stats
