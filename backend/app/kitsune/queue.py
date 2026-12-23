"""Putting events in front of KITSUNE, with the cost controls applied at the door.

* Events below the minimum severity are not queued at all.
* Per-incident grouping: within the group window, only the first event per asset and rule
  is queued. A burst (700 renamed files, a password-guessing run) becomes one analysis, and
  the model still sees the other events through `recent_events_for_asset`.

Detection and alerting never depend on this: every event is stored either way.
Callers must already be in the tenant's database context.
"""
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import KitsuneQueueItem

PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def group_key(asset_id: str | None, rule_id: str | None) -> str:
    return f"{asset_id or '-'}:{rule_id or '-'}"[:120]


def enqueue(session: Session, tenant_id: str, event_id: str, severity: str, *, asset_id: str | None,
            rule_id: str | None, min_severity: str | None = None, window_minutes: int | None = None) -> bool:
    """Queue one stored event for KITSUNE. Returns False when the cost controls skip it."""
    s = get_settings()
    min_severity = min_severity or s.kitsune_min_severity
    window = s.kitsune_group_window_minutes if window_minutes is None else window_minutes
    if PRIORITY[severity] > PRIORITY[min_severity]:
        return False
    key = group_key(asset_id, rule_id)
    if window > 0 and session.execute(text(
            "SELECT 1 FROM kitsune_queue WHERE tenant_id = :t AND group_key = :g "
            "AND enqueued_at > now() - make_interval(mins => cast(:w AS integer)) LIMIT 1"),
            {"t": tenant_id, "g": key, "w": window}).first():
        return False
    session.add(KitsuneQueueItem(tenant_id=tenant_id, event_id=event_id, priority=PRIORITY[severity],
                                 group_key=key))
    return True
