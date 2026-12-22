"""The only things KITSUNE can do: a fixed list of read-only lookups, bound to one
tenant (acceptance criteria 15 and 18).

* Every tool reads; none writes, deletes, sends or executes anything.
* Every query runs in the tenant's database context (RLS) *and* filters on the tenant
  explicitly, so an id from another tenant simply isn't found.
* A call to anything not on the list is refused. Every call, allowed or refused, is
  recorded on the run and in the audit log (the worker writes the audit records with
  write_audit() after the provider finishes, so they survive a provider crash).
* Each run has a call budget.
"""
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.ids import utcnow
from app.models import Agent, Asset, SecurityEvent

MAX_CALLS_PER_RUN = 12


class ToolRefused(Exception):
    """The tool isn't allowed, the arguments are invalid, or the budget is spent."""


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EventArgs(_Args):
    event_id: str = Field(min_length=26, max_length=26)


class AssetArgs(_Args):
    asset_id: str = Field(min_length=26, max_length=26)


class AssetEventsArgs(_Args):
    asset_id: str = Field(min_length=26, max_length=26)
    hours: int = Field(default=24, ge=1, le=72)
    limit: int = Field(default=25, ge=1, le=50)


class IpEventsArgs(_Args):
    ip: IPvAnyAddress
    hours: int = Field(default=24, ge=1, le=72)
    limit: int = Field(default=25, ge=1, le=50)


def _event_dict(e: SecurityEvent) -> dict[str, Any]:
    # Normalised metadata only. Raw source records are never handed to the model.
    return {
        "event_id": e.event_id, "asset_id": e.asset_id, "site_id": e.site_id, "source_type": e.source_type,
        "event_time": e.event_time.isoformat(), "category": e.category, "severity": e.severity,
        "rule_id": e.rule_id, "title": e.title,
        "src_ip": str(e.src_ip) if e.src_ip else None, "dst_ip": str(e.dst_ip) if e.dst_ip else None,
    }


class ToolBox:
    def __init__(self, session: Session, tenant_id: str, run_id: str, actor_id: str, now: datetime | None = None):
        self._s = session
        self.tenant_id = tenant_id
        self.run_id = run_id
        self.actor_id = actor_id
        self.now = now or utcnow()
        self.calls: list[dict[str, Any]] = []
        self.seen_event_ids: set[str] = set()
        self._tools: dict[str, tuple[type[_Args], Callable[[Any], Any]]] = {
            "get_event": (EventArgs, self._get_event),
            "get_asset": (AssetArgs, self._get_asset),
            "recent_events_for_asset": (AssetEventsArgs, self._recent_for_asset),
            "recent_events_by_source_ip": (IpEventsArgs, self._recent_by_ip),
        }

    @property
    def allowed(self) -> list[str]:
        return sorted(self._tools)

    def see(self, event_ids: list[str]) -> None:
        """Events given to the run as input count as seen."""
        self.seen_event_ids.update(event_ids)

    def call(self, name: str, /, **args: Any) -> Any:  # positional-only: a model argument called "name" can't clash
        entry: dict[str, Any] = {"n": len(self.calls) + 1, "tool": name, "args": _safe_args(args)}
        try:
            if len(self.calls) >= MAX_CALLS_PER_RUN:
                raise ToolRefused(f"call budget of {MAX_CALLS_PER_RUN} spent")
            if name not in self._tools:
                raise ToolRefused(f"'{name}' is not an allowed tool")
            schema, fn = self._tools[name]
            try:
                parsed = schema.model_validate(args)
            except ValidationError as exc:
                raise ToolRefused(f"invalid arguments for {name}: {exc.errors()[0]['msg']}") from None
        except ToolRefused as exc:
            entry.update(outcome="refused", reason=str(exc))
            self._record(entry)
            raise
        result = fn(parsed)
        refs = _event_refs(result)
        self.seen_event_ids.update(refs)
        entry.update(outcome="ok", result_event_ids=refs[:50], found=result is not None)
        self._record(entry)
        return result

    def _record(self, entry: dict[str, Any]) -> None:
        self.calls.append(entry)

    def write_audit(self) -> None:
        for entry in self.calls:
            audit.record(
                self._s, tenant_id=self.tenant_id, actor_type="kitsune", actor_id=self.actor_id,
                action="kitsune.tool_call", outcome="success" if entry["outcome"] == "ok" else "denied",
                target_type="kitsune_run", target_id=self.run_id, reason=entry.get("reason"),
                details={"tool": entry["tool"], "args": entry["args"], "n": entry["n"]},
            )

    # ---------------------------------------------------------------- tools (read-only)

    def _get_event(self, a: EventArgs) -> dict | None:
        e = self._s.scalar(select(SecurityEvent).where(
            SecurityEvent.tenant_id == self.tenant_id, SecurityEvent.event_id == a.event_id))
        return _event_dict(e) if e else None

    def _get_asset(self, a: AssetArgs) -> dict | None:
        x = self._s.scalar(select(Asset).where(Asset.tenant_id == self.tenant_id, Asset.id == a.asset_id))
        if x is None:
            return None
        agent = self._s.scalar(select(Agent.status).where(
            Agent.tenant_id == self.tenant_id, Agent.asset_id == x.id, Agent.status != "revoked"
        ).order_by(Agent.enrolled_at.desc()).limit(1))
        return {"asset_id": x.id, "hostname": x.hostname, "asset_type": x.asset_type, "os_name": x.os_name,
                "os_version": x.os_version, "criticality": x.criticality, "agent_status": agent}

    def _recent_for_asset(self, a: AssetEventsArgs) -> list[dict]:
        since = self.now - timedelta(hours=a.hours)
        rows = self._s.scalars(select(SecurityEvent).where(
            SecurityEvent.tenant_id == self.tenant_id, SecurityEvent.asset_id == a.asset_id,
            SecurityEvent.event_time >= since).order_by(SecurityEvent.event_time.desc()).limit(a.limit))
        return [_event_dict(e) for e in rows]

    def _recent_by_ip(self, a: IpEventsArgs) -> list[dict]:
        since = self.now - timedelta(hours=a.hours)
        ip = str(a.ip)
        rows = self._s.scalars(select(SecurityEvent).where(
            SecurityEvent.tenant_id == self.tenant_id, SecurityEvent.event_time >= since,
            (SecurityEvent.src_ip == ip) | (SecurityEvent.dst_ip == ip),
        ).order_by(SecurityEvent.event_time.desc()).limit(a.limit))
        return [_event_dict(e) for e in rows]


def _safe_args(args: dict[str, Any]) -> dict[str, Any]:
    """Arguments as recorded: short scalars only, so a confused model can't stuff the audit log."""
    out: dict[str, Any] = {}
    for k, v in list(args.items())[:8]:
        out[str(k)[:40]] = v if isinstance(v, (int, float, bool)) or v is None else str(v)[:100]
    return out


def _event_refs(result: Any) -> list[str]:
    if isinstance(result, dict) and "event_id" in result:
        return [result["event_id"]]
    if isinstance(result, list):
        return [r["event_id"] for r in result if isinstance(r, dict) and "event_id" in r]
    return []
