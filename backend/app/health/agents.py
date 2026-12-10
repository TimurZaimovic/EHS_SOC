"""Agent health: turn Wazuh keep-alives into agent status and platform events
(acceptance criterion 6, "agent outages generate alerts").

Each cycle:
  1. read every agent's last keep-alive from the Wazuh manager API;
  2. store it (agents.last_seen_at, assets.last_seen);
  3. compare each agent's last keep-alive with the offline threshold and, on a change,
     update the agent's status and write a platform event and an audit record in the
     owning tenant's context.

If the Wazuh manager can't be reached, the cycle stops after step 1 and changes nothing:
an unreachable manager must not mark every agent offline at once.
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app import audit
from app.db import set_db_context
from app.ids import new_id, utcnow
from app.integrations.wazuh.client import AgentKeepalive, WazuhAgentStatusSource, WazuhError
from app.models import Agent, SecurityEvent

log = logging.getLogger("ehs.health.agents")

ACTOR = "agent-health"

# Severity of "agent stopped reporting", by how important the asset is.
OFFLINE_SEVERITY = {"critical": "high", "high": "high", "normal": "medium", "low": "low"}


@dataclass(frozen=True)
class AgentRow:
    agent_id: str
    tenant_id: str
    site_id: str
    asset_id: str
    status: str
    last_seen_at: datetime | None
    enrolled_at: datetime
    criticality: str


@dataclass(frozen=True)
class Change:
    kind: str  # "offline" | "never_connected" | "recovered" | "first_contact"
    new_status: str


def evaluate(a: AgentRow, now: datetime, offline_after: timedelta, never_connected_after: timedelta) -> Change | None:
    """Pure decision: what, if anything, changed for this agent."""
    if a.status == "revoked":
        return None
    if a.last_seen_at is None:
        if a.status == "enrolled" and now - a.enrolled_at > never_connected_after:
            return Change("never_connected", "disconnected")
        return None
    silent = now - a.last_seen_at > offline_after
    if silent and a.status in ("active", "enrolled"):
        return Change("offline", "disconnected")
    if not silent and a.status == "disconnected":
        return Change("recovered", "active")
    if not silent and a.status == "enrolled":
        return Change("first_contact", "active")
    return None


def _duration(d: timedelta) -> str:
    minutes = int(d.total_seconds() // 60)
    if minutes < 90:
        return f"{minutes} min"
    hours = minutes / 60
    return f"{hours:.0f} h" if hours < 48 else f"{hours / 24:.0f} days"


@dataclass
class HealthStats:
    manager_reachable: bool = True
    heartbeats: int = 0
    checked: int = 0
    changes: dict[str, int] = field(default_factory=dict)


def _event(a: AgentRow, change: Change, instance: str, now: datetime, offline_after: timedelta) -> dict | None:
    seen = a.last_seen_at.isoformat() if a.last_seen_at else "never"
    if change.kind == "offline":
        sev = OFFLINE_SEVERITY.get(a.criticality, "medium")
        title = f"Monitoring agent stopped reporting (no contact for over {_duration(offline_after)})"
        rule = "ehs-agent-offline"
        key = f"platform:agent-offline:{a.agent_id}:{seen}"
    elif change.kind == "never_connected":
        sev = OFFLINE_SEVERITY.get(a.criticality, "medium")
        title = "Monitoring agent was enrolled but has never connected"
        rule = "ehs-agent-never-connected"
        key = f"platform:agent-never-connected:{a.agent_id}"
    elif change.kind == "recovered":
        sev = "low"
        title = "Monitoring agent is reporting again"
        rule = "ehs-agent-recovered"
        key = f"platform:agent-recovered:{a.agent_id}:{seen}"
    else:
        return None  # first contact after enrolment: status only, no event
    return dict(
        event_id=new_id(), tenant_id=a.tenant_id, site_id=a.site_id, asset_id=a.asset_id,
        source_type="platform", source_id=instance, event_time=now, category="platform",
        severity=sev, original_severity=None, rule_id=rule, title=title,
        raw_reference=f"ehs-platform://agent-health/{a.agent_id}", dedup_key=key, schema_version="1.0",
    )


def run_once(
    session: Session,
    source: WazuhAgentStatusSource,
    *,
    offline_after: timedelta,
    never_connected_after: timedelta,
    now: datetime | None = None,
) -> HealthStats:
    stats = HealthStats()
    instance = source.instance_name
    try:
        keepalives: list[AgentKeepalive] = source.list_agent_keepalives()
    except WazuhError as exc:
        stats.manager_reachable = False
        log.error("Wazuh manager %s unreachable, agent status left unchanged: %s", instance, exc)
        return stats

    set_db_context(session)  # no tenant: heartbeats go through the SECURITY DEFINER function
    for k in keepalives:
        if k.last_keepalive is None:
            continue
        session.execute(
            text("SELECT ehs_record_agent_heartbeat(:i, :a, :t, :v)"),
            {"i": instance, "a": k.engine_agent_id, "t": k.last_keepalive, "v": k.version},
        )
        stats.heartbeats += 1

    now = now or utcnow()
    rows = [AgentRow(**r._mapping) for r in session.execute(
        text("SELECT * FROM ehs_agents_for_health_check(:i)"), {"i": instance})]
    stats.checked = len(rows)

    for a in rows:
        change = evaluate(a, now, offline_after, never_connected_after)
        if change is None:
            continue
        set_db_context(session, tenant_id=a.tenant_id)
        session.query(Agent).filter(Agent.tenant_id == a.tenant_id, Agent.id == a.agent_id).update(
            {Agent.status: change.new_status}, synchronize_session=False)
        ev = _event(a, change, instance, now, offline_after)
        event_id = None
        if ev:
            res = session.execute(
                pg_insert(SecurityEvent.__table__).values(**ev)
                .on_conflict_do_nothing(index_elements=["tenant_id", "dedup_key"])
                .returning(SecurityEvent.__table__.c.event_id))
            row = res.first()
            event_id = row[0] if row else None
        audit.record(
            session, tenant_id=a.tenant_id, actor_type="system", actor_id=ACTOR,
            action="agent.status_change", target_type="agent", target_id=a.agent_id,
            details={"from": a.status, "to": change.new_status, "reason": change.kind,
                     "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
                     "event_id": event_id},
        )
        stats.changes[change.kind] = stats.changes.get(change.kind, 0) + 1
        set_db_context(session)
    return stats
