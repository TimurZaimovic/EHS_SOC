"""Wazuh alert ingestion worker.

Flow per alert: validate -> normalize -> resolve owner (server-side: the syslog source for
syslog the manager received, else the agent) ->
set tenant context -> insert (idempotent on dedup_key) -> enqueue for KITSUNE.
Unmapped alerts go to ingest_quarantine, never to a tenant.
"""
import json
import logging
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db import set_db_context
from app.ids import new_id, utcnow
from app.integrations.wazuh.client import WazuhAlertSource
from app.integrations.wazuh.normalize import InvalidAlert, normalize_wazuh_hit
from app.models import KitsuneQueueItem, SecurityEvent

log = logging.getLogger("ehs.ingest.wazuh")

MAX_FUTURE_SKEW = timedelta(minutes=10)
PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class IngestStats:
    stored: int = 0
    duplicates: int = 0
    quarantined: int = 0
    invalid: int = 0
    errors: list[str] = field(default_factory=list)


def ingest_hits(session: Session, hits: list[dict], instance: str) -> IngestStats:
    stats = IngestStats()
    now = utcnow()
    for hit in hits:
        try:
            n = normalize_wazuh_hit(hit, instance)
        except InvalidAlert as exc:
            stats.invalid += 1
            stats.errors.append(str(exc))
            continue

        set_db_context(session)  # no tenant while resolving
        owner = None
        if n.syslog_source_ip:  # syslog via the manager: the sending device decides
            owner = session.execute(
                text("SELECT source_id, tenant_id, site_id, asset_id"
                     " FROM ehs_resolve_syslog_source(:i, cast(:ip as inet))"),
                {"i": instance, "ip": n.syslog_source_ip},
            ).first()
        if owner is None and n.engine_agent_id:
            owner = session.execute(
                text("SELECT agent_id, tenant_id, site_id, asset_id FROM ehs_resolve_agent(:i, :a)"),
                {"i": instance, "a": n.engine_agent_id},
            ).first()
        if owner is None or n.event_time > now + MAX_FUTURE_SKEW:
            reason = "unknown_agent" if owner is None else "timestamp_in_future"
            session.execute(
                text("INSERT INTO ingest_quarantine (id, engine_instance, engine_agent_id, rule_id,"
                     " raw_reference, reason) VALUES (:id, :i, :a, :r, :ref, :reason)"),
                {"id": new_id(), "i": instance, "a": n.engine_agent_id, "r": n.rule_id,
                 "ref": n.raw_reference, "reason": reason},
            )
            stats.quarantined += 1
            continue

        set_db_context(session, tenant_id=owner.tenant_id)
        event_id = new_id()
        res = session.execute(
            pg_insert(SecurityEvent.__table__)
            .values(
                event_id=event_id, tenant_id=owner.tenant_id, site_id=owner.site_id,
                asset_id=owner.asset_id, source_type="wazuh", source_id=instance,
                event_time=n.event_time, category=n.category, severity=n.severity,
                original_severity=n.original_severity, src_ip=n.src_ip, dst_ip=n.dst_ip,
                rule_id=n.rule_id, title=n.title, raw_reference=n.raw_reference,
                dedup_key=n.dedup_key, schema_version=n.schema_version,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "dedup_key"])
            .returning(SecurityEvent.__table__.c.event_id)
        )
        if res.first() is None:  # duplicate (rowcount is unreliable for ON CONFLICT DO NOTHING)
            stats.duplicates += 1
            continue
        session.add(KitsuneQueueItem(tenant_id=owner.tenant_id, event_id=event_id,
                                     priority=PRIORITY[n.severity]))
        session.flush()
        stats.stored += 1
    set_db_context(session)
    return stats


def poll_once(session: Session, source: WazuhAlertSource) -> IngestStats:
    """One polling cycle with a persisted search_after cursor."""
    name = f"wazuh-alerts:{source.instance_name}"
    row = session.execute(text("SELECT cursor FROM integration_cursors WHERE name = :n"), {"n": name}).first()
    after = row[0]["search_after"] if row else None
    hits = source.fetch_alerts(after)
    stats = ingest_hits(session, hits, source.instance_name)
    if hits:
        session.execute(
            text("INSERT INTO integration_cursors (name, cursor, updated_at) VALUES (:n, cast(:c as jsonb), now())"
                 " ON CONFLICT (name) DO UPDATE SET cursor = excluded.cursor, updated_at = now()"),
            {"n": name, "c": json.dumps({"search_after": hits[-1]["sort"]})},
        )
    return stats
