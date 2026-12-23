"""ORM mappings. The schema itself is defined in alembic/versions (SQL is the source of
truth, including RLS and constraints)."""
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, SmallInteger, String
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.ids import new_id

JsonB = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


def _id() -> Mapped[str]:
    return mapped_column(String(26), primary_key=True, default=new_id)


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = _id()
    name: Mapped[str]
    status: Mapped[str] = mapped_column(default="active")
    hosting_mode: Mapped[str]
    service_mode: Mapped[str]
    region: Mapped[str] = mapped_column(default="eu")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")


class Site(Base):
    __tablename__ = "sites"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    name: Mapped[str]
    timezone: Mapped[str] = mapped_column(default="UTC")
    location_label: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = _id()
    issuer: Mapped[str]
    subject: Mapped[str]
    email: Mapped[str | None]
    display_name: Mapped[str | None]
    platform_role: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="active")


class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[str] = _id()
    user_id: Mapped[str]
    tenant_id: Mapped[str]
    role: Mapped[str]
    status: Mapped[str] = mapped_column(default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    site_id: Mapped[str]
    asset_type: Mapped[str]
    hostname: Mapped[str]
    os_name: Mapped[str | None]
    os_version: Mapped[str | None]
    criticality: Mapped[str] = mapped_column(default="normal")
    status: Mapped[str] = mapped_column(default="active")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    site_id: Mapped[str]
    asset_id: Mapped[str]
    engine: Mapped[str] = mapped_column(default="wazuh")
    engine_instance: Mapped[str]
    engine_agent_id: Mapped[str]
    engine_version: Mapped[str | None]
    status: Mapped[str] = mapped_column(default="enrolled")
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SyslogSource(Base):
    """A device that sends syslog to a Wazuh manager; its alerts go to this tenant/site/asset."""
    __tablename__ = "syslog_sources"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    site_id: Mapped[str]
    asset_id: Mapped[str]
    engine_instance: Mapped[str]
    source_ip: Mapped[str] = mapped_column(INET)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    site_id: Mapped[str]
    token_hash: Mapped[str]
    token_prefix: Mapped[str]
    created_by: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    used_by_agent: Mapped[str | None]
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityEvent(Base):
    __tablename__ = "security_events"
    event_id: Mapped[str] = mapped_column(String(26), primary_key=True, default=new_id)
    tenant_id: Mapped[str]
    site_id: Mapped[str]
    asset_id: Mapped[str | None]
    source_type: Mapped[str]
    source_id: Mapped[str]
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ingest_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    category: Mapped[str]
    severity: Mapped[str]
    original_severity: Mapped[str | None]
    src_ip: Mapped[str | None] = mapped_column(INET)
    dst_ip: Mapped[str | None] = mapped_column(INET)
    rule_id: Mapped[str | None]
    title: Mapped[str | None]
    raw_reference: Mapped[str]
    dedup_key: Mapped[str]
    correlation_id: Mapped[str | None]
    schema_version: Mapped[str] = mapped_column(default="1.0")


class AuditRecord(Base):
    __tablename__ = "audit_records"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str | None]
    actor_type: Mapped[str]
    actor_id: Mapped[str]
    action: Mapped[str]
    target_type: Mapped[str | None]
    target_id: Mapped[str | None]
    outcome: Mapped[str]
    reason: Mapped[str | None]
    details: Mapped[dict] = mapped_column(JsonB, default=dict)
    correlation_id: Mapped[str | None]
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")


class KitsuneSchedule(Base):
    __tablename__ = "kitsune_schedules"
    tenant_id: Mapped[str] = mapped_column(String(26), primary_key=True)
    timezone: Mapped[str] = mapped_column(default="Europe/Sarajevo")
    windows: Mapped[list] = mapped_column(JsonB, default=list)
    paused: Mapped[bool] = mapped_column(Boolean, default=False)
    paused_reason: Mapped[str | None]


class KitsuneQueueItem(Base):
    __tablename__ = "kitsune_queue"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    event_id: Mapped[str]
    priority: Mapped[int] = mapped_column(SmallInteger)
    state: Mapped[str] = mapped_column(default="pending")
    attempts: Mapped[int] = mapped_column(SmallInteger, default=0)
    enqueued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    group_key: Mapped[str | None]


class KitsuneRun(Base):
    __tablename__ = "kitsune_runs"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    queue_item_id: Mapped[str | None]
    status: Mapped[str]
    model_provider: Mapped[str]
    model_id: Mapped[str]
    prompt_template_version: Mapped[str]
    input_refs: Mapped[list] = mapped_column(JsonB)
    output: Mapped[dict | None] = mapped_column(JsonB)
    tool_calls: Mapped[list] = mapped_column(JsonB, default=list)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disposition: Mapped[str | None]
    disposition_by: Mapped[str | None]
    disposition_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AccessGrant(Base):
    __tablename__ = "access_grants"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str]
    grantee_user_id: Mapped[str]
    scope: Mapped[str]
    reason: Mapped[str]
    ticket_ref: Mapped[str | None]
    duration_minutes: Mapped[int]
    status: Mapped[str] = mapped_column(default="requested")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default="now()")
    decided_by: Mapped[str | None]
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None]
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None]
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
