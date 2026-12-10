"""Request/response models. Request models forbid unknown fields, so a client cannot
smuggle tenant_id (or anything else) into a write."""
from datetime import datetime
from typing import Literal
from zoneinfo import available_timezones

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---- identity
class ActiveGrantOut(BaseModel):
    id: str
    scope: str
    expires_at: datetime


class MembershipOut(Out):
    tenant_id: str
    tenant_name: str
    roles: list[str]
    # What the caller may do in this tenant, including an active access grant. For
    # display only (e.g. hiding a button): every endpoint still enforces its own check.
    permissions: list[str]
    access_grant: ActiveGrantOut | None = None


class MeOut(Out):
    id: str
    email: str | None
    display_name: str | None
    platform_role: str | None
    memberships: list[MembershipOut]


# ---- platform
class TenantCreate(Strict):
    name: str = Field(min_length=2, max_length=120)
    hosting_mode: str = Field(pattern="^(ehs_hosted|on_premise)$")
    service_mode: str = Field(pattern="^(managed_soc|customer_managed|hybrid)$")
    region: str = Field(default="eu", max_length=20)
    first_admin_user_id: str | None = Field(default=None, min_length=26, max_length=26)


class TenantOut(Out):
    id: str
    name: str
    status: str
    hosting_mode: str
    service_mode: str
    region: str


# ---- sites
class SiteCreate(Strict):
    name: str = Field(min_length=1, max_length=120)
    timezone: str = "UTC"
    location_label: str | None = Field(default=None, max_length=200)

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        if v not in available_timezones():
            raise ValueError("unknown IANA timezone")
        return v


class SiteOut(Out):
    id: str
    name: str
    timezone: str
    location_label: str | None
    status: str


# ---- assets
class AssetOut(Out):
    id: str
    site_id: str
    asset_type: str
    hostname: str
    os_name: str | None
    os_version: str | None
    criticality: str
    status: str
    last_seen: datetime | None
    # Status of the asset's monitoring agent: enrolled (never connected yet), active,
    # disconnected (stopped reporting) or None (no agent).
    agent_status: str | None = None


# ---- enrollment
class EnrollmentTokenCreate(Strict):
    site_id: str = Field(min_length=26, max_length=26)
    ttl_minutes: int | None = Field(default=None, ge=5)


class EnrollmentTokenOut(Out):
    id: str
    site_id: str
    token_prefix: str
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None


class EnrollmentTokenCreated(EnrollmentTokenOut):
    token: str  # shown exactly once


class EnrollmentExchange(Strict):
    token: str = Field(min_length=20, max_length=200)
    hostname: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9][A-Za-z0-9.\-_]*$")
    os_name: str | None = Field(default=None, max_length=100)
    os_version: str | None = Field(default=None, max_length=100)
    asset_type: str = Field(default="endpoint", pattern="^(endpoint|server)$")


class EnrollmentExchangeOut(BaseModel):
    agent_id: str
    manager_address: str
    engine_agent_id: str
    client_key: str


# ---- events
class EventOut(Out):
    event_id: str
    site_id: str
    asset_id: str | None
    source_type: str
    event_time: datetime
    ingest_time: datetime
    category: str
    severity: str
    original_severity: str | None
    src_ip: str | None
    dst_ip: str | None
    rule_id: str | None
    title: str | None
    raw_reference: str
    schema_version: str

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _ip_str(cls, v):
        return None if v is None else str(v)


class AuditOut(Out):
    id: str
    actor_type: str
    actor_id: str
    action: str
    target_type: str | None
    target_id: str | None
    outcome: str
    reason: str | None
    correlation_id: str | None
    occurred_at: datetime


# ---- KITSUNE
class KitsuneStatusOut(BaseModel):
    state: str
    provider: str
    last_successful_analysis: datetime | None
    next_scheduled_analysis: datetime | None
    queue_size: int
    timezone: str
    windows: list[dict]
    paused: bool
    paused_reason: str | None
    note: str = ("KITSUNE analyses telemetry during scheduled windows. Detection and alerting "
                 "run continuously and do not depend on KITSUNE.")


class KitsuneRunOut(Out):
    id: str
    status: str  # running | succeeded | failed | rejected_output
    model_provider: str
    model_id: str
    prompt_template_version: str
    input_refs: list[str]
    output: dict | None
    tool_calls: list[dict]
    started_at: datetime
    finished_at: datetime | None
    disposition: str | None
    disposition_by: str | None
    disposition_at: datetime | None


class KitsuneReview(Strict):
    disposition: Literal["accepted", "rejected", "escalated"]
    note: str | None = Field(default=None, max_length=500)


class KitsuneScheduleUpdate(Strict):
    timezone: str
    windows: list[dict]

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        if v not in available_timezones():
            raise ValueError("unknown IANA timezone")
        return v


class KitsunePause(Strict):
    paused: bool
    reason: str | None = Field(default=None, max_length=300)


# ---- support access grants
class AccessGrantCreate(Strict):
    scope: Literal["view", "enrollment"]
    reason: str = Field(min_length=10, max_length=500)
    ticket_ref: str | None = Field(default=None, max_length=100)
    duration_minutes: int = Field(ge=15, le=1440)


class AccessGrantDecision(Strict):
    note: str | None = Field(default=None, max_length=500)


class AccessGrantOut(Out):
    id: str
    grantee_user_id: str
    grantee_name: str | None = None
    scope: str
    reason: str
    ticket_ref: str | None
    duration_minutes: int
    status: str
    # status plus time: requested | active | expired | rejected | revoked | cancelled
    state: str = ""
    requested_at: datetime
    decided_by: str | None
    decided_at: datetime | None
    decision_note: str | None
    starts_at: datetime | None
    expires_at: datetime | None
    revoked_by: str | None
    revoked_at: datetime | None
