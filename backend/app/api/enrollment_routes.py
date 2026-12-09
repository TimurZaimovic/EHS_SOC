"""Agent enrollment (ADR-0004): single-use, short-lived, site-bound tokens exchanged
for a per-agent Wazuh client key. No shared enrollment secret."""
import hashlib
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import (EnrollmentExchange, EnrollmentExchangeOut, EnrollmentTokenCreate,
                             EnrollmentTokenCreated, EnrollmentTokenOut)
from app.auth.context import TenantContext, get_tenant_context
from app.auth.permissions import P
from app.config import get_settings
from app.db import get_session, set_db_context
from app.ids import utcnow
from app.integrations.wazuh.client import WazuhAgentRegistry, WazuhApiClient, WazuhError
from app.models import Agent, Asset, EnrollmentToken, Site

router = APIRouter(prefix="/api/v1")

TOKEN_PREFIX = "ehs_enr_"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def get_registry() -> WazuhAgentRegistry:
    return WazuhApiClient(get_settings())


@router.post("/enrollment-tokens", response_model=EnrollmentTokenCreated, status_code=201)
def create_token(body: EnrollmentTokenCreate, ctx: TenantContext = Depends(get_tenant_context),
                 session: Session = Depends(get_session)):
    ctx.require(P.ENROLLMENT_WRITE)
    s = get_settings()
    site = session.scalar(select(Site).where(Site.tenant_id == ctx.tenant_id, Site.id == body.site_id))
    if site is None or site.status != "active":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    ttl = min(body.ttl_minutes or s.enrollment_token_ttl_minutes, s.enrollment_token_max_ttl_minutes)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    row = EnrollmentToken(
        tenant_id=ctx.tenant_id, site_id=site.id, token_hash=hash_token(token),
        token_prefix=token[: len(TOKEN_PREFIX) + 6], created_by=ctx.user.id,
        expires_at=utcnow() + timedelta(minutes=ttl),
    )
    session.add(row)
    session.flush()
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                 action="enrollment_token.create", target_type="enrollment_token", target_id=row.id,
                 details={"site_id": site.id, "ttl_minutes": ttl}, correlation_id=ctx.correlation_id)
    out = EnrollmentTokenOut.model_validate(row).model_dump()
    return EnrollmentTokenCreated(**out, token=token)


@router.get("/enrollment-tokens", response_model=list[EnrollmentTokenOut])
def list_tokens(ctx: TenantContext = Depends(get_tenant_context), session: Session = Depends(get_session)):
    ctx.require(P.ENROLLMENT_READ)
    return session.scalars(select(EnrollmentToken).where(EnrollmentToken.tenant_id == ctx.tenant_id)
                           .order_by(EnrollmentToken.created_at.desc()).limit(200)).all()


@router.delete("/enrollment-tokens/{token_id}", status_code=204)
def revoke_token(token_id: str, ctx: TenantContext = Depends(get_tenant_context),
                 session: Session = Depends(get_session)):
    ctx.require(P.ENROLLMENT_WRITE)
    row = session.scalar(select(EnrollmentToken).where(EnrollmentToken.tenant_id == ctx.tenant_id,
                                                       EnrollmentToken.id == token_id))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if row.revoked_at is None and row.used_at is None:
        row.revoked_at = utcnow()
        audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                     action="enrollment_token.revoke", target_type="enrollment_token", target_id=row.id,
                     correlation_id=ctx.correlation_id)


@router.post("/agent-enrollment/exchange", response_model=EnrollmentExchangeOut)
def exchange(body: EnrollmentExchange, request: Request, session: Session = Depends(get_session),
             registry: WazuhAgentRegistry = Depends(get_registry)):
    """Called by the EHS installer on the endpoint. Authenticated by the token itself."""
    set_db_context(session)  # no tenant until the token proves one
    hit = session.execute(
        text("SELECT token_id, tenant_id, site_id FROM ehs_redeem_enrollment_token(:h)"),
        {"h": hash_token(body.token)},
    ).first()
    if hit is None:
        # Invalid, expired, used and revoked tokens all look the same to the caller.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid enrollment token")

    set_db_context(session, tenant_id=hit.tenant_id)
    asset = Asset(tenant_id=hit.tenant_id, site_id=hit.site_id, asset_type=body.asset_type,
                  hostname=body.hostname, os_name=body.os_name, os_version=body.os_version)
    session.add(asset)
    session.flush()

    group = f"t-{hit.tenant_id.lower()}-s-{hit.site_id.lower()}"
    try:
        reg = registry.register_agent(name=f"{body.hostname}-{asset.id[-6:].lower()}", group=group)
    except WazuhError:
        # Roll back everything, including the token redemption, so the token can be retried.
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Enrollment backend unavailable") from None

    agent = Agent(tenant_id=hit.tenant_id, site_id=hit.site_id, asset_id=asset.id,
                  engine_instance=registry.instance_name, engine_agent_id=reg.engine_agent_id)
    session.add(agent)
    session.flush()
    tok = session.get(EnrollmentToken, hit.token_id)
    tok.used_by_agent = agent.id
    audit.record(session, tenant_id=hit.tenant_id, actor_type="agent", actor_id=agent.id,
                 action="agent.enroll", target_type="agent", target_id=agent.id,
                 details={"token_id": hit.token_id, "site_id": hit.site_id, "hostname": body.hostname,
                          "engine_agent_id": reg.engine_agent_id,
                          "source_ip": request.client.host if request.client else None})
    return EnrollmentExchangeOut(agent_id=agent.id, manager_address=registry.manager_address,
                                 engine_agent_id=reg.engine_agent_id, client_key=reg.client_key)
