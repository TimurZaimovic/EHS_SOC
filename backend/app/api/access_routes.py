"""Time-limited support access (acceptance criterion 10).

An EHS support engineer asks a tenant for access; an admin of that tenant approves or
rejects it. An approved grant lasts at most the requested time (max 24 h), ends on its
own, and can be revoked by the tenant or given up by the engineer at any time. Every
step is audited, and so is every request made under the grant (see auth.context).
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import AccessGrantCreate, AccessGrantDecision, AccessGrantOut
from app.auth.context import TenantContext, get_tenant_context
from app.auth.permissions import P
from app.db import get_session
from app.ids import utcnow
from app.models import AccessGrant, User

router = APIRouter(prefix="/api/v1")

# A request nobody acted on within this time can no longer be approved.
REQUEST_VALID_FOR = timedelta(hours=24)


def state_of(g: AccessGrant, now=None) -> str:
    now = now or utcnow()
    if g.status == "approved":
        return "active" if g.expires_at and g.expires_at > now else "expired"
    if g.status == "requested" and g.requested_at < now - REQUEST_VALID_FOR:
        return "expired"
    return g.status


def _out(session: Session, grants: list[AccessGrant]) -> list[AccessGrantOut]:
    ids = {g.grantee_user_id for g in grants}
    names = dict(session.execute(select(User.id, User.display_name).where(User.id.in_(ids))).all()) if ids else {}
    now = utcnow()
    return [AccessGrantOut.model_validate(g).model_copy(
        update={"state": state_of(g, now), "grantee_name": names.get(g.grantee_user_id)}) for g in grants]


def _get(session: Session, ctx: TenantContext, grant_id: str) -> AccessGrant:
    g = session.scalar(select(AccessGrant).where(AccessGrant.tenant_id == ctx.tenant_id, AccessGrant.id == grant_id))
    if g is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return g


def _audit(session: Session, ctx: TenantContext, action: str, g: AccessGrant, reason: str | None = None, **details):
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id, action=action,
                 target_type="access_grant", target_id=g.id, reason=reason,
                 details={"grantee": g.grantee_user_id, "scope": g.scope, **details},
                 correlation_id=ctx.correlation_id)


@router.get("/access-grants", response_model=list[AccessGrantOut])
def list_grants(ctx: TenantContext = Depends(get_tenant_context), session: Session = Depends(get_session)):
    """Tenant admins and auditors see every grant; an engineer sees their own."""
    q = select(AccessGrant).where(AccessGrant.tenant_id == ctx.tenant_id)
    if P.ACCESS_APPROVE in ctx.permissions or P.AUDIT_READ in ctx.permissions:
        pass
    elif P.ACCESS_REQUEST in ctx.permissions:
        q = q.where(AccessGrant.grantee_user_id == ctx.user.id)
    else:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted")
    return _out(session, list(session.scalars(q.order_by(AccessGrant.requested_at.desc()).limit(200))))


@router.post("/access-grants", response_model=AccessGrantOut, status_code=201)
def request_grant(body: AccessGrantCreate, ctx: TenantContext = Depends(get_tenant_context),
                  session: Session = Depends(get_session)):
    ctx.require(P.ACCESS_REQUEST)
    now = utcnow()
    open_ = session.scalar(select(AccessGrant.id).where(
        AccessGrant.tenant_id == ctx.tenant_id, AccessGrant.grantee_user_id == ctx.user.id,
        or_((AccessGrant.status == "requested") & (AccessGrant.requested_at >= now - REQUEST_VALID_FOR),
            (AccessGrant.status == "approved") & (AccessGrant.expires_at > now))).limit(1))
    if open_:
        raise HTTPException(status.HTTP_409_CONFLICT, "You already have an open request or active access here")
    g = AccessGrant(tenant_id=ctx.tenant_id, grantee_user_id=ctx.user.id, scope=body.scope,
                    reason=body.reason, ticket_ref=body.ticket_ref, duration_minutes=body.duration_minutes)
    session.add(g)
    session.flush()
    _audit(session, ctx, "access_grant.request", g, reason=body.reason,
           duration_minutes=body.duration_minutes, ticket_ref=body.ticket_ref)
    session.refresh(g)
    return _out(session, [g])[0]


@router.post("/access-grants/{grant_id}/approve", response_model=AccessGrantOut)
def approve_grant(grant_id: str, body: AccessGrantDecision, ctx: TenantContext = Depends(get_tenant_context),
                  session: Session = Depends(get_session)):
    ctx.require(P.ACCESS_APPROVE)
    g = _get(session, ctx, grant_id)
    if g.grantee_user_id == ctx.user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You can't approve your own request")
    if state_of(g) != "requested":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This request is {state_of(g)}; only open requests can be approved")
    now = utcnow()
    g.status, g.decided_by, g.decided_at, g.decision_note = "approved", ctx.user.id, now, body.note
    g.starts_at, g.expires_at = now, now + timedelta(minutes=g.duration_minutes)
    session.flush()
    _audit(session, ctx, "access_grant.approve", g, reason=body.note, expires_at=g.expires_at.isoformat())
    return _out(session, [g])[0]


@router.post("/access-grants/{grant_id}/reject", response_model=AccessGrantOut)
def reject_grant(grant_id: str, body: AccessGrantDecision, ctx: TenantContext = Depends(get_tenant_context),
                 session: Session = Depends(get_session)):
    ctx.require(P.ACCESS_APPROVE)
    g = _get(session, ctx, grant_id)
    if state_of(g) != "requested":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This request is {state_of(g)}; only open requests can be rejected")
    g.status, g.decided_by, g.decided_at, g.decision_note = "rejected", ctx.user.id, utcnow(), body.note
    session.flush()
    _audit(session, ctx, "access_grant.reject", g, reason=body.note)
    return _out(session, [g])[0]


@router.post("/access-grants/{grant_id}/revoke", response_model=AccessGrantOut)
def revoke_grant(grant_id: str, body: AccessGrantDecision, ctx: TenantContext = Depends(get_tenant_context),
                 session: Session = Depends(get_session)):
    """Ends active access now (tenant admin or the engineer), or withdraws an open request (the engineer)."""
    g = _get(session, ctx, grant_id)
    own = g.grantee_user_id == ctx.user.id
    if not own and P.ACCESS_APPROVE not in ctx.permissions:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted")
    st = state_of(g)
    now = utcnow()
    if st == "active":
        g.status, g.revoked_by, g.revoked_at, g.expires_at = "revoked", ctx.user.id, now, now
        action = "access_grant.revoke"
    elif st == "requested" and own:
        g.status, g.revoked_by, g.revoked_at = "cancelled", ctx.user.id, now
        action = "access_grant.cancel"
    else:
        raise HTTPException(status.HTTP_409_CONFLICT, f"This grant is {st}; nothing to revoke")
    session.flush()
    _audit(session, ctx, action, g, reason=body.note)
    return _out(session, [g])[0]
