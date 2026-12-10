"""Tenant-scoped endpoints. Every handler:
  1. requires a permission (deny by default),
  2. filters explicitly by ctx.tenant_id,
  3. runs under PostgreSQL RLS for ctx.tenant_id as a second layer.
Objects in other tenants return 404, identical to objects that do not exist."""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import ActiveGrantOut, AssetOut, AuditOut, EventOut, MembershipOut, MeOut, SiteCreate, SiteOut
from app.auth.context import TenantContext, UserContext, get_tenant_context, get_user_context
from app.auth.permissions import GRANT_SCOPES, GRANTEE_ROLES, P, permissions_for
from app.db import get_session
from app.ids import utcnow
from app.models import Agent, Asset, AuditRecord, Membership, SecurityEvent, Site, Tenant

router = APIRouter(prefix="/api/v1")


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "Not found")


@router.get("/me", response_model=MeOut)
def me(uctx: UserContext = Depends(get_user_context), session: Session = Depends(get_session)):
    # Same membership filter as get_tenant_context, so the portal never offers a tenant
    # the API would refuse.
    rows = session.execute(
        select(Membership.tenant_id, Tenant.name, Membership.role)
        .join(Tenant, Tenant.id == Membership.tenant_id)
        .where(Membership.user_id == uctx.user.id, Membership.status == "active",
               or_(Membership.expires_at.is_(None), Membership.expires_at > utcnow()))
        .order_by(Tenant.name, Membership.role)
    ).all()
    by_tenant: dict[str, tuple[str, set[str]]] = {}
    for tenant_id, name, role in rows:
        by_tenant.setdefault(tenant_id, (name, set()))[1].add(role)
    # Active support access grants (the caller's own only; see ehs_my_active_grants).
    grants = {r.tenant_id: r for r in session.execute(text("SELECT * FROM ehs_my_active_grants()"))}

    def membership(t: str, name: str, roles: set[str]) -> MembershipOut:
        perms = permissions_for(roles)
        g = grants.get(t) if roles & GRANTEE_ROLES else None
        if g is not None:
            perms = perms | GRANT_SCOPES[g.scope]
        return MembershipOut(
            tenant_id=t, tenant_name=name, roles=sorted(roles), permissions=sorted(perms),
            access_grant=ActiveGrantOut(id=g.grant_id, scope=g.scope, expires_at=g.expires_at) if g else None)

    u = uctx.user
    return MeOut(
        id=u.id, email=u.email, display_name=u.display_name, platform_role=u.platform_role,
        memberships=[membership(t, name, roles)
                     for t, (name, roles) in sorted(by_tenant.items(), key=lambda kv: kv[1][0])],
    )


# ---------------------------------------------------------------- sites
@router.get("/sites", response_model=list[SiteOut])
def list_sites(ctx: TenantContext = Depends(get_tenant_context), session: Session = Depends(get_session)):
    ctx.require(P.SITES_READ)
    return session.scalars(select(Site).where(Site.tenant_id == ctx.tenant_id).order_by(Site.name)).all()


@router.post("/sites", response_model=SiteOut, status_code=201)
def create_site(body: SiteCreate, ctx: TenantContext = Depends(get_tenant_context),
                session: Session = Depends(get_session)):
    ctx.require(P.SITES_WRITE)
    site = Site(tenant_id=ctx.tenant_id, **body.model_dump())  # tenant from context only
    session.add(site)
    try:
        session.flush()
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "A site with this name already exists") from None
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                 action="site.create", target_type="site", target_id=site.id,
                 correlation_id=ctx.correlation_id)
    return site


# ---------------------------------------------------------------- assets
def _with_agent_status(session: Session, tenant_id: str, assets: list[Asset]) -> list[AssetOut]:
    """Adds each asset's monitoring-agent status. If an asset was re-enrolled, the most
    recently enrolled non-revoked agent counts."""
    status: dict[str, str] = {}
    if assets:
        rows = session.execute(
            select(Agent.asset_id, Agent.status)
            .where(Agent.tenant_id == tenant_id, Agent.status != "revoked",
                   Agent.asset_id.in_([a.id for a in assets]))
            .order_by(Agent.enrolled_at)
        ).all()
        status = {asset_id: st for asset_id, st in rows}  # later rows (newer agents) win
    return [AssetOut.model_validate(a).model_copy(update={"agent_status": status.get(a.id)}) for a in assets]


@router.get("/assets", response_model=list[AssetOut])
def list_assets(site_id: str | None = None, ctx: TenantContext = Depends(get_tenant_context),
                session: Session = Depends(get_session)):
    ctx.require(P.ASSETS_READ)
    q = select(Asset).where(Asset.tenant_id == ctx.tenant_id)
    if site_id:
        q = q.where(Asset.site_id == site_id)
    return _with_agent_status(session, ctx.tenant_id, list(session.scalars(q.order_by(Asset.hostname))))


@router.get("/assets/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: str, ctx: TenantContext = Depends(get_tenant_context),
              session: Session = Depends(get_session)):
    ctx.require(P.ASSETS_READ)
    a = session.scalar(select(Asset).where(Asset.tenant_id == ctx.tenant_id, Asset.id == asset_id))
    if a is None:
        raise _not_found()
    return _with_agent_status(session, ctx.tenant_id, [a])[0]


# ---------------------------------------------------------------- events
@router.get("/events", response_model=list[EventOut])
def list_events(
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    since: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: TenantContext = Depends(get_tenant_context),
    session: Session = Depends(get_session),
):
    ctx.require(P.EVENTS_READ)
    q = select(SecurityEvent).where(SecurityEvent.tenant_id == ctx.tenant_id)
    if severity:
        q = q.where(SecurityEvent.severity == severity)
    if since:
        q = q.where(SecurityEvent.event_time >= since)
    return session.scalars(q.order_by(SecurityEvent.event_time.desc()).limit(limit)).all()


@router.get("/events/{event_id}", response_model=EventOut)
def get_event(event_id: str, ctx: TenantContext = Depends(get_tenant_context),
              session: Session = Depends(get_session)):
    ctx.require(P.EVENTS_READ)
    e = session.scalar(select(SecurityEvent).where(SecurityEvent.tenant_id == ctx.tenant_id,
                                                   SecurityEvent.event_id == event_id))
    if e is None:
        raise _not_found()
    return e


# ---------------------------------------------------------------- audit
@router.get("/audit", response_model=list[AuditOut])
def list_audit(limit: int = Query(default=100, ge=1, le=500),
               ctx: TenantContext = Depends(get_tenant_context), session: Session = Depends(get_session)):
    ctx.require(P.AUDIT_READ)
    return session.scalars(
        select(AuditRecord).where(AuditRecord.tenant_id == ctx.tenant_id)
        .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id.desc()).limit(limit)
    ).all()
