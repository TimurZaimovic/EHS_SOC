"""Request context: who is calling, for which tenant, with which permissions.

Tenant context is derived from the verified identity and its active memberships.
The X-EHS-Tenant header can only *select* among tenants the user already belongs to.
"""
import logging
from dataclasses import dataclass, field

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.auth.oidc import TokenError, has_mfa, verify_access_token
from app import audit
from app.auth.permissions import GRANT_SCOPES, GRANTEE_ROLES, PRIVILEGED_ROLES, P, permissions_for
from app.config import get_settings
from app.db import get_session, set_db_context
from app.ids import new_id, utcnow

log = logging.getLogger("ehs.auth")
from app.models import AccessGrant, Membership, User


@dataclass
class UserContext:
    user: User
    mfa: bool
    correlation_id: str
    # Authentication-method claims of the token, kept only to explain an MFA denial in the log.
    amr: tuple[str, ...] = ()
    acr: str | None = None


def _deny_without_mfa(uctx: UserContext) -> None:
    # Claims only (no token, no personal data), so the operator can see why MFA was not recognised
    # (e.g. Keycloak flow steps without an authentication reference, missing amr mapper).
    log.warning("MFA required but not shown by the token: user=%s amr=%s acr=%s",
                uctx.user.id, list(uctx.amr), uctx.acr)
    raise HTTPException(status.HTTP_403_FORBIDDEN, "MFA required for this role")


@dataclass
class TenantContext:
    user: User
    tenant_id: str
    roles: set[str]
    permissions: frozenset[P]
    correlation_id: str
    available_tenants: list[str] = field(default_factory=list)
    # Set while the caller is using an approved support access grant in this tenant.
    access_grant_id: str | None = None

    def require(self, perm: P) -> None:
        if perm not in self.permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted")


def _bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token",
                            headers={"WWW-Authenticate": "Bearer"})
    return token


def get_user_context(request: Request, session: Session = Depends(get_session)) -> UserContext:
    try:
        tok = verify_access_token(_bearer(request))
    except TokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token",
                            headers={"WWW-Authenticate": "Bearer"}) from None

    user = session.scalar(select(User).where(User.issuer == tok.issuer, User.subject == tok.subject))
    if user is None:
        # First login: record the identity. It has no memberships, so it can access nothing.
        user = User(issuer=tok.issuer, subject=tok.subject, email=tok.email, display_name=tok.name)
        session.add(user)
        session.flush()
    if user.status != "active":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account disabled")

    set_db_context(session, user_id=user.id)
    corr = request.headers.get("x-correlation-id") or new_id()
    return UserContext(user=user, mfa=has_mfa(tok), correlation_id=corr, amr=tok.amr, acr=tok.acr)


def get_tenant_context(
    request: Request,
    uctx: UserContext = Depends(get_user_context),
    session: Session = Depends(get_session),
    x_ehs_tenant: str | None = Header(default=None),
) -> TenantContext:
    now = utcnow()
    rows = session.scalars(
        select(Membership).where(
            Membership.user_id == uctx.user.id,
            Membership.status == "active",
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
        )
    ).all()
    tenants = sorted({m.tenant_id for m in rows})
    if not tenants:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No tenant access")

    if x_ehs_tenant:
        if x_ehs_tenant not in tenants:
            # Same answer whether the tenant exists or not: no enumeration.
            raise HTTPException(status.HTTP_403_FORBIDDEN, "No tenant access")
        tenant_id = x_ehs_tenant
    elif len(tenants) == 1:
        tenant_id = tenants[0]
    else:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Select a tenant with the X-EHS-Tenant header")

    roles = {m.role for m in rows if m.tenant_id == tenant_id}
    s = get_settings()
    if s.require_mfa_for_privileged and roles & PRIVILEGED_ROLES and not uctx.mfa:
        _deny_without_mfa(uctx)

    set_db_context(session, user_id=uctx.user.id, tenant_id=tenant_id)
    permissions = permissions_for(roles)

    # An approved, unexpired support access grant adds its scope's permissions. Expiry is
    # checked on every request, so nothing has to run for a grant to end on time.
    grant_id = None
    if roles & GRANTEE_ROLES:
        grant = session.scalar(
            select(AccessGrant).where(
                AccessGrant.tenant_id == tenant_id, AccessGrant.grantee_user_id == uctx.user.id,
                AccessGrant.status == "approved", AccessGrant.starts_at <= now, AccessGrant.expires_at > now,
            ).order_by(AccessGrant.expires_at.desc()).limit(1)
        )
        if grant is not None:
            grant_id = grant.id
            permissions = permissions | GRANT_SCOPES[grant.scope]
            # The tenant sees every request made under a grant in its audit log.
            audit.record(session, tenant_id=tenant_id, actor_type="user", actor_id=uctx.user.id,
                         action="access_grant.used", target_type="access_grant", target_id=grant.id,
                         details={"method": request.method, "path": request.url.path[:200]},
                         correlation_id=uctx.correlation_id)

    return TenantContext(
        user=uctx.user,
        tenant_id=tenant_id,
        roles=roles,
        permissions=permissions,
        correlation_id=uctx.correlation_id,
        available_tenants=tenants,
        access_grant_id=grant_id,
    )


@dataclass
class PlatformContext:
    user: User
    correlation_id: str


def get_platform_context(
    uctx: UserContext = Depends(get_user_context),
    session: Session = Depends(get_session),
) -> PlatformContext:
    if uctx.user.platform_role != "platform_super_admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not permitted")
    if get_settings().require_mfa_for_privileged and not uctx.mfa:
        _deny_without_mfa(uctx)
    # Platform flag: tenant registry and platform audit only. Tenant event tables
    # ignore it (their RLS policies only check app.tenant_id).
    set_db_context(session, user_id=uctx.user.id, platform=True)
    return PlatformContext(user=uctx.user, correlation_id=uctx.correlation_id)
