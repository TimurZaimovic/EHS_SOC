"""Platform administration (EHS Platform Super Admin). Tenant registry only:
no routine access to tenant events, assets or incidents."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import TenantCreate, TenantOut
from app.auth.context import PlatformContext, get_platform_context
from app.db import get_session, set_db_context
from app.models import KitsuneSchedule, Membership, Tenant, User

router = APIRouter(prefix="/api/v1/platform")

DEFAULT_KITSUNE_WINDOWS = [
    {"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "12:00"},
    {"days": [0, 1, 2, 3, 4], "start": "13:00", "end": "17:00"},
]


@router.get("/tenants", response_model=list[TenantOut])
def list_tenants(ctx: PlatformContext = Depends(get_platform_context), session: Session = Depends(get_session)):
    return session.scalars(select(Tenant).order_by(Tenant.name)).all()


@router.post("/tenants", response_model=TenantOut, status_code=201)
def create_tenant(body: TenantCreate, ctx: PlatformContext = Depends(get_platform_context),
                  session: Session = Depends(get_session)):
    data = body.model_dump(exclude={"first_admin_user_id"})
    tenant = Tenant(**data)
    session.add(tenant)
    try:
        session.flush()
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Tenant name already exists") from None

    if body.first_admin_user_id:
        if session.get(User, body.first_admin_user_id) is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown user")
        session.add(Membership(user_id=body.first_admin_user_id, tenant_id=tenant.id, role="tenant_admin"))
        session.flush()

    audit.record(session, tenant_id=None, actor_type="user", actor_id=ctx.user.id,
                 action="tenant.create", target_type="tenant", target_id=tenant.id,
                 details={"name": tenant.name, "service_mode": tenant.service_mode},
                 correlation_id=ctx.correlation_id)

    # Tenant-owned defaults are written under the new tenant's own context.
    set_db_context(session, user_id=ctx.user.id, tenant_id=tenant.id)
    session.add(KitsuneSchedule(tenant_id=tenant.id, windows=DEFAULT_KITSUNE_WINDOWS))
    session.flush()
    audit.record(session, tenant_id=tenant.id, actor_type="user", actor_id=ctx.user.id,
                 action="tenant.provisioned", target_type="tenant", target_id=tenant.id,
                 correlation_id=ctx.correlation_id)
    set_db_context(session, user_id=ctx.user.id, platform=True)
    return tenant
