"""KITSUNE status and controls. v0.1 exposes schedule, status and pause; the analysis
worker with the mock provider comes in Sprint 2."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import KitsunePause, KitsuneScheduleUpdate, KitsuneStatusOut
from app.auth.context import TenantContext, get_tenant_context
from app.auth.permissions import P
from app.config import get_settings
from app.db import get_session
from app.ids import utcnow
from app.kitsune.schedule import ProviderHealth, compute_state, next_window_start, parse_windows
from app.models import KitsuneQueueItem, KitsuneRun, KitsuneSchedule

router = APIRouter(prefix="/api/v1/kitsune")


def provider_health() -> ProviderHealth:
    return ProviderHealth.OK if get_settings().kitsune_provider == "mock" else ProviderHealth.DOWN


def _schedule(session: Session, tenant_id: str) -> KitsuneSchedule:
    sch = session.get(KitsuneSchedule, tenant_id)
    if sch is None:
        sch = KitsuneSchedule(tenant_id=tenant_id, windows=[])
        session.add(sch)
        session.flush()
    return sch


@router.get("/status", response_model=KitsuneStatusOut)
def kitsune_status(ctx: TenantContext = Depends(get_tenant_context), session: Session = Depends(get_session)):
    ctx.require(P.KITSUNE_READ)
    sch = _schedule(session, ctx.tenant_id)
    windows = parse_windows(sch.windows)
    now = utcnow()
    queue = session.scalar(select(func.count()).select_from(KitsuneQueueItem).where(
        KitsuneQueueItem.tenant_id == ctx.tenant_id, KitsuneQueueItem.state == "pending"))
    last_ok = session.scalar(select(func.max(KitsuneRun.finished_at)).where(
        KitsuneRun.tenant_id == ctx.tenant_id, KitsuneRun.status == "succeeded"))
    return KitsuneStatusOut(
        state=compute_state(now, windows, sch.timezone, sch.paused, provider_health()).value,
        provider=get_settings().kitsune_provider,
        last_successful_analysis=last_ok,
        next_scheduled_analysis=None if sch.paused else next_window_start(now, windows, sch.timezone),
        queue_size=queue or 0,
        timezone=sch.timezone,
        windows=sch.windows,
        paused=sch.paused,
        paused_reason=sch.paused_reason,
    )


@router.put("/schedule", status_code=204)
def update_schedule(body: KitsuneScheduleUpdate, ctx: TenantContext = Depends(get_tenant_context),
                    session: Session = Depends(get_session)):
    ctx.require(P.KITSUNE_CONTROL)
    try:
        parse_windows(body.windows)
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid windows: {exc}") from None
    sch = _schedule(session, ctx.tenant_id)
    sch.timezone, sch.windows = body.timezone, body.windows
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                 action="kitsune.schedule.update", target_type="kitsune_schedule", target_id=ctx.tenant_id,
                 details={"timezone": body.timezone, "windows": body.windows},
                 correlation_id=ctx.correlation_id)


@router.put("/pause", status_code=204)
def pause(body: KitsunePause, ctx: TenantContext = Depends(get_tenant_context),
          session: Session = Depends(get_session)):
    ctx.require(P.KITSUNE_CONTROL)
    sch = _schedule(session, ctx.tenant_id)
    sch.paused, sch.paused_reason = body.paused, body.reason
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                 action="kitsune.pause" if body.paused else "kitsune.resume",
                 target_type="kitsune_schedule", target_id=ctx.tenant_id, reason=body.reason,
                 correlation_id=ctx.correlation_id)
