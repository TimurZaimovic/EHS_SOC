"""KITSUNE status, controls, findings and human review."""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select, type_coerce
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from app import audit
from app.api.schemas import KitsunePause, KitsuneReview, KitsuneRunOut, KitsuneScheduleUpdate, KitsuneStatusOut
from app.auth.context import TenantContext, get_tenant_context
from app.auth.permissions import P
from app.config import get_settings
from app.db import get_session
from app.ids import utcnow
from app.kitsune.providers import is_configured
from app.kitsune.schedule import ProviderHealth, compute_state, next_window_start, parse_windows
from app.models import KitsuneQueueItem, KitsuneRun, KitsuneSchedule

router = APIRouter(prefix="/api/v1/kitsune")


def provider_health() -> ProviderHealth:
    return ProviderHealth.OK if is_configured(get_settings().kitsune_provider) else ProviderHealth.DOWN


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


@router.get("/findings", response_model=list[KitsuneRunOut])
def list_findings(
    event_id: str | None = Query(default=None, min_length=26, max_length=26),
    include_unsuccessful: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    ctx: TenantContext = Depends(get_tenant_context),
    session: Session = Depends(get_session),
):
    """KITSUNE runs for this tenant, newest first. By default only runs whose output passed
    validation; failed and rejected runs are for troubleshooting (include_unsuccessful)."""
    ctx.require(P.KITSUNE_READ)
    q = select(KitsuneRun).where(KitsuneRun.tenant_id == ctx.tenant_id)
    if not include_unsuccessful:
        q = q.where(KitsuneRun.status == "succeeded")
    if event_id:
        q = q.where(type_coerce(KitsuneRun.input_refs, JSONB).contains([event_id]))
    return session.scalars(q.order_by(KitsuneRun.started_at.desc(), KitsuneRun.id.desc()).limit(limit)).all()


@router.put("/findings/{run_id}/review", status_code=204)
def review_finding(run_id: str, body: KitsuneReview, ctx: TenantContext = Depends(get_tenant_context),
                   session: Session = Depends(get_session)):
    """A person accepts, rejects or escalates a finding. KITSUNE suggests; people decide."""
    ctx.require(P.KITSUNE_REVIEW)
    run = session.scalar(select(KitsuneRun).where(KitsuneRun.tenant_id == ctx.tenant_id, KitsuneRun.id == run_id))
    if run is None or run.status != "succeeded":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    previous = run.disposition
    run.disposition, run.disposition_by, run.disposition_at = body.disposition, ctx.user.id, utcnow()
    audit.record(session, tenant_id=ctx.tenant_id, actor_type="user", actor_id=ctx.user.id,
                 action="kitsune.finding.review", target_type="kitsune_run", target_id=run.id,
                 reason=body.note, details={"disposition": body.disposition, "previous": previous},
                 correlation_id=ctx.correlation_id)
