"""Append-only audit trail. Records are written in the same transaction as the action
they describe, so an action and its audit record commit or roll back together."""
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditRecord


def record(
    session: Session,
    *,
    tenant_id: str | None,
    actor_type: str,
    actor_id: str,
    action: str,
    outcome: str = "success",
    target_type: str | None = None,
    target_id: str | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> AuditRecord:
    rec = AuditRecord(
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=target_id,
        reason=reason,
        details=details or {},
        correlation_id=correlation_id,
    )
    session.add(rec)
    session.flush()
    return rec
