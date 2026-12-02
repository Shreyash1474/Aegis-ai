"""Request-level security audit helpers."""

from uuid import UUID

from fastapi import Request

from app.core.redis_manager import redis_manager
from app.core.security.audit_guard import allow_audit_write

from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
    AuditResource,
    write_audit_event,
)


async def audit_request(
    request: Request,
    *,
    action: AuditAction,
    outcome: AuditOutcome,
    actor_id: UUID | None = None,
    resource_type: AuditResource | None = None,
    resource_id: UUID | str | None = None,
    reason: AuditReason | None = None,
) -> bool:
    """Record a sanitized security event for an API request."""

    session_factory = getattr(
        request.app.state,
        "session_factory",
        None,
    )

    source_ip = (
        request.client.host
        if request.client
        else None
    )

    allowed = await allow_audit_write(
        redis_manager.client,
        action=action,
        outcome=outcome,
        actor_id=actor_id,
        source_ip=source_ip,
        resource_type=resource_type,
        resource_id=resource_id,
        reason=reason,
    )

    if not allowed:
        return False

    return await write_audit_event(
        session_factory,
        action=action,
        outcome=outcome,
        actor_id=actor_id,
        source_ip=source_ip,
        resource_type=resource_type,
        resource_id=resource_id,
        reason=reason,
    )
