"""Centralized security audit logging."""

import asyncio
import ipaddress
import logging
import re
from enum import StrEnum
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from app.models.audit_event import AuditEvent

logger = logging.getLogger(__name__)


class AuditAction(StrEnum):
    LOGIN = "auth.login"
    LOGOUT = "auth.logout"
    REGISTER = "auth.register"
    ACCESS_DENIED = "auth.access_denied"
    MODEL_RETRAIN = "models.retrain"
    INCIDENT_ANALYZE = "incidents.analyze"
    USER_ACTIVATE = "users.activate"
    USER_DEACTIVATE = "users.deactivate"
    SOURCE_CREATE = "sources.create"
    SOURCE_ROTATE = "sources.rotate"
    SOURCE_REVOKE = "sources.revoke"
    SOURCE_DELETE = "sources.delete"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    ACCEPTED = "accepted"


class AuditReason(StrEnum):
    INVALID_CREDENTIALS = "invalid_credentials"
    RATE_LIMITED = "rate_limited"
    INVALID_ORIGIN = "invalid_origin"
    INSUFFICIENT_PERMISSIONS = "insufficient_permissions"
    INVALID_SESSION = "invalid_session"
    REGISTRATION_DISABLED = "registration_disabled"
    REGISTRATION_CONFLICT = "registration_conflict"
    INVALID_DETAILS = "invalid_details"
    SERVICE_UNAVAILABLE = "service_unavailable"


class AuditResource(StrEnum):
    USER = "user"
    INCIDENT = "incident"
    MODEL = "model"
    SOURCE = "source"


def sanitize_source_ip(source: str | None) -> str | None:
    if not source or "%" in source:
        return None

    try:
        address = ipaddress.ip_address(source)

        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                address = address.ipv4_mapped

        return str(address)

    except ValueError:
        return None


async def write_audit_event(
    session_factory,
    *,
    action: AuditAction,
    outcome: AuditOutcome,
    actor_id: UUID | None = None,
    source_ip: str | None = None,
    resource_type: AuditResource | None = None,
    resource_id: UUID | str | None = None,
    reason: AuditReason | None = None,
) -> bool:
    """Write a sanitized audit record using a separate transaction."""

    if session_factory is None:
        logger.warning("Audit storage unavailable")
        return False

    try:
        action = AuditAction(action)
        outcome = AuditOutcome(outcome)

        if reason is not None:
            reason = AuditReason(reason)

        if resource_type is not None:
            resource_type = AuditResource(resource_type)

        if actor_id is not None and not isinstance(actor_id, UUID):
            raise ValueError("Invalid actor identifier")

        if resource_id is not None:
            if resource_type == AuditResource.INCIDENT:
                if (
                    not isinstance(resource_id, str)
                    or not re.fullmatch(r"[0-9a-f]{16}", resource_id)
                ):
                    raise ValueError("Invalid incident identifier")
            elif not isinstance(resource_id, UUID):
                raise ValueError("Invalid resource identifier")

        event = AuditEvent(
            actor_id=actor_id,
            action=action.value,
            outcome=outcome.value,
            source_ip=sanitize_source_ip(source_ip),
            resource_type=(
                resource_type.value if resource_type else None
            ),
            resource_id=(
                str(resource_id) if resource_id else None
            ),
            reason=reason.value if reason else None,
        )

        async with asyncio.timeout(1.0):
            async with session_factory() as session:
                session.add(event)
                await session.commit()

        return True

    except (SQLAlchemyError, TimeoutError, ValueError, TypeError):
        logger.warning("Audit event could not be recorded")
        return False
