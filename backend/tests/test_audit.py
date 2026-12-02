"""Regression tests for security audit logging."""

from uuid import uuid4
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
    AuditResource,
    sanitize_source_ip,
    write_audit_event,
)


@pytest.mark.parametrize(
    "source,expected",
    [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:192.0.2.10", "192.0.2.10"),
        ("invalid-address", None),
        ("", None),
        (None, None),
        ("192.0.2.10\nforged-log", None),
        ("999.999.999.999", None),
    ],
)
def test_sanitize_source_ip(source, expected):
    assert sanitize_source_ip(source) == expected


@pytest.fixture
def audit_storage():
    session = MagicMock()
    session.commit = AsyncMock()

    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=session)
    context.__aexit__ = AsyncMock(return_value=False)

    factory = MagicMock(return_value=context)

    return factory, session


@pytest.mark.asyncio
async def test_successful_audit_write(audit_storage):
    factory, session = audit_storage
    actor = uuid4()

    result = await write_audit_event(
        factory,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.SUCCESS,
        actor_id=actor,
        source_ip="192.0.2.10",
        resource_type=AuditResource.USER,
        resource_id=actor,
    )

    assert result is True

    event = session.add.call_args.args[0]

    assert event.actor_id == actor
    assert event.action == "auth.login"
    assert event.outcome == "success"
    assert event.source_ip == "192.0.2.10"
    assert event.resource_id == str(actor)

    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_failed_login_audit(audit_storage):
    factory, session = audit_storage

    result = await write_audit_event(
        factory,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.FAILURE,
        reason=AuditReason.INVALID_CREDENTIALS,
    )

    assert result is True

    event = session.add.call_args.args[0]

    assert event.actor_id is None
    assert event.reason == "invalid_credentials"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid_fields",
    [
        {"action": "arbitrary-message"},
        {"outcome": "unknown"},
        {"reason": "untrusted-input"},
        {"actor_id": "invalid-uuid"},
        {"resource_id": "invalid-uuid"},
        {"resource_type": "unknown-resource"},
    ],
)
async def test_reject_invalid_fields(
    audit_storage,
    invalid_fields,
):
    factory, session = audit_storage

    arguments = {
        "action": AuditAction.LOGIN,
        "outcome": AuditOutcome.SUCCESS,
    }

    arguments.update(invalid_fields)

    result = await write_audit_event(
        factory,
        **arguments,
    )

    assert result is False
    session.add.assert_not_called()
    session.commit.assert_not_awaited()


@pytest.mark.asyncio
async def test_database_failure(audit_storage):
    factory, session = audit_storage

    session.commit.side_effect = SQLAlchemyError(
        "Database unavailable"
    )

    result = await write_audit_event(
        factory,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.SUCCESS,
    )

    assert result is False


@pytest.mark.asyncio
async def test_missing_database():
    result = await write_audit_event(
        None,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.SUCCESS,
    )

    assert result is False


@pytest.mark.asyncio
async def test_invalid_ip_not_persisted(audit_storage):
    factory, session = audit_storage

    result = await write_audit_event(
        factory,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.FAILURE,
        source_ip="untrusted-log-content",
    )

    assert result is True

    event = session.add.call_args.args[0]

    assert event.source_ip is None
