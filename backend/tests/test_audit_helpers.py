"""Integration tests for request-level audit protection."""

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api import audit_helpers
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
)


@pytest.fixture
def audit_context(monkeypatch):
    factory = object()
    redis = object()

    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                session_factory=factory,
            ),
        ),
        client=SimpleNamespace(
            host="192.0.2.10",
        ),
    )

    guard = AsyncMock(return_value=True)
    writer = AsyncMock(return_value=True)

    monkeypatch.setattr(
        audit_helpers,
        "redis_manager",
        SimpleNamespace(client=redis),
    )

    monkeypatch.setattr(
        audit_helpers,
        "allow_audit_write",
        guard,
    )

    monkeypatch.setattr(
        audit_helpers,
        "write_audit_event",
        writer,
    )

    return request, factory, redis, guard, writer


@pytest.mark.asyncio
async def test_allowed_event_persisted(audit_context):
    request, factory, redis, guard, writer = audit_context

    actor = uuid4()

    arguments = {
        "action": AuditAction.LOGIN,
        "outcome": AuditOutcome.FAILURE,
        "actor_id": actor,
        "reason": AuditReason.INVALID_CREDENTIALS,
    }

    assert await audit_helpers.audit_request(
        request, **arguments
    )

    guard.assert_awaited_once()
    writer.assert_awaited_once()

    assert guard.call_args.args[0] is redis
    assert writer.call_args.args[0] is factory

    assert guard.call_args.kwargs == writer.call_args.kwargs

    assert writer.call_args.kwargs["actor_id"] == actor
    assert writer.call_args.kwargs["source_ip"] == "192.0.2.10"


@pytest.mark.asyncio
async def test_suppressed_event_not_persisted(audit_context):
    request, _, _, guard, writer = audit_context

    guard.return_value = False

    result = await audit_helpers.audit_request(
        request,
        action=AuditAction.ACCESS_DENIED,
        outcome=AuditOutcome.DENIED,
    )

    assert result is False

    guard.assert_awaited_once()
    writer.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [AuditOutcome.SUCCESS, AuditOutcome.ACCEPTED],
)
async def test_important_event_persisted(
    audit_context,
    outcome,
):
    request, _, _, guard, writer = audit_context

    assert await audit_helpers.audit_request(
        request,
        action=AuditAction.LOGIN,
        outcome=outcome,
    )

    guard.assert_awaited_once()
    writer.assert_awaited_once()


@pytest.mark.asyncio
async def test_storage_failure_propagated(audit_context):
    request, _, _, _, writer = audit_context

    writer.return_value = False

    assert not await audit_helpers.audit_request(
        request,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.SUCCESS,
    )


@pytest.mark.asyncio
async def test_missing_client_address(audit_context):
    request, _, _, guard, writer = audit_context

    request.client = None

    assert await audit_helpers.audit_request(
        request,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.FAILURE,
    )

    assert guard.call_args.kwargs["source_ip"] is None
    assert writer.call_args.kwargs["source_ip"] is None
