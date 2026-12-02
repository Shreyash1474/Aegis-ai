"""Authorization and security audit regression tests."""

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.auth_deps import (
    require_admin,
    require_permission,
)
from app.core.security.permissions import Permission
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
)


@pytest.fixture
def audit_context(monkeypatch):
    request = SimpleNamespace(
        client=SimpleNamespace(host="192.0.2.10")
    )

    writer = AsyncMock(return_value=True)

    monkeypatch.setattr(
        "app.api.auth_deps.audit_request",
        writer,
    )

    return request, writer


@pytest.mark.parametrize(
    "role,permission,allowed",
    [
        ("admin", Permission.RETRAIN_MODELS, True),
        ("admin", Permission.VIEW_THREATS, True),
        ("analyst", Permission.VIEW_THREATS, True),
        ("analyst", Permission.ANALYZE_INCIDENTS, True),
        ("analyst", Permission.MANAGE_SOURCES, True),
        ("analyst", Permission.RETRAIN_MODELS, False),
        ("analyst", Permission.MANAGE_USERS, False),
        ("analyst", Permission.VIEW_AUDIT_LOGS, False),
        ("demo", Permission.VIEW_DEMO, True),
        ("demo", Permission.VIEW_THREATS, False),
        ("demo", Permission.ANALYZE_INCIDENTS, False),
        ("demo", Permission.RETRAIN_MODELS, False),
        ("unknown", Permission.VIEW_THREATS, False),
    ],
)
async def test_permission_dependency(
    role,
    permission,
    allowed,
    audit_context,
):
    request, writer = audit_context

    user = SimpleNamespace(
        role=role,
        id=uuid4(),
    )

    authorize = require_permission(permission)

    if allowed:
        assert await authorize(
            request=request,
            user=user,
        ) is user

        writer.assert_not_awaited()

    else:
        with pytest.raises(HTTPException) as error:
            await authorize(
                request=request,
                user=user,
            )

        assert error.value.status_code == 403

        writer.assert_awaited_once_with(
            request,
            action=AuditAction.ACCESS_DENIED,
            outcome=AuditOutcome.DENIED,
            actor_id=user.id,
            reason=AuditReason.INSUFFICIENT_PERMISSIONS,
        )


@pytest.mark.parametrize(
    "role",
    ["analyst", "demo", "unknown"],
)
async def test_admin_dependency_rejects_other_roles(
    role,
    audit_context,
):
    request, writer = audit_context

    user = SimpleNamespace(
        role=role,
        id=uuid4(),
    )

    with pytest.raises(HTTPException) as error:
        await require_admin(
            request=request,
            user=user,
        )

    assert error.value.status_code == 403

    writer.assert_awaited_once_with(
        request,
        action=AuditAction.ACCESS_DENIED,
        outcome=AuditOutcome.DENIED,
        actor_id=user.id,
        reason=AuditReason.INSUFFICIENT_PERMISSIONS,
    )


async def test_admin_dependency_allows_admin(
    audit_context,
):
    request, writer = audit_context

    user = SimpleNamespace(
        role="admin",
        id=uuid4(),
    )

    assert await require_admin(
        request=request,
        user=user,
    ) is user

    writer.assert_not_awaited()


async def test_audit_failure_does_not_allow_access(
    audit_context,
):
    request, writer = audit_context

    writer.return_value = False

    user = SimpleNamespace(
        role="analyst",
        id=uuid4(),
    )

    with pytest.raises(HTTPException) as error:
        await require_admin(
            request=request,
            user=user,
        )

    assert error.value.status_code == 403
    writer.assert_awaited_once()
