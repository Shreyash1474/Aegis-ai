"""Administrative operation audit regression tests."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi import BackgroundTasks, HTTPException

from app.api import models_api, incidents
from app.core.intelligence import cache
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
    AuditResource,
    sanitize_source_ip,
    write_audit_event,
)


@pytest.fixture
def admin_context():
    user = SimpleNamespace(
        id=uuid4(),
        role="admin",
        is_active=True,
    )

    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                session_factory=object(),
            )
        ),
        client=SimpleNamespace(
            host="192.0.2.10",
        ),
    )

    return request, user


async def test_retraining_acceptance_audited(
    monkeypatch,
    admin_context,
):
    request, user = admin_context

    writer = AsyncMock(return_value=True)

    monkeypatch.setattr(
        models_api,
        "audit_request",
        writer,
    )

    tasks = BackgroundTasks()

    result = await models_api.retrain(
        request=request,
        background_tasks=tasks,
        user=user,
    )

    assert result["status"] == "accepted"
    assert len(tasks.tasks) == 1

    writer.assert_awaited_once_with(
        request,
        action=AuditAction.MODEL_RETRAIN,
        outcome=AuditOutcome.ACCEPTED,
        actor_id=user.id,
        resource_type=AuditResource.MODEL,
        resource_id=UUID(result["job_id"]),
    )


async def test_retraining_unavailable_audited(
    monkeypatch,
    admin_context,
):
    request, user = admin_context

    request.app.state.session_factory = None

    writer = AsyncMock(return_value=False)

    monkeypatch.setattr(
        models_api,
        "audit_request",
        writer,
    )

    tasks = BackgroundTasks()

    result = await models_api.retrain(
        request=request,
        background_tasks=tasks,
        user=user,
    )

    assert result.status_code == 503
    assert len(tasks.tasks) == 0

    writer.assert_awaited_once_with(
        request,
        action=AuditAction.MODEL_RETRAIN,
        outcome=AuditOutcome.FAILURE,
        actor_id=user.id,
        reason=AuditReason.SERVICE_UNAVAILABLE,
    )


@pytest.mark.parametrize(
    "error,status,outcome,reason",
    [
        (
            None,
            200,
            AuditOutcome.SUCCESS,
            None,
        ),
        (
            cache.InvestigationRateLimitError,
            429,
            AuditOutcome.DENIED,
            AuditReason.RATE_LIMITED,
        ),
        (
            cache.InvestigationCacheError,
            503,
            AuditOutcome.FAILURE,
            AuditReason.SERVICE_UNAVAILABLE,
        ),
    ],
)
async def test_investigation_auditing(
    monkeypatch,
    admin_context,
    error,
    status,
    outcome,
    reason,
):
    request, user = admin_context

    incident_id = "0123456789abcdef"

    incident = {
        "incident_id": incident_id,
        "risk_score": 85,
        "severity": "HIGH",
        "event_count": 3,
        "synthetic_event_count": 3,
        "evidence_origin": "synthetic",
        "matched_rules": ["SQL_INJECTION"],
    }

    monkeypatch.setattr(
        incidents,
        "correlate_events",
        lambda *args, **kwargs: [incident],
    )

    result = MagicMock()
    result.scalars.return_value.all.return_value = []

    session = AsyncMock()
    session.execute.return_value = result

    analyzer = AsyncMock(
        return_value={
            "provider": "gemini",
            "report": {},
            "cached": True,
        }
    )

    if error is not None:
        analyzer.side_effect = error()

    monkeypatch.setattr(
        cache,
        "analyze_with_cache",
        analyzer,
    )

    writer = AsyncMock(return_value=True)

    monkeypatch.setattr(
        incidents,
        "audit_request",
        writer,
    )

    arguments = {
        "incident_id": incident_id,
        "request": request,
        "user": user,
        "session": session,
        "window_minutes": 15,
        "min_events": 2,
        "limit": 500,
    }

    if error is None:
        response = await incidents.analyze_security_incident(
            **arguments
        )

        assert response["incident_id"] == incident_id
        assert response["cached"] is True

    else:
        with pytest.raises(HTTPException) as exc:
            await incidents.analyze_security_incident(
                **arguments
            )

        assert exc.value.status_code == status

    expected = {
        "action": AuditAction.INCIDENT_ANALYZE,
        "outcome": outcome,
        "actor_id": user.id,
        "resource_type": AuditResource.INCIDENT,
        "resource_id": incident_id,
    }

    if reason is not None:
        expected["reason"] = reason

    writer.assert_awaited_once_with(
        request,
        **expected,
    )


@pytest.mark.parametrize(
    "identifier,valid",
    [
        ("0123456789abcdef", True),
        ("abcdef0123456789", True),
        ("0123456789ABCDEF", False),
        ("invalid-incident", False),
        ("a" * 17, False),
        ("a" * 15, False),
        ("a" * 16 + "\n", False),
        (uuid4(), False),
    ],
)
async def test_incident_identifier_validation(
    identifier,
    valid,
):
    session = MagicMock()
    session.commit = AsyncMock()

    context = MagicMock()
    context.__aenter__ = AsyncMock(
        return_value=session
    )
    context.__aexit__ = AsyncMock(
        return_value=False
    )

    factory = MagicMock(return_value=context)

    result = await write_audit_event(
        factory,
        action=AuditAction.INCIDENT_ANALYZE,
        outcome=AuditOutcome.SUCCESS,
        resource_type=AuditResource.INCIDENT,
        resource_id=identifier,
    )

    assert result is valid

    if valid:
        event = session.add.call_args.args[0]

        assert event.resource_id == identifier
        assert event.resource_type == "incident"

        session.commit.assert_awaited_once()

    else:
        session.add.assert_not_called()
        session.commit.assert_not_awaited()


@pytest.mark.parametrize(
    "source",
    [
        "fe80::1%eth0",
        "fe80::1%arbitrary-zone",
        "fe80::1%" + "x" * 100,
    ],
)
def test_scoped_ipv6_rejected(source):
    assert sanitize_source_ip(source) is None
