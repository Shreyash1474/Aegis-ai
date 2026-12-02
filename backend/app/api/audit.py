"""Protected, read-only security audit endpoints."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth_deps import require_permission
from app.api.deps import get_session
from app.core.redis_manager import redis_manager
from app.core.security.audit_guard import get_audit_suppression_metrics
from app.core.security.audit import AuditAction, AuditOutcome
from app.core.security.permissions import Permission
from app.models.audit_event import AuditEvent
from app.schemas.audit import (
    AuditEventResponse,
    AuditListResponse,
    AuditSummaryResponse,
    AuditSuppressionResponse,
)


router = APIRouter(
    prefix="/audit",
    tags=["Security Audit"],
    dependencies=[
        Depends(
            require_permission(Permission.VIEW_AUDIT_LOGS)
        )
    ],
)


@router.get("/events", response_model=AuditListResponse)
async def list_audit_events(
    response: Response,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    hours: int = Query(168, ge=1, le=2160),
    action: AuditAction | None = Query(None),
    outcome: AuditOutcome | None = Query(None),
) -> AuditListResponse:

    cutoff = datetime.now(timezone.utc) - timedelta(
        hours=hours
    )

    filters = [AuditEvent.created_at >= cutoff]

    if action is not None:
        filters.append(AuditEvent.action == action.value)

    if outcome is not None:
        filters.append(AuditEvent.outcome == outcome.value)

    total = await session.scalar(
        select(func.count())
        .select_from(AuditEvent)
        .where(*filters)
    )

    result = await session.execute(
        select(AuditEvent)
        .where(*filters)
        .order_by(
            AuditEvent.created_at.desc(),
            AuditEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    events = result.scalars().all()

    response.headers["Cache-Control"] = "no-store"

    return AuditListResponse(
        events=[
            AuditEventResponse.model_validate(event)
            for event in events
        ],
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=AuditSummaryResponse)
async def get_audit_summary(
    response: Response,
    session: AsyncSession = Depends(get_session),
    hours: int = Query(168, ge=1, le=2160),
) -> AuditSummaryResponse:

    cutoff = datetime.now(timezone.utc) - timedelta(
        hours=hours
    )

    result = await session.execute(
        select(
            AuditEvent.action,
            AuditEvent.outcome,
            func.count(),
        )
        .where(AuditEvent.created_at >= cutoff)
        .group_by(
            AuditEvent.action,
            AuditEvent.outcome,
        )
    )

    by_action: dict[str, int] = {}

    outcomes = {
        "success": 0,
        "failure": 0,
        "denied": 0,
        "accepted": 0,
    }

    failed_logins = 0
    access_denied = 0

    for action, outcome, count in result.all():
        by_action[action] = (
            by_action.get(action, 0) + count
        )

        outcomes[outcome] += count

        if action == "auth.login" and outcome == "failure":
            failed_logins += count

        if (
            action == "auth.access_denied"
            and outcome == "denied"
        ):
            access_denied += count

    response.headers["Cache-Control"] = "no-store"

    return AuditSummaryResponse(
        total=sum(outcomes.values()),
        successful=outcomes["success"],
        failed=outcomes["failure"],
        denied=outcomes["denied"],
        accepted=outcomes["accepted"],
        failed_logins=failed_logins,
        access_denied=access_denied,
        by_action=by_action,
    )


@router.get(
    "/suppression",
    response_model=AuditSuppressionResponse,
)
async def get_audit_suppression(
    response: Response,
) -> AuditSuppressionResponse:
    """Return cumulative Redis-confirmed audit suppression metrics."""

    response.headers["Cache-Control"] = "no-store"

    metrics = await get_audit_suppression_metrics(
        redis_manager.client
    )

    if metrics is None:
        return AuditSuppressionResponse(
            available=False,
        )

    return AuditSuppressionResponse(
        available=True,
        **metrics,
    )
