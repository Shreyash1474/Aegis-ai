"""Administrator account management endpoints."""

from datetime import datetime
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
    Query,
)
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import require_same_origin
from app.api.auth_deps import require_permission
from app.api.audit_helpers import audit_request
from app.api.deps import get_session
from app.core.security.permissions import Permission
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditResource,
)
from app.models.user import User


router = APIRouter(
    prefix="/users",
    tags=["Account Management"],
)

manage_users = require_permission(
    Permission.MANAGE_USERS
)


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    full_name: str | None
    email: str | None
    role: str
    is_active: bool
    email_verified: bool
    created_at: datetime


class UserListResponse(BaseModel):
    users: list[UserSummary]
    total: int
    limit: int
    offset: int


@router.get("", response_model=UserListResponse)
async def list_users(
    response: Response,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_users),
):
    total = await session.scalar(
        select(func.count()).select_from(User)
    )

    result = await session.execute(
        select(User)
        .order_by(User.created_at.desc(), User.id.desc())
        .offset(offset)
        .limit(limit)
    )

    response.headers["Cache-Control"] = "no-store"

    return UserListResponse(
        users=[
            UserSummary.model_validate(user)
            for user in result.scalars().all()
        ],
        total=int(total or 0),
        limit=limit,
        offset=offset,
    )


async def change_account_status(
    request: Request,
    response: Response,
    user_id: UUID,
    active: bool,
    session: AsyncSession,
    actor: User,
) -> UserSummary:
    require_same_origin(request)

    result = await session.execute(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
    )

    target = result.scalar_one_or_none()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Account not found",
        )

    if target.id == actor.id or target.role != "analyst":
        raise HTTPException(
            status_code=403,
            detail="Only analyst accounts can be managed",
        )

    response.headers["Cache-Control"] = "no-store"

    if target.is_active == active:
        return UserSummary.model_validate(target)

    target.is_active = active
    target.session_generation += 1

    await session.flush()

    summary = UserSummary.model_validate(target)

    await session.commit()

    await audit_request(
        request,
        action=(
            AuditAction.USER_ACTIVATE
            if active
            else AuditAction.USER_DEACTIVATE
        ),
        outcome=AuditOutcome.SUCCESS,
        actor_id=actor.id,
        resource_type=AuditResource.USER,
        resource_id=user_id,
    )

    return summary


@router.post(
    "/{user_id}/activate",
    response_model=UserSummary,
)
async def activate_user(
    user_id: UUID,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_users),
):
    return await change_account_status(
        request, response, user_id,
        True, session, actor,
    )


@router.post(
    "/{user_id}/deactivate",
    response_model=UserSummary,
)
async def deactivate_user(
    user_id: UUID,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_users),
):
    return await change_account_status(
        request, response, user_id,
        False, session, actor,
    )
