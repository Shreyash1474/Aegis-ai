"""Session authentication dependencies for AEGIS-AI."""

from fastapi import Depends, HTTPException, Request
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.audit_helpers import audit_request
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
)
from app.core.redis_manager import redis_manager
from app.core.security.sessions import (
    SESSION_COOKIE_NAME,
    get_session_identity,
)
from app.models.user import User


def require_redis():
    client = redis_manager.client

    if client is None:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        )

    return client


async def require_authenticated_user(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> User:
    token = request.cookies.get(SESSION_COOKIE_NAME)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
        )

    redis = require_redis()

    try:
        identity = await get_session_identity(redis, token)
    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from None

    if identity is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    user = await session.get(User, identity.user_id)

    if (
        user is None
        or not user.is_active
        or user.session_generation != identity.generation
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    return user


def require_permission(permission):
    """Require a specific permission from an authenticated user."""

    from app.core.security.permissions import has_permission

    async def authorize(
        request: Request,
        user: User = Depends(require_authenticated_user),
    ) -> User:
        if not has_permission(user.role, permission):
            await audit_request(
                request,
                action=AuditAction.ACCESS_DENIED,
                outcome=AuditOutcome.DENIED,
                actor_id=user.id,
                reason=AuditReason.INSUFFICIENT_PERMISSIONS,
            )
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions",
            )

        return user

    return authorize


async def require_admin(
    request: Request,
    user: User = Depends(require_authenticated_user),
) -> User:
    """Restrict an operation to platform administrators."""

    if user.role != "admin":
        await audit_request(
            request,
            action=AuditAction.ACCESS_DENIED,
            outcome=AuditOutcome.DENIED,
            actor_id=user.id,
            reason=AuditReason.INSUFFICIENT_PERMISSIONS,
        )
        raise HTTPException(
            status_code=403,
            detail="Administrator access required",
        )

    return user
