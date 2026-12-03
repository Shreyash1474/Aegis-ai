"""Authentication API for AEGIS-AI."""

import asyncio
import logging

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.audit_helpers import audit_request
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
    AuditResource,
)
from app.api.auth_deps import (
    require_authenticated_user,
    require_redis,
)
from app.config import settings
from app.core.security.authentication import verify_credentials
from app.core.security.auth_telemetry import record_auth_attempt
from app.core.security.auth_events import persist_auth_signal
from app.core.security.sessions import (
    SESSION_COOKIE_NAME,
    refresh_session_activity,
    session_key,
    create_session,
    get_session_user,
    revoke_session,
)
from app.models.user import User
from app.schemas.auth import (
    AuthenticatedUser,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)


logger = logging.getLogger(__name__)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


def secure_cookie() -> bool:
    return settings.env != "development"


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")

    if not origin:
        raise HTTPException(
            status_code=403,
            detail="Origin required",
        )

    expected = (
        settings.public_origin
        if settings.env == "production"
        else f"{request.url.scheme}://{request.url.netloc}"
    )

    if origin != expected:
        raise HTTPException(
            status_code=403,
            detail="Invalid request origin",
        )



async def observe_authentication(
    redis,
    session_factory,
    *,
    source: str,
    username: str,
    success: bool,
) -> None:
    """Observe verified outcomes without exposing credentials."""

    secret = settings.auth_telemetry_secret

    if not secret:
        return

    try:
        async with asyncio.timeout(0.5):
            features, signals = await record_auth_attempt(
                redis,
                source=source,
                username=username,
                success=success,
                secret=secret,
            )

        if not success and session_factory is not None:
            async with asyncio.timeout(1.0):
                for signal in signals:
                    await persist_auth_signal(
                        redis,
                        session_factory,
                        source=source,
                        signal=signal,
                        features=features,
                    )

    except (
        RedisError,
        SQLAlchemyError,
        TimeoutError,
        ValueError,
    ):
        logger.warning("Authentication telemetry unavailable")


@router.post("/login", response_model=LoginResponse)
async def login(
    credentials: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
):
    try:
        require_same_origin(request)
    except HTTPException:
        await audit_request(
            request,
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.DENIED,
            reason=AuditReason.INVALID_ORIGIN,
        )
        raise

    redis = require_redis()

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    import hashlib

    ip_digest = hashlib.sha256(
        client_ip.encode()
    ).hexdigest()

    rate_key = f"aegis:auth:login-rate:{ip_digest}"

    try:
        async with redis.pipeline(transaction=True) as pipe:
            pipe.incr(rate_key)
            pipe.expire(rate_key, 60, nx=True)
            attempts, _ = await pipe.execute()

        if attempts > 10:
            await audit_request(
                request,
                action=AuditAction.LOGIN,
                outcome=AuditOutcome.DENIED,
                reason=AuditReason.RATE_LIMITED,
            )

            raise HTTPException(
                status_code=429,
                detail="Too many login attempts",
                headers={"Retry-After": "60"},
            )

    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from None

    user = await verify_credentials(
        session,
        credentials.username,
        credentials.password.get_secret_value(),
    )

    await observe_authentication(
        redis,
        getattr(request.app.state, "session_factory", None),
        source=client_ip,
        username=credentials.username,
        success=user is not None,
    )

    if user is None:
        await audit_request(
            request,
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.FAILURE,
            reason=AuditReason.INVALID_CREDENTIALS,
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
        )

    try:
        old_token = request.cookies.get(
            SESSION_COOKIE_NAME
        )

        if old_token:
            await revoke_session(redis, old_token)

        token = await create_session(
            redis,
            user.id,
            user.session_generation,
        )

    except (RedisError, RuntimeError):
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from None

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=secure_cookie(),
        samesite="strict",
        path="/",
    )

    response.headers["Cache-Control"] = "no-store"

    await audit_request(
        request,
        action=AuditAction.LOGIN,
        outcome=AuditOutcome.SUCCESS,
        actor_id=user.id,
        resource_type=AuditResource.USER,
        resource_id=user.id,
    )

    return LoginResponse(
        message="Authentication successful",
        user=AuthenticatedUser.model_validate(user),
    )


@router.get("/me", response_model=AuthenticatedUser)
async def current_user(
    response: Response,
    user: User = Depends(require_authenticated_user),
):
    response.headers["Cache-Control"] = "no-store"

    return AuthenticatedUser.model_validate(user)


@router.get("/session")
async def session_status(
    request: Request,
    response: Response,
    user: User = Depends(require_authenticated_user),
):
    redis = require_redis()
    token = request.cookies.get(SESSION_COOKIE_NAME, "")

    try:
        remaining = await redis.ttl(session_key(token))
    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from None

    if remaining <= 0:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    response.headers["Cache-Control"] = "no-store"

    return {"remaining_seconds": remaining}


@router.post("/activity")
async def session_activity(
    request: Request,
    response: Response,
    user: User = Depends(require_authenticated_user),
):
    require_same_origin(request)

    redis = require_redis()
    token = request.cookies.get(SESSION_COOKIE_NAME, "")

    try:
        remaining = await refresh_session_activity(redis, token)
    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from None

    if remaining is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session",
        )

    response.headers["Cache-Control"] = "no-store"

    return {"remaining_seconds": remaining}


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    request: Request,
    response: Response,
):
    try:
        require_same_origin(request)
    except HTTPException:
        await audit_request(
            request,
            action=AuditAction.LOGOUT,
            outcome=AuditOutcome.DENIED,
            reason=AuditReason.INVALID_ORIGIN,
        )
        raise

    actor_id = None
    token = request.cookies.get(SESSION_COOKIE_NAME)

    if token:
        redis = require_redis()

        try:
            actor_id = await get_session_user(redis, token)
            await revoke_session(redis, token)
        except RedisError:
            raise HTTPException(
                status_code=503,
                detail="Authentication service unavailable",
            ) from None

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=secure_cookie(),
        samesite="strict",
    )

    response.headers["Cache-Control"] = "no-store"

    if actor_id is not None:
        await audit_request(
            request,
            action=AuditAction.LOGOUT,
            outcome=AuditOutcome.SUCCESS,
            actor_id=actor_id,
            resource_type=AuditResource.USER,
            resource_id=actor_id,
        )

    return LogoutResponse(
        message="Logged out successfully"
    )



@router.get("/registration-status")
async def registration_status(response: Response):
    response.headers["Cache-Control"] = "no-store"

    return {
        "enabled": settings.registration_enabled,
    }
