"""Secure account registration endpoints."""

import asyncio
import hashlib

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import require_same_origin
from app.api.audit_helpers import audit_request
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
    AuditResource,
)
from app.api.auth_deps import require_redis
from app.api.deps import get_session
from app.config import settings
from app.core.security.registration import (
    RegistrationConflict,
    register_account,
)
from app.schemas.auth import (
    RegistrationRequest,
    RegistrationResponse,
)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)

registration_slots = asyncio.Semaphore(1)


@router.post(
    "/register",
    response_model=RegistrationResponse,
    status_code=201,
)
async def register(
    data: RegistrationRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
):
    try:
        require_same_origin(request)
    except HTTPException:
        await audit_request(
            request,
            action=AuditAction.REGISTER,
            outcome=AuditOutcome.DENIED,
            reason=AuditReason.INVALID_ORIGIN,
        )
        raise

    if not settings.registration_enabled:
        await audit_request(
            request,
            action=AuditAction.REGISTER,
            outcome=AuditOutcome.DENIED,
            reason=AuditReason.REGISTRATION_DISABLED,
        )
        raise HTTPException(
            status_code=403,
            detail="Public registration is currently disabled.",
        )

    redis = require_redis()

    client_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    digest = hashlib.sha256(
        client_ip.encode()
    ).hexdigest()

    rate_key = f"aegis:auth:register-rate:{digest}"

    try:
        async with redis.pipeline(transaction=True) as pipe:
            pipe.incr(rate_key)
            pipe.expire(rate_key, 3600, nx=True)
            attempts, _ = await pipe.execute()

    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Registration service unavailable.",
        ) from None

    if attempts > settings.registration_rate_limit:
        await audit_request(
            request,
            action=AuditAction.REGISTER,
            outcome=AuditOutcome.DENIED,
            reason=AuditReason.RATE_LIMITED,
        )
        raise HTTPException(
            status_code=429,
            detail="Too many registration attempts.",
            headers={"Retry-After": "3600"},
        )

    try:
        await asyncio.wait_for(
            registration_slots.acquire(),
            timeout=1,
        )

    except TimeoutError:
        raise HTTPException(
            status_code=503,
            detail="Registration service busy. Try again.",
            headers={"Retry-After": "5"},
        ) from None

    try:
        task = asyncio.create_task(
            register_account(session, data)
        )

        try:
            user = await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.gather(
                task,
                return_exceptions=True,
            )
            raise

    except RegistrationConflict:
        await audit_request(
            request,
            action=AuditAction.REGISTER,
            outcome=AuditOutcome.FAILURE,
            reason=AuditReason.REGISTRATION_CONFLICT,
        )
        raise HTTPException(
            status_code=409,
            detail="Unable to register with these account details.",
        ) from None

    except ValueError:
        await audit_request(
            request,
            action=AuditAction.REGISTER,
            outcome=AuditOutcome.FAILURE,
            reason=AuditReason.INVALID_DETAILS,
        )
        raise HTTPException(
            status_code=400,
            detail="Invalid registration details.",
        ) from None

    finally:
        registration_slots.release()

    await audit_request(
        request,
        action=AuditAction.REGISTER,
        outcome=AuditOutcome.SUCCESS,
        resource_type=AuditResource.USER,
        resource_id=user.id,
    )

    response.headers["Cache-Control"] = "no-store"

    return RegistrationResponse(
        message=(
            "Account created. Activation is required "
            "before signing in."
        ),
    )
