"""Authenticated infrastructure management."""

from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import require_same_origin
from app.api.auth_deps import require_permission
from app.api.audit_helpers import audit_request
from app.api.deps import get_session

from app.core.security.permissions import Permission
from app.core.security.integration_keys import (
    generate_integration_key,
    hash_integration_key,
)
from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditResource,
)

from app.models.data_source import DataSource
from app.models.user import User

from app.schemas.data_sources import (
    DataSourceCreate,
    DataSourceResponse,
    DataSourceCredentialResponse,
    DataSourceListResponse,
)


router = APIRouter(
    prefix="/sources",
    tags=["Infrastructure Management"],
)

manage_sources = require_permission(
    Permission.MANAGE_SOURCES
)

MAX_SOURCES_PER_USER = 20


async def owned_source(
    session: AsyncSession,
    source_id: UUID,
    owner_id: UUID,
    *,
    lock: bool = False,
) -> DataSource:
    statement = select(DataSource).where(
        DataSource.id == source_id,
        DataSource.owner_id == owner_id,
    )

    if lock:
        statement = statement.with_for_update()

    result = await session.execute(statement)
    source = result.scalar_one_or_none()

    if source is None:
        raise HTTPException(
            status_code=404,
            detail="Infrastructure not found",
        )

    return source


@router.get("", response_model=DataSourceListResponse)
async def list_sources(
    response: Response,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_sources),
):
    total = await session.scalar(
        select(func.count())
        .select_from(DataSource)
        .where(DataSource.owner_id == actor.id)
    )

    result = await session.execute(
        select(DataSource)
        .where(DataSource.owner_id == actor.id)
        .order_by(
            DataSource.created_at.desc(),
            DataSource.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    response.headers["Cache-Control"] = "no-store"

    return DataSourceListResponse(
        sources=[
            DataSourceResponse.model_validate(source)
            for source in result.scalars().all()
        ],
        total=int(total or 0),
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    status_code=201,
    response_model=DataSourceCredentialResponse,
)
async def create_source(
    body: DataSourceCreate,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_sources),
):
    require_same_origin(request)
    owner_id = actor.id

    owner = await session.scalar(
        select(User)
        .where(User.id == owner_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    if owner is None or not owner.is_active:
        raise HTTPException(
            status_code=401,
            detail="Account unavailable",
        )

    total = await session.scalar(
        select(func.count())
        .select_from(DataSource)
        .where(DataSource.owner_id == owner_id)
    )

    if int(total or 0) >= MAX_SOURCES_PER_USER:
        raise HTTPException(
            status_code=409,
            detail="Infrastructure limit reached",
        )

    key = generate_integration_key()

    source = DataSource(
        owner_id=owner_id,
        name=body.name,
        hostname=body.hostname,
        source_type=body.source_type,
        integration_key_hash=hash_integration_key(key),
        is_active=True,
    )

    session.add(source)
    await session.flush()
    await session.refresh(source)

    summary = DataSourceResponse.model_validate(source)

    await session.commit()

    await audit_request(
        request,
        action=AuditAction.SOURCE_CREATE,
        outcome=AuditOutcome.SUCCESS,
        actor_id=owner_id,
        resource_type=AuditResource.SOURCE,
        resource_id=summary.id,
    )

    response.headers["Cache-Control"] = "no-store"

    return DataSourceCredentialResponse(
        source=summary,
        integration_key=key,
    )


@router.get(
    "/{source_id}",
    response_model=DataSourceResponse,
)
async def get_source(
    source_id: UUID,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_sources),
):
    source = await owned_source(
        session, source_id, actor.id
    )

    response.headers["Cache-Control"] = "no-store"

    return DataSourceResponse.model_validate(source)


@router.post(
    "/{source_id}/rotate",
    response_model=DataSourceCredentialResponse,
)
async def rotate_source_key(
    source_id: UUID,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_sources),
):
    require_same_origin(request)
    owner_id = actor.id

    source = await owned_source(
        session,
        source_id,
        owner_id,
        lock=True,
    )

    key = generate_integration_key()

    source.integration_key_hash = hash_integration_key(key)
    source.is_active = True
    source.last_seen_at = None

    await session.flush()

    summary = DataSourceResponse.model_validate(source)

    await session.commit()

    await audit_request(
        request,
        action=AuditAction.SOURCE_ROTATE,
        outcome=AuditOutcome.SUCCESS,
        actor_id=owner_id,
        resource_type=AuditResource.SOURCE,
        resource_id=source_id,
    )

    response.headers["Cache-Control"] = "no-store"

    return DataSourceCredentialResponse(
        source=summary,
        integration_key=key,
    )


@router.post(
    "/{source_id}/revoke",
    response_model=DataSourceResponse,
)
async def revoke_source_key(
    source_id: UUID,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
    actor: User = Depends(manage_sources),
):
    require_same_origin(request)
    owner_id = actor.id

    source = await owned_source(
        session,
        source_id,
        owner_id,
        lock=True,
    )

    response.headers["Cache-Control"] = "no-store"

    if not source.is_active and source.integration_key_hash is None:
        return DataSourceResponse.model_validate(source)

    source.integration_key_hash = None
    source.is_active = False

    await session.flush()

    summary = DataSourceResponse.model_validate(source)

    await session.commit()

    await audit_request(
        request,
        action=AuditAction.SOURCE_REVOKE,
        outcome=AuditOutcome.SUCCESS,
        actor_id=owner_id,
        resource_type=AuditResource.SOURCE,
        resource_id=source_id,
    )

    return summary
