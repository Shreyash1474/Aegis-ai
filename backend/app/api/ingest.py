"""
©AngelaMos | 2026
ingest.py

Batch log ingestion endpoint for pushing raw log lines
into the detection pipeline

POST /ingest/batch accepts a BatchIngestRequest (list of
raw log line strings), pushes each into the pipeline's
raw_queue via put_nowait, stops on QueueFull, and returns
the count of successfully queued lines. Protected by
require_api_key dependency

Connects to:
  deps.py              - require_api_key
  core/ingestion/
    pipeline.py        - pipeline.raw_queue
  factory.py           - app.state.pipeline
"""

import asyncio

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from app.api.deps import require_api_key

router = APIRouter(prefix="/ingest", tags=["ingest"])


class BatchIngestRequest(BaseModel):
    """
    Payload for bulk log line ingestion
    """

    lines: list[str]


@router.post("/batch", status_code=200, dependencies=[Depends(require_api_key)])
async def ingest_batch(
    body: BatchIngestRequest,
    request: Request,
) -> dict[str, int]:
    """
    Push a batch of raw log lines into the pipeline queue
    """
    pipeline = getattr(request.app.state, "pipeline", None)
    if pipeline is None:
        return {"queued": 0}

    queued = 0
    for line in body.lines:
        try:
            pipeline.raw_queue.put_nowait(line)
            queued += 1
        except asyncio.QueueFull:
            break

    return {"queued": queued}


# Authenticated infrastructure connector ingestion

from datetime import datetime, UTC
from typing import Annotated

from fastapi import Header, HTTPException
from pydantic import ConfigDict, Field, ValidationError
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from redis.exceptions import RedisError

from app.api.sources import get_session
from app.core.redis_manager import redis_manager
from app.core.ingestion.envelope import IngestedLog
from app.core.security.connector_auth import authenticate_connector
from app.models.data_source import DataSource


MAX_CONNECTOR_BODY = 1024 * 1024
MAX_CONNECTOR_BATCHES = 60

ConnectorLine = Annotated[
    str, Field(min_length=1, max_length=8192)
]


class ConnectorBatchRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    lines: list[ConnectorLine] = Field(
        min_length=1,
        max_length=100,
    )


@router.post("/connector", status_code=202)
async def ingest_connector(
    request: Request,
    session: AsyncSession = Depends(get_session),
    integration_key: str = Header(
        default="",
        alias="X-Integration-Key",
    ),
) -> dict[str, int]:

    source_id = await authenticate_connector(
        session, integration_key
    )

    if source_id is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid integration credential",
        )

    pipeline = getattr(request.app.state, "pipeline", None)

    if pipeline is None or pipeline.raw_queue.full():
        raise HTTPException(
            status_code=503,
            detail="Ingestion temporarily unavailable",
            headers={"Retry-After": "5"},
        )

    redis = redis_manager.client

    if redis is None:
        raise HTTPException(
            status_code=503,
            detail="Ingestion temporarily unavailable",
        )

    rate_key = f"aegis:connector:rate:{source_id}"

    try:
        async with redis.pipeline(transaction=True) as transaction:
            transaction.incr(rate_key)
            transaction.expire(rate_key, 60, nx=True)
            count, _ = await transaction.execute()

    except RedisError:
        raise HTTPException(
            status_code=503,
            detail="Ingestion temporarily unavailable",
        )

    if count > MAX_CONNECTOR_BATCHES:
        raise HTTPException(
            status_code=429,
            detail="Connector rate limit exceeded",
            headers={"Retry-After": "60"},
        )

    if (
        request.headers.get("content-type", "")
        .split(";")[0].strip().lower()
        != "application/json"
    ):
        raise HTTPException(
            status_code=415,
            detail="Expected application/json",
        )

    raw = bytearray()

    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_CONNECTOR_BODY:
            raise HTTPException(
                status_code=413,
                detail="Connector payload too large",
            )

        raw.extend(chunk)

    try:
        body = ConnectorBatchRequest.model_validate_json(raw)
    except ValidationError:
        raise HTTPException(
            status_code=422,
            detail="Invalid connector log batch",
        )

    # Recheck credentials after receiving the request body.
    confirmed = await authenticate_connector(
        session, integration_key
    )

    if confirmed != source_id:
        raise HTTPException(
            status_code=401,
            detail="Invalid integration credential",
        )

    await session.execute(
        update(DataSource)
        .where(DataSource.id == source_id)
        .values(last_seen_at=datetime.now(UTC))
    )

    await session.commit()

    queued = 0

    for line in body.lines:
        try:
            pipeline.raw_queue.put_nowait(
                IngestedLog(
                    line=line,
                    data_source_id=source_id,
                )
            )
            queued += 1

        except asyncio.QueueFull:
            break

    if queued == 0:
        raise HTTPException(
            status_code=503,
            detail="Ingestion queue temporarily full",
            headers={"Retry-After": "5"},
        )

    return {
        "received": len(body.lines),
        "queued": queued,
        "remaining": len(body.lines) - queued,
    }
