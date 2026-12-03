"""
©AngelaMos | 2026

AEGIS-AI authenticated WebSocket alert stream.

Validates origin and administrator sessions before accepting
connections. Rechecks authorization during alert delivery
and periodically while connected.
"""

import asyncio
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from pydantic import ValidationError

from app.schemas.websocket import WebSocketAlert
from app.core.alerts import ALERTS_CHANNEL
from app.core.redis_manager import redis_manager
from app.core.security.websocket_auth import (
    SESSION_CHECK_INTERVAL,
    authorize_alert_socket,
    valid_websocket_origin,
)

logger = logging.getLogger(__name__)

router = APIRouter()


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket) -> None:
    """Stream live alerts to authorized workspace sessions."""

    if not valid_websocket_origin(websocket):
        await websocket.close(code=1008)
        return

    if not await authorize_alert_socket(websocket):
        await websocket.close(code=1008)
        return

    redis = redis_manager.client

    if redis is None:
        await websocket.close(code=1011)
        return

    await websocket.accept()

    pubsub = redis.pubsub()
    tasks = []
    authorization_lock = asyncio.Lock()

    async def check_authorization():
        async with authorization_lock:
            return await authorize_alert_socket(websocket)

    async def _relay():
        async for message in pubsub.listen():
            if message["type"] != "message":
                continue

            if not await check_authorization():
                return "unauthorized"

            try:
                alert = WebSocketAlert.model_validate_json(
                    message["data"]
                )
            except (ValidationError, TypeError, ValueError):
                continue

            async with authorization_lock:
                allowed = await authorize_alert_socket(
                    websocket,
                    alert=alert,
                )

            if not allowed:
                continue

            await websocket.send_text(alert.model_dump_json())

    async def _receive():
        while True:
            message = await websocket.receive()

            if message["type"] == "websocket.disconnect":
                return "disconnected"

    async def _monitor_session():
        while True:
            await asyncio.sleep(SESSION_CHECK_INTERVAL)

            if not await check_authorization():
                return "unauthorized"

    try:
        await pubsub.subscribe(ALERTS_CHANNEL)

        tasks = [
            asyncio.create_task(_relay()),
            asyncio.create_task(_receive()),
            asyncio.create_task(_monitor_session()),
        ]

        done, pending = await asyncio.wait(
            tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )

        for task in pending:
            task.cancel()

        await asyncio.gather(
            *pending,
            return_exceptions=True,
        )

        results = [task.result() for task in done]

        if (
            "unauthorized" in results
            and "disconnected" not in results
        ):
            await websocket.close(
                code=1008,
                reason="Session no longer authorized",
            )

    except WebSocketDisconnect:
        pass

    except Exception as exc:
        logger.warning(
            "WebSocket stream interrupted: %s",
            type(exc).__name__,
        )

        try:
            await websocket.close(code=1011)
        except (RuntimeError, WebSocketDisconnect):
            pass

    finally:
        for task in tasks:
            if not task.done():
                task.cancel()

        await asyncio.gather(
            *tasks,
            return_exceptions=True,
        )

        try:
            await pubsub.unsubscribe(ALERTS_CHANNEL)
        finally:
            await pubsub.aclose()

        logger.debug("WebSocket client disconnected")
