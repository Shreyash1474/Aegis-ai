"""
©AngelaMos | 2026
websocket.py

WebSocket endpoint streaming real-time threat alerts via
Redis pub/sub relay

WS /ws/alerts accepts a client connection, subscribes to
the ALERTS_CHANNEL via a per-client Redis pubsub instance,
and runs two concurrent tasks: _relay forwards published
messages as WebSocket text frames, _receive drains client
messages until disconnect. asyncio.wait with FIRST_
COMPLETED cancels the other task on disconnect, then
unsubscribes and closes the pubsub. Per-client subscribers
ensure correct multi-worker behavior

Connects to:
  core/alerts       - ALERTS_CHANNEL constant
  core/redis_manager- redis_manager.client
"""

import asyncio
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.core.alerts import ALERTS_CHANNEL
from app.core.redis_manager import redis_manager

logger = logging.getLogger(__name__)

router = APIRouter()


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket) -> None:
    """
    Stream real time threat alerts to connected WebSocket clients
    via Redis pub/sub relay.

    Each client gets its own Redis subscriber so this works correctly
    across multiple FastAPI workers.
    """
    await websocket.accept()

    redis = redis_manager.client
    if redis is None:
        await websocket.close(code=1011, reason="Redis not available")
        return

    pubsub = redis.pubsub()
    await pubsub.subscribe(ALERTS_CHANNEL)

    async def _relay() -> None:
        async for message in pubsub.listen():
            if message["type"] == "message":
                await websocket.send_text(message["data"])

    async def _receive() -> None:
        try:
            while True:
                message = await websocket.receive()

                if message["type"] == "websocket.disconnect":
                    break

        except WebSocketDisconnect:
            pass

    relay_task = asyncio.create_task(_relay())
    receive_task = asyncio.create_task(_receive())
    tasks = [relay_task, receive_task]

    try:
        done, _ = await asyncio.wait(
            tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )

        for task in done:
            task.result()

    except WebSocketDisconnect:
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
