"""AEGIS-AI WebSocket lifecycle regression tests."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, PropertyMock

import pytest

from app.api.websocket import ws_alerts
from app.core.alerts import ALERTS_CHANNEL
from app.core.redis_manager import redis_manager


@pytest.fixture
def websocket_env(monkeypatch):
    websocket = AsyncMock()
    redis = MagicMock()
    pubsub = MagicMock()

    pubsub.subscribe = AsyncMock()
    pubsub.unsubscribe = AsyncMock()
    pubsub.aclose = AsyncMock()

    redis.pubsub.return_value = pubsub

    monkeypatch.setattr(
        type(redis_manager),
        "client",
        PropertyMock(return_value=redis),
    )

    return websocket, pubsub


@pytest.mark.asyncio
async def test_normal_disconnect(websocket_env):
    websocket, pubsub = websocket_env

    websocket.receive.return_value = {
        "type": "websocket.disconnect",
        "code": 1000,
    }

    async def listen():
        await asyncio.Future()
        yield {}

    pubsub.listen = listen

    await asyncio.wait_for(
        ws_alerts(websocket),
        timeout=2,
    )

    websocket.accept.assert_awaited_once()
    websocket.receive.assert_awaited_once()
    pubsub.subscribe.assert_awaited_once_with(ALERTS_CHANNEL)
    pubsub.unsubscribe.assert_awaited_once_with(ALERTS_CHANNEL)
    pubsub.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_relay_task_cancelled(websocket_env):
    websocket, pubsub = websocket_env

    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def listen():
        try:
            started.set()
            await asyncio.Future()
            yield {}
        finally:
            cancelled.set()

    async def receive():
        await started.wait()
        return {
            "type": "websocket.disconnect",
            "code": 1000,
        }

    pubsub.listen = listen
    websocket.receive.side_effect = receive

    await asyncio.wait_for(
        ws_alerts(websocket),
        timeout=2,
    )

    assert cancelled.is_set()
    pubsub.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_alert_delivery(websocket_env):
    websocket, pubsub = websocket_env

    payload = '{"severity":"HIGH","source":"test"}'
    delivered = asyncio.Event()

    async def listen():
        yield {
            "type": "message",
            "data": payload,
        }
        await asyncio.Future()

    async def send_text(message):
        delivered.set()

    async def receive():
        await delivered.wait()
        return {
            "type": "websocket.disconnect",
            "code": 1000,
        }

    pubsub.listen = listen
    websocket.send_text.side_effect = send_text
    websocket.receive.side_effect = receive

    await asyncio.wait_for(
        ws_alerts(websocket),
        timeout=2,
    )

    websocket.send_text.assert_awaited_once_with(payload)
    pubsub.unsubscribe.assert_awaited_once_with(ALERTS_CHANNEL)
    pubsub.aclose.assert_awaited_once()
