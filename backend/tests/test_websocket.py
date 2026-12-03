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

    monkeypatch.setattr(
        "app.api.websocket.valid_websocket_origin",
        lambda websocket: True,
    )

    monkeypatch.setattr(
        "app.api.websocket.authorize_alert_socket",
        AsyncMock(return_value=True),
    )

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

    from datetime import datetime, UTC
    from uuid import uuid4
    from app.schemas.websocket import WebSocketAlert

    payload = WebSocketAlert(
        id=uuid4(),
        data_source_id=None,
        timestamp=datetime.now(UTC),
        source_ip="192.0.2.100",
        request_method="GET",
        request_path="/synthetic-test",
        threat_score=0.95,
        severity="HIGH",
        component_scores={"rule": 0.95},
        matched_rules=["SQL_INJECTION"],
        test_tagged=True,
    ).model_dump_json()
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



async def test_cross_origin_rejected(
    websocket_env,
    monkeypatch,
):
    websocket, pubsub = websocket_env

    monkeypatch.setattr(
        "app.api.websocket.valid_websocket_origin",
        lambda websocket: False,
    )

    await ws_alerts(websocket)

    websocket.close.assert_awaited_once_with(code=1008)
    websocket.accept.assert_not_awaited()
    pubsub.subscribe.assert_not_awaited()


async def test_unauthenticated_connection_rejected(
    websocket_env,
    monkeypatch,
):
    websocket, pubsub = websocket_env

    monkeypatch.setattr(
        "app.api.websocket.authorize_alert_socket",
        AsyncMock(return_value=False),
    )

    await ws_alerts(websocket)

    websocket.close.assert_awaited_once_with(code=1008)
    websocket.accept.assert_not_awaited()
    pubsub.subscribe.assert_not_awaited()


async def test_revoked_session_disconnects(
    websocket_env,
    monkeypatch,
):
    websocket, pubsub = websocket_env

    monkeypatch.setattr(
        "app.api.websocket.SESSION_CHECK_INTERVAL",
        0.01,
    )

    monkeypatch.setattr(
        "app.api.websocket.authorize_alert_socket",
        AsyncMock(side_effect=[True, False]),
    )

    async def listen():
        await asyncio.Future()
        yield {}

    async def receive():
        await asyncio.Future()

    pubsub.listen = listen
    websocket.receive.side_effect = receive

    await asyncio.wait_for(
        ws_alerts(websocket),
        timeout=2,
    )

    websocket.accept.assert_awaited_once()

    websocket.close.assert_awaited_once_with(
        code=1008,
        reason="Session no longer authorized",
    )

    pubsub.aclose.assert_awaited_once()


async def test_revoked_session_cannot_receive_alert(
    websocket_env,
    monkeypatch,
):
    websocket, pubsub = websocket_env

    monkeypatch.setattr(
        "app.api.websocket.authorize_alert_socket",
        AsyncMock(side_effect=[True, False]),
    )

    async def listen():
        yield {
            "type": "message",
            "data": "restricted alert",
        }

    async def receive():
        await asyncio.Future()

    pubsub.listen = listen
    websocket.receive.side_effect = receive

    await asyncio.wait_for(
        ws_alerts(websocket),
        timeout=2,
    )

    websocket.send_text.assert_not_awaited()

    websocket.close.assert_awaited_once_with(
        code=1008,
        reason="Session no longer authorized",
    )

    pubsub.aclose.assert_awaited_once()
