"""Authentication and authorization for live security alerts."""

import asyncio
import logging

from fastapi import WebSocket
from sqlalchemy import select

from app.models.threat_event import ThreatEvent
from app.schemas.websocket import WebSocketAlert
from app.core.security.workspace import workspace_filter

from app.config import settings
from app.core.redis_manager import redis_manager
from app.core.security.sessions import (
    SESSION_COOKIE_NAME,
    get_session_identity,
)
from app.models.user import User

logger = logging.getLogger(__name__)

SESSION_CHECK_INTERVAL = 5
AUTH_TIMEOUT_SECONDS = 3


def valid_websocket_origin(websocket: WebSocket) -> bool:
    """Reject cross-origin and missing-origin connections."""

    scheme = {
        "ws": "http",
        "wss": "https",
    }.get(websocket.url.scheme)

    if scheme is None:
        return False

    expected = (
        settings.public_origin
        if settings.env == "production"
        else f"{scheme}://{websocket.url.netloc}"
    )

    return websocket.headers.get("origin") == expected


async def authorize_alert_socket(
    websocket: WebSocket,
    alert: WebSocketAlert | None = None,
) -> bool:
    """Authorize active sessions and workspace alert access."""

    token = websocket.cookies.get(SESSION_COOKIE_NAME)

    if not token:
        return False

    redis = redis_manager.client

    if redis is None:
        return False

    try:
        async with asyncio.timeout(AUTH_TIMEOUT_SECONDS):
            identity = await get_session_identity(redis, token)

            if identity is None:
                return False

            factory = websocket.app.state.session_factory

            async with factory() as session:
                user = await session.get(User, identity.user_id)

                authorized = bool(
                    user is not None
                    and user.is_active
                    and user.role in ("admin", "analyst")
                    and user.session_generation == identity.generation
                )

                if not authorized:
                    return False

                if alert is None:
                    return True

                statement = select(ThreatEvent.id).where(
                    ThreatEvent.id == alert.id,
                    ThreatEvent.data_source_id == alert.data_source_id,
                    workspace_filter(user),
                )

                return (
                    await session.scalar(statement)
                ) is not None

    except Exception as exc:
        logger.warning(
            "WebSocket authorization unavailable: %s",
            type(exc).__name__,
        )
        return False
