"""Authentication and authorization for live security alerts."""

import asyncio
import logging

from fastapi import WebSocket

from app.core.redis_manager import redis_manager
from app.core.security.sessions import (
    SESSION_COOKIE_NAME,
    get_session_user,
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

    expected = f"{scheme}://{websocket.url.netloc}"

    return websocket.headers.get("origin") == expected


async def authorize_alert_socket(
    websocket: WebSocket,
) -> bool:
    """Allow active administrator sessions only."""

    token = websocket.cookies.get(SESSION_COOKIE_NAME)

    if not token:
        return False

    redis = redis_manager.client

    if redis is None:
        return False

    try:
        async with asyncio.timeout(AUTH_TIMEOUT_SECONDS):
            user_id = await get_session_user(redis, token)

            if user_id is None:
                return False

            factory = websocket.app.state.session_factory

            async with factory() as session:
                user = await session.get(User, user_id)

                return bool(
                    user is not None
                    and user.is_active
                    and user.role == "admin"
                )

    except Exception as exc:
        logger.warning(
            "WebSocket authorization unavailable: %s",
            type(exc).__name__,
        )
        return False
