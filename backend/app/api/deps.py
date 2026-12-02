"""
©AngelaMos | 2026
deps.py

FastAPI dependency injection providers for API key
authentication and async database sessions

require_api_key checks the X-API-Key header against
settings.api_key, returning 401 if mismatched or 503
when api_key is unconfigured. get_session yields an
AsyncSession from the app-level session_factory stored
on app.state during lifespan initialization

Connects to:
  config.py  - settings.api_key
  factory.py - app.state.session_factory
  api/       - injected via Depends() in route handlers
"""

import secrets
from collections.abc import AsyncIterator

from fastapi import Header, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """
    Require a configured and valid machine integration API key
    """
    if not settings.api_key:
        raise HTTPException(
            status_code=503,
            detail="Ingestion authentication unavailable",
        )

    if not x_api_key or not secrets.compare_digest(
        x_api_key.encode("utf-8"),
        settings.api_key.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid API key",
        )


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """
    Yield an async database session from
    the application's session factory
    """
    factory = request.app.state.session_factory
    async with factory() as session:
        yield session
