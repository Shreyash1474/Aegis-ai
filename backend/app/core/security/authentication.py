"""Credential verification for AEGIS-AI."""

import asyncio
import secrets

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.core.security.accounts import find_user
from app.core.security.passwords import (
    hash_password,
    verify_password,
)

_password_slots = asyncio.Semaphore(2)
_dummy_hash = hash_password(secrets.token_urlsafe(32))


async def verify_credentials(
    session: AsyncSession,
    username: str,
    password: str,
) -> User | None:
    """Authenticate credentials without revealing account existence."""

    if not password or len(password) > 128:
        return None

    try:
        user = await find_user(session, username)
    except ValueError:
        user = None

    password_hash = (
        user.password_hash if user is not None
        else _dummy_hash
    )

    async with _password_slots:
        task = asyncio.create_task(
            asyncio.to_thread(
                verify_password,
                password,
                password_hash,
            )
        )

        try:
            verified = await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise

    if user is None or not verified or not user.is_active:
        return None

    return user
