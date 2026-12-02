"""Secure account provisioning for AEGIS-AI."""

import asyncio
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.core.security.passwords import hash_password

USERNAME_PATTERN = re.compile(r"[a-z0-9_.-]{3,64}")
VALID_ROLES = frozenset({"admin", "analyst", "demo"})


def normalize_username(username: str) -> str:
    username = username.strip().lower()

    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError(
            "Username must contain 3-64 valid characters."
        )

    return username


async def find_user(
    session: AsyncSession,
    username: str,
) -> User | None:
    username = normalize_username(username)

    result = await session.execute(
        select(User).where(User.username == username)
    )

    return result.scalar_one_or_none()


async def create_user(
    session: AsyncSession,
    username: str,
    password: str,
    role: str = "analyst",
) -> User:
    username = normalize_username(username)

    if role not in VALID_ROLES:
        raise ValueError("Invalid account role.")

    if await find_user(session, username) is not None:
        raise ValueError("Username already exists.")

    password_hash = await asyncio.to_thread(
        hash_password,
        password,
    )

    user = User(
        username=username,
        password_hash=password_hash,
        role=role,
        is_active=True,
    )

    session.add(user)
    await session.flush()

    return user
