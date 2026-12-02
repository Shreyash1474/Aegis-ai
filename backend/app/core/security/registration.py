"""Secure user registration for AEGIS-AI."""

import re

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security.accounts import (
    create_user,
    normalize_username,
)
from app.models.user import User
from app.schemas.auth import RegistrationRequest


EMAIL_PATTERN = re.compile(
    r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
)


class RegistrationConflict(ValueError):
    """Account identifiers are already registered."""


def normalize_email(email: str) -> str:
    email = email.strip().lower()

    if len(email) > 254:
        raise ValueError("Invalid email address.")

    if not EMAIL_PATTERN.fullmatch(email):
        raise ValueError("Invalid email address.")

    local, domain = email.rsplit("@", 1)

    if (
        len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or any(len(label) > 63 for label in domain.split("."))
    ):
        raise ValueError("Invalid email address.")

    return email


def normalize_full_name(name: str) -> str:
    name = " ".join(name.split())

    if not 2 <= len(name) <= 120:
        raise ValueError("Invalid full name.")

    if not name.isprintable():
        raise ValueError("Invalid full name.")

    return name


async def register_account(
    session: AsyncSession,
    data: RegistrationRequest,
) -> User:
    """Provision a restricted, unverified analyst account."""

    username = normalize_username(data.username)
    email = normalize_email(data.email)
    full_name = normalize_full_name(data.full_name)

    password = data.password.get_secret_value()
    confirmation = data.confirm_password.get_secret_value()

    if password != confirmation:
        raise ValueError("Passwords do not match.")

    existing = await session.execute(
        select(User.id).where(
            (User.username == username)
            | (User.email == email)
        ).limit(1)
    )

    if existing.scalar_one_or_none() is not None:
        raise RegistrationConflict(
            "Unable to register with these account details."
        )

    try:
        user = await create_user(
            session,
            username=username,
            password=password,
            role="analyst",
        )

        user.full_name = full_name
        user.email = email
        user.email_verified = False

        # Activation requires a separate trusted process.
        user.is_active = False

        await session.flush()
        await session.commit()

    except IntegrityError:
        await session.rollback()

        raise RegistrationConflict(
            "Unable to register with these account details."
        ) from None

    return user
