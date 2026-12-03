"""Authenticate infrastructure connectors using scoped credentials."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security.integration_keys import hash_integration_key
from app.models.data_source import DataSource
from app.models.user import User


async def authenticate_connector(
    session: AsyncSession,
    credential: str,
) -> UUID | None:
    """Return the authenticated infrastructure identity."""

    try:
        key_hash = hash_integration_key(credential)
    except ValueError:
        return None

    statement = (
        select(DataSource.id)
        .join(User, User.id == DataSource.owner_id)
        .where(
            DataSource.integration_key_hash == key_hash,
            DataSource.is_active.is_(True),
            User.is_active.is_(True),
            User.role.in_(("admin", "analyst")),
        )
    )

    result = await session.execute(statement)

    return result.scalar_one_or_none()
