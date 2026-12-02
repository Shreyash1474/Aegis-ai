"""Server-side authentication sessions for AEGIS-AI."""

from dataclasses import dataclass
import hashlib
import json
import re
import secrets
from uuid import UUID

from redis.asyncio import Redis


SESSION_TTL_SECONDS = 8 * 60 * 60
SESSION_COOKIE_NAME = "aegis_session"
SESSION_PREFIX = "aegis:auth:session:v2:"
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


def valid_token(token: str) -> bool:
    return TOKEN_PATTERN.fullmatch(token) is not None


def session_key(token: str) -> str:
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    return SESSION_PREFIX + digest


@dataclass(frozen=True)
class SessionIdentity:
    user_id: UUID
    generation: int


async def create_session(
    redis: Redis,
    user_id: UUID,
    generation: int,
) -> str:
    """Create an expiring session with a random bearer token."""

    for _ in range(3):
        token = secrets.token_urlsafe(32)

        payload = json.dumps({
            "user_id": str(user_id),
            "generation": generation,
        })

        created = await redis.set(
            session_key(token),
            payload,
            ex=SESSION_TTL_SECONDS,
            nx=True,
        )

        if created:
            return token

    raise RuntimeError("Unable to allocate session")


async def get_session_identity(
    redis: Redis,
    token: str,
) -> SessionIdentity | None:
    """Resolve a valid session to its user identity."""

    if not valid_token(token):
        return None

    raw = await redis.get(session_key(token))

    if raw is None:
        return None

    try:
        payload = json.loads(raw)
        generation = payload["generation"]

        if type(generation) is not int or generation < 1:
            return None

        return SessionIdentity(
            user_id=UUID(payload["user_id"]),
            generation=generation,
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


async def get_session_user(
    redis: Redis,
    token: str,
) -> UUID | None:
    identity = await get_session_identity(redis, token)
    return identity.user_id if identity else None


async def revoke_session(
    redis: Redis,
    token: str,
) -> None:
    """Invalidate an existing session."""

    if valid_token(token):
        await redis.delete(session_key(token))
