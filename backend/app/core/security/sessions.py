"""Server-side authentication sessions for AEGIS-AI."""

from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import time
from uuid import UUID

from redis.asyncio import Redis


SESSION_TTL_SECONDS = 8 * 60 * 60
SESSION_IDLE_SECONDS = 10 * 60
SESSION_COOKIE_NAME = "aegis_session"
SESSION_PREFIX = "aegis:auth:session:v3:"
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
            "expires_at": int(time.time()) + SESSION_TTL_SECONDS,
        })

        created = await redis.set(
            session_key(token),
            payload,
            ex=SESSION_IDLE_SECONDS,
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

        expires_at = payload["expires_at"]

        if type(expires_at) is not int or expires_at <= time.time():
            return None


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


async def refresh_session_activity(
    redis: Redis,
    token: str,
) -> int | None:
    """Extend an existing session without exceeding its absolute lifetime."""

    if not valid_token(token):
        return None

    key = session_key(token)

    async with redis.pipeline(transaction=True) as pipe:
        from redis.exceptions import WatchError

        for _ in range(3):
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)

                if raw is None:
                    return None

                try:
                    payload = json.loads(raw)
                    expires_at = payload["expires_at"]

                    if type(expires_at) is not int:
                        return None

                    remaining = min(
                        SESSION_IDLE_SECONDS,
                        int(expires_at - time.time()),
                    )

                    if remaining <= 0:
                        return None

                except (ValueError, TypeError, KeyError):
                    return None

                pipe.multi()
                pipe.expire(key, remaining)
                updated, = await pipe.execute()

                return remaining if updated else None

            except WatchError:
                continue

    return None
