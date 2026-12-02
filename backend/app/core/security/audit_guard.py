"""Resource protection for repetitive security audit events."""

import asyncio
import hashlib
import json

from redis.exceptions import RedisError

from app.core.security.audit import (
    AuditOutcome,
    sanitize_source_ip,
)

AUDIT_WINDOW_SECONDS = 60
AUDIT_MAX_WRITES = 120
AUDIT_DUPLICATE_SECONDS = 30

AUDIT_GLOBAL_KEY = "aegis:audit:guard:global:v1"
AUDIT_METRICS_KEY = "aegis:audit:guard:metrics:v1"
AUDIT_DUPLICATE_PREFIX = "aegis:audit:guard:duplicate:v1:"

AUDIT_GUARD_SCRIPT = """
local count = tonumber(redis.call('GET', KEYS[1]) or '0')

if count >= tonumber(ARGV[1]) then
    redis.call('HINCRBY', KEYS[3], 'rate_limited', 1)
    return 0
end

if redis.call('EXISTS', KEYS[2]) == 1 then
    redis.call('HINCRBY', KEYS[3], 'duplicates', 1)
    return 0
end

local current = redis.call('INCR', KEYS[1])

if current == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[2])
end

redis.call('SET', KEYS[2], '1', 'EX', ARGV[3])

return 1
"""


async def allow_audit_write(
    redis,
    *,
    action,
    outcome,
    actor_id=None,
    source_ip=None,
    reason=None,
    resource_type=None,
    resource_id=None,
) -> bool:
    """Bound repetitive audit writes without changing access decisions."""

    if outcome not in (
        AuditOutcome.FAILURE,
        AuditOutcome.DENIED,
    ):
        return True

    if redis is None:
        return False

    fingerprint = json.dumps(
        [
            str(action),
            str(outcome),
            str(actor_id or ""),
            sanitize_source_ip(source_ip) or "unknown",
            str(reason or ""),
            str(resource_type or ""),
            str(resource_id or ""),
        ],
        separators=(",", ":"),
    )

    digest = hashlib.sha256(
        fingerprint.encode("utf-8")
    ).hexdigest()

    duplicate_key = AUDIT_DUPLICATE_PREFIX + digest

    try:
        async with asyncio.timeout(0.25):
            result = await redis.eval(
                AUDIT_GUARD_SCRIPT,
                3,
                AUDIT_GLOBAL_KEY,
                duplicate_key,
                AUDIT_METRICS_KEY,
                AUDIT_MAX_WRITES,
                AUDIT_WINDOW_SECONDS,
                AUDIT_DUPLICATE_SECONDS,
            )

        return result == 1

    except (RedisError, TimeoutError):
        return False


async def get_audit_suppression_metrics(redis):
    """Return cumulative Redis-confirmed suppression counts."""

    if redis is None:
        return None

    try:
        async with asyncio.timeout(0.25):
            values = await redis.hgetall(AUDIT_METRICS_KEY)

        duplicates = int(values.get("duplicates", 0))
        rate_limited = int(values.get("rate_limited", 0))

        if duplicates < 0 or rate_limited < 0:
            return None

        return {
            "duplicates": duplicates,
            "rate_limited": rate_limited,
            "total_suppressed": duplicates + rate_limited,
        }

    except (RedisError, TimeoutError, ValueError, TypeError):
        return None
