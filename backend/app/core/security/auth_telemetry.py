"""Bounded authentication telemetry for defensive monitoring."""

import hashlib
import hmac
import ipaddress
import secrets

from app.core.detection.auth_behavior import detect_auth_signals

WINDOW_SECONDS = 300
RETENTION_SECONDS = 360
MAX_EVENTS_PER_SOURCE = 256

RECORD_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
local cutoff = now - tonumber(ARGV[1])

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
redis.call('ZADD', KEYS[1], now, ARGV[2])

local count = redis.call('ZCARD', KEYS[1])
local maximum = tonumber(ARGV[3])

if count > maximum then
    redis.call('ZREMRANGEBYRANK', KEYS[1], 0, count - maximum - 1)
end

redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))

return redis.call('ZRANGE', KEYS[1], 0, -1)
"""


def normalize_source(source: str) -> str:
    try:
        address = ipaddress.ip_address(source)

        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                return str(address.ipv4_mapped)

        return str(address)
    except ValueError:
        return "unknown"


def account_identifier(username: str, secret: str) -> str:
    if not secret:
        raise ValueError("Telemetry secret required")

    return hmac.new(
        secret.encode("utf-8"),
        username.strip().lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def summarize_attempts(records: list[str]) -> dict:
    attempts = 0
    failures = 0
    accounts = set()

    for record in records:
        parts = record.split(":", 2)

        if len(parts) != 3:
            continue

        _, outcome, account = parts

        if outcome not in ("success", "failure"):
            continue

        attempts += 1
        failures += int(outcome == "failure")
        accounts.add(account)

    return {
        "auth_attempts_5m": attempts,
        "auth_failures_5m": failures,
        "auth_unique_accounts_5m": len(accounts),
    }


async def record_auth_attempt(
    redis,
    *,
    source: str,
    username: str,
    success: bool,
    secret: str,
):
    source = normalize_source(source)

    source_digest = hashlib.sha256(
        source.encode("utf-8")
    ).hexdigest()

    account = account_identifier(username, secret)
    outcome = "success" if success else "failure"

    member = (
        f"{secrets.token_hex(16)}:{outcome}:{account}"
    )

    key = f"aegis:auth:telemetry:{source_digest}"

    records = await redis.eval(
        RECORD_SCRIPT,
        1,
        key,
        WINDOW_SECONDS,
        member,
        MAX_EVENTS_PER_SOURCE,
        RETENTION_SECONDS,
    )

    features = summarize_attempts(records)

    return features, detect_auth_signals(features)
