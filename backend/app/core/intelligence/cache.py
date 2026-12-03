"""AEGIS-AI investigation caching and request coordination."""

import hashlib
import json
import logging
import time
from uuid import uuid4

from redis.exceptions import RedisError, WatchError

from app.config import settings
from app.core.intelligence.analyst import (
    AnalystReport,
    analyze_incident,
    prepare_context,
)
from app.core.redis_manager import redis_manager

logger = logging.getLogger(__name__)

CACHE_TTL = 1800
LOCK_TTL = 90
CACHE_VERSION = "v4"
MAX_REQUESTS_PER_MINUTE = 10
MAX_CACHED_REPORTS = 200
RATE_WINDOW = 60


class InvestigationBusyError(Exception):
    """An investigation is already running."""


class InvestigationRateLimitError(Exception):
    """The global investigation allowance has been reached."""


class InvestigationCacheError(Exception):
    """Investigation coordination is unavailable."""


async def reserve_investigation(client):
    window = int(time.time()) // RATE_WINDOW
    key = f"aegis:investigation:rate:{window}"

    async with client.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, RATE_WINDOW * 2)
        count, _ = await pipe.execute()

    if count > MAX_REQUESTS_PER_MINUTE:
        raise InvestigationRateLimitError()


async def evidence_cache_has_space(client):
    count = 0

    async for key in client.scan_iter(
        match=f"aegis:investigation:{CACHE_VERSION}:*"
    ):
        if isinstance(key, bytes):
            key = key.decode()

        if key.endswith(":lock"):
            continue

        count += 1

        if count >= MAX_CACHED_REPORTS:
            return False

    return True


def evidence_fingerprint(incident):
    payload = {
        "version": CACHE_VERSION,
        "incident_id": incident["incident_id"],
        "data_source_id": incident.get("data_source_id"),
        "event_ids": sorted(incident.get("event_ids", [])),
        "context": prepare_context(incident),
        "model": settings.gemini_model,
        "fallback_model": settings.gemini_fallback_model,
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )

    return hashlib.sha256(serialized.encode()).hexdigest()


async def get_cached_report(client, key):
    raw = await client.get(key)

    if not raw:
        return None

    try:
        result = json.loads(raw)

        if result["provider"] != "gemini":
            return None

        if result["model"] not in {
            settings.gemini_model,
            settings.gemini_fallback_model,
        }:
            return None

        report = AnalystReport.model_validate(result["report"])

        return {
            "provider": "gemini",
            "model": result["model"],
            "report": report.model_dump(),
            "cached": True,
        }

    except (ValueError, KeyError, TypeError):
        await client.delete(key)
        return None


async def analyze_with_cache(incident):
    client = redis_manager.client

    if client is None:
        raise InvestigationCacheError()

    fingerprint = evidence_fingerprint(incident)

    cache_key = f"aegis:investigation:{CACHE_VERSION}:{fingerprint}"
    lock_key = f"{cache_key}:lock"
    token = uuid4().hex

    try:
        cached = await get_cached_report(client, cache_key)

        if cached is not None:
            return cached

        acquired = await client.set(
            lock_key,
            token,
            nx=True,
            ex=LOCK_TTL,
        )

        if not acquired:
            raise InvestigationBusyError()

    except RedisError as exc:
        raise InvestigationCacheError() from exc

    try:
        cached = await get_cached_report(client, cache_key)

        if cached is not None:
            return cached

        await reserve_investigation(client)
        result = await analyze_incident(incident)

        if result["provider"] == "gemini":
            try:
                if await evidence_cache_has_space(client):
                    await client.set(
                        cache_key,
                        json.dumps(result),
                        ex=CACHE_TTL,
                    )
                else:
                    logger.info(
                        "Investigation cache capacity reached"
                    )
            except RedisError:
                logger.warning("Investigation cache write failed")

        return {**result, "cached": False}

    except RedisError as exc:
        raise InvestigationCacheError() from exc

    finally:
        try:
            async with client.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(lock_key)
                    owner = await pipe.get(lock_key)

                    if isinstance(owner, bytes):
                        owner = owner.decode()

                    if owner == token:
                        pipe.multi()
                        pipe.delete(lock_key)
                        await pipe.execute()

                except WatchError:
                    logger.debug(
                        "Investigation lock ownership changed"
                    )
        except RedisError:
            logger.warning("Investigation lock release failed")
