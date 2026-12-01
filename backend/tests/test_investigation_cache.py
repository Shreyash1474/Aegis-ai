"""Regression tests for AEGIS-AI investigation caching."""

import asyncio
import json
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import fakeredis.aioredis
import pytest

from app.core.intelligence import cache
from app.core.intelligence.analyst import fallback_report


INCIDENT = {
    "incident_id": "test-incident",
    "event_ids": ["event-1", "event-2"],
    "event_count": 2,
    "risk_score": 90,
    "severity": "CRITICAL",
    "matched_rules": ["SQL_INJECTION"],
    "targeted_paths": ["/search"],
    "mitre_attack": [{"technique_id": "T1190"}],
    "risk_breakdown": {
        "base_score": 85,
        "frequency_bonus": 5,
        "diversity_bonus": 0,
    },
    "synthetic_event_count": 2,
    "evidence_origin": "synthetic",
}


def gemini_result():
    return {
        "provider": "gemini",
        "model": cache.settings.gemini_model,
        "report": fallback_report(INCIDENT).model_dump(),
    }


@pytest.fixture
async def redis_client():
    client = fakeredis.aioredis.FakeRedis()

    from types import SimpleNamespace

    try:
        with patch.object(
            cache,
            "redis_manager",
            SimpleNamespace(client=client),
        ):
            yield client
    finally:
        await client.aclose()


def test_fingerprint_stability():
    reordered = {
        **INCIDENT,
        "event_ids": list(reversed(INCIDENT["event_ids"])),
    }

    assert cache.evidence_fingerprint(
        INCIDENT
    ) == cache.evidence_fingerprint(reordered)


def test_fingerprint_changes_with_evidence():
    changed = {
        **INCIDENT,
        "event_ids": ["event-1", "event-2", "event-3"],
        "event_count": 3,
    }

    assert cache.evidence_fingerprint(
        INCIDENT
    ) != cache.evidence_fingerprint(changed)


@pytest.mark.asyncio
async def test_cache_hit(redis_client):
    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        first = await cache.analyze_with_cache(INCIDENT)
        second = await cache.analyze_with_cache(INCIDENT)

        assert first["cached"] is False
        assert second["cached"] is True
        assert first["report"] == second["report"]
        assert analyze.await_count == 1


@pytest.mark.asyncio
async def test_fallback_not_cached(redis_client):
    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = {
            "provider": "local-fallback",
            "report": fallback_report(INCIDENT).model_dump(),
        }

        await cache.analyze_with_cache(INCIDENT)
        await cache.analyze_with_cache(INCIDENT)

        assert analyze.await_count == 2


@pytest.mark.asyncio
async def test_duplicate_request_prevention(redis_client):
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_analysis(incident):
        started.set()
        await release.wait()
        return gemini_result()

    with patch.object(
        cache,
        "analyze_incident",
        side_effect=slow_analysis,
    ) as analyze:
        task = asyncio.create_task(
            cache.analyze_with_cache(INCIDENT)
        )

        try:
            await asyncio.wait_for(started.wait(), timeout=2)

            with pytest.raises(cache.InvestigationBusyError):
                await cache.analyze_with_cache(INCIDENT)

        finally:
            release.set()
            await task

        assert analyze.await_count == 1


@pytest.mark.asyncio
async def test_corrupted_cache_recovery(redis_client):
    fingerprint = cache.evidence_fingerprint(INCIDENT)
    key = f"aegis:investigation:{cache.CACHE_VERSION}:{fingerprint}"

    await redis_client.set(key, "invalid-json")

    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        result = await cache.analyze_with_cache(INCIDENT)

        assert result["cached"] is False
        assert analyze.await_count == 1


@pytest.mark.asyncio
async def test_cache_expiration_configured(redis_client):
    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        await cache.analyze_with_cache(INCIDENT)

        fingerprint = cache.evidence_fingerprint(INCIDENT)
        key = f"aegis:investigation:{cache.CACHE_VERSION}:{fingerprint}"

        ttl = await redis_client.ttl(key)

        assert 0 < ttl <= cache.CACHE_TTL


@pytest.mark.asyncio
async def test_global_rate_limit(redis_client, monkeypatch):
    monkeypatch.setattr(cache, "MAX_REQUESTS_PER_MINUTE", 2)

    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        await cache.analyze_with_cache({
            **INCIDENT,
            "incident_id": "rate-test-1",
        })

        await cache.analyze_with_cache({
            **INCIDENT,
            "incident_id": "rate-test-2",
        })

        with pytest.raises(cache.InvestigationRateLimitError):
            await cache.analyze_with_cache({
                **INCIDENT,
                "incident_id": "rate-test-3",
            })

        assert analyze.await_count == 2


@pytest.mark.asyncio
async def test_cached_report_bypasses_limit(
    redis_client, monkeypatch
):
    monkeypatch.setattr(cache, "MAX_REQUESTS_PER_MINUTE", 1)

    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        await cache.analyze_with_cache(INCIDENT)

        result = await cache.analyze_with_cache(INCIDENT)

        assert result["cached"] is True
        assert analyze.await_count == 1


@pytest.mark.asyncio
async def test_cache_capacity(redis_client, monkeypatch):
    monkeypatch.setattr(cache, "MAX_CACHED_REPORTS", 1)

    with patch.object(
        cache,
        "analyze_incident",
        new_callable=AsyncMock,
    ) as analyze:
        analyze.return_value = gemini_result()

        await cache.analyze_with_cache(INCIDENT)

        second = {
            **INCIDENT,
            "incident_id": "capacity-test",
        }

        result = await cache.analyze_with_cache(second)

        fingerprint = cache.evidence_fingerprint(second)
        key = (
            f"aegis:investigation:"
            f"{cache.CACHE_VERSION}:{fingerprint}"
        )

        assert result["cached"] is False
        assert await redis_client.exists(key) == 0
        assert analyze.await_count == 2
