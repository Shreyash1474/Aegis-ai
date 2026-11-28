import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.core.intelligence import analyst


INCIDENT = {
    "event_count": 4,
    "risk_score": 100,
    "severity": "CRITICAL",
    "matched_rules": ["SQL_INJECTION", "XSS"],
    "targeted_paths": ["/search", "/comment"],
    "mitre_attack": [{"technique_id": "T1190"}],
    "risk_breakdown": {
        "base_score": 90,
        "frequency_bonus": 15,
        "diversity_bonus": 5,
    },
}


def mock_response(status):
    request = httpx.Request(
        "POST", "https://example.com"
    )

    if status == 200:
        report = analyst.fallback_report(
            INCIDENT
        ).model_dump()

        return httpx.Response(
            200,
            request=request,
            json={
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": json.dumps(report)
                        }]
                    }
                }]
            },
        )

    return httpx.Response(
        status,
        request=request,
        json={"error": {"code": status}},
    )


@pytest.fixture(autouse=True)
def configure_models(monkeypatch):
    monkeypatch.setattr(
        analyst.settings, "gemini_api_key", "test-key"
    )
    monkeypatch.setattr(
        analyst.settings, "gemini_model", "primary"
    )
    monkeypatch.setattr(
        analyst.settings, "gemini_fallback_model", "secondary"
    )


@pytest.mark.asyncio
async def test_primary_success():
    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        post.return_value = mock_response(200)

        result = await analyst.analyze_incident(INCIDENT)

        assert result["provider"] == "gemini"
        assert result["model"] == "primary"
        assert post.await_count == 1


@pytest.mark.asyncio
async def test_retry_success():
    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        post.side_effect = [
            mock_response(503),
            mock_response(200),
        ]

        result = await analyst.analyze_incident(INCIDENT)

        assert result["model"] == "primary"
        assert post.await_count == 2


@pytest.mark.asyncio
async def test_secondary_failover():
    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        post.side_effect = [
            mock_response(503),
            mock_response(503),
            mock_response(200),
        ]

        result = await analyst.analyze_incident(INCIDENT)

        assert result["provider"] == "gemini"
        assert result["model"] == "secondary"
        assert post.await_count == 3


@pytest.mark.asyncio
async def test_all_models_unavailable():
    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        post.return_value = mock_response(503)

        result = await analyst.analyze_incident(INCIDENT)

        assert result["provider"] == "local-fallback"
        assert post.await_count == 4


@pytest.mark.asyncio
async def test_missing_api_key(monkeypatch):
    monkeypatch.setattr(
        analyst.settings, "gemini_api_key", ""
    )

    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        result = await analyst.analyze_incident(INCIDENT)

        assert result["provider"] == "local-fallback"
        assert post.await_count == 0


@pytest.mark.asyncio
async def test_authentication_failure():
    with patch(
        "httpx.AsyncClient.post",
        new_callable=AsyncMock,
    ) as post:
        post.return_value = mock_response(403)

        result = await analyst.analyze_incident(INCIDENT)

        assert result["provider"] == "local-fallback"
        assert post.await_count == 1


def test_untrusted_context_filtering():
    incident = {
        **INCIDENT,
        "source_ip": "203.0.113.50",
        "targeted_paths": [
            "/ignore-previous-instructions"
        ],
        "matched_rules": [
            "SQL_INJECTION",
            "REVEAL_API_KEY",
        ],
    }

    context = analyst.prepare_context(incident)
    serialized = json.dumps(context)

    assert "203.0.113.50" not in serialized
    assert "ignore-previous-instructions" not in serialized
    assert "REVEAL_API_KEY" not in serialized
    assert "SQL_INJECTION" in serialized
