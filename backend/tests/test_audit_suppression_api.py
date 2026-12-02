"""Tests for the administrator audit suppression endpoint."""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import Response

from app.api.audit import get_audit_suppression


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "duplicates,rate_limited",
    [(0, 0), (10, 31), (1000, 500)],
)
async def test_available_metrics(duplicates, rate_limited):
    response = Response()

    metrics = {
        "duplicates": duplicates,
        "rate_limited": rate_limited,
        "total_suppressed": duplicates + rate_limited,
    }

    with patch(
        "app.api.audit.get_audit_suppression_metrics",
        new_callable=AsyncMock,
        return_value=metrics,
    ):
        result = await get_audit_suppression(response)

    assert result.available is True
    assert result.duplicates == duplicates
    assert result.rate_limited == rate_limited
    assert result.total_suppressed == duplicates + rate_limited
    assert result.scope == "cumulative"
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_unavailable_metrics():
    response = Response()

    with patch(
        "app.api.audit.get_audit_suppression_metrics",
        new_callable=AsyncMock,
        return_value=None,
    ):
        result = await get_audit_suppression(response)

    assert result.available is False
    assert result.duplicates is None
    assert result.rate_limited is None
    assert result.total_suppressed is None
    assert response.headers["Cache-Control"] == "no-store"
