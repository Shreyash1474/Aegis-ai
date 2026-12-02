"""Distributed HTTP flood detection tests."""

import pytest

from app.core.detection.behavioral import (
    detect_http_ddos,
    detect_behavioral_signals,
    protect_behavioral_score,
)


@pytest.mark.parametrize(
    "requests,sources,errors,expected",
    [
        (1200, 40, 0.40, 0.90),
        (700, 25, 0.25, 0.75),
        (1200, 1, 0.40, None),
        (100, 40, 0.40, None),
        (1200, 40, 0.01, None),
        (100, 200, 0.40, None),
        (1200, 40, 1.50, None),
    ],
)
def test_distributed_detection(
    requests, sources, errors, expected
):
    signal = detect_http_ddos({
        "target_requests_1m": requests,
        "target_unique_sources_1m": sources,
        "target_server_error_rate_1m": errors,
    })

    if expected is None:
        assert signal is None
    else:
        assert signal is not None
        assert signal.name == "HTTP_DDOS"
        assert signal.score == expected


def test_missing_distributed_features():
    assert detect_http_ddos({}) is None


def test_distributed_signal_collection():
    signals = detect_behavioral_signals({
        "target_requests_1m": 1200,
        "target_unique_sources_1m": 40,
        "target_server_error_rate_1m": 0.40,
    })

    assert any(s.name == "HTTP_DDOS" for s in signals)


def test_distributed_score_protection():
    assert protect_behavioral_score(
        0.35, {"HTTP_DDOS": 0.90}
    ) == 0.90
