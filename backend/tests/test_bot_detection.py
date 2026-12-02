"""Suspicious bot detection regression tests."""

import pytest

from app.core.detection.behavioral import (
    detect_suspicious_bot,
    detect_behavioral_signals,
    protect_behavioral_score,
)


def features(**overrides):
    values = {
        "req_count_1m": 120,
        "unique_paths_5m": 40,
        "error_rate_5m": 0.60,
        "inter_request_time_mean": 200,
        "is_known_scanner": False,
        "is_known_bot": False,
    }
    values.update(overrides)
    return values


def test_suspicious_scanner():
    signal = detect_suspicious_bot(
        features(is_known_scanner=True)
    )
    assert signal.name == "SUSPICIOUS_BOT"
    assert signal.score == 0.85


def test_unknown_automated_behavior():
    signal = detect_suspicious_bot(features())
    assert signal.score == 0.75


def test_suspicious_known_bot():
    signal = detect_suspicious_bot(
        features(
            is_known_bot=True,
            error_rate_5m=0.35,
        )
    )
    assert signal.score == 0.65


def test_legitimate_crawler():
    assert detect_suspicious_bot(
        features(
            is_known_bot=True,
            error_rate_5m=0.01,
        )
    ) is None


def test_scanner_signature_alone():
    assert detect_suspicious_bot(
        features(
            is_known_scanner=True,
            req_count_1m=2,
        )
    ) is None


@pytest.mark.parametrize("overrides", [
    {"req_count_1m": 10},
    {"unique_paths_5m": 2},
    {"inter_request_time_mean": 5000},
    {"error_rate_5m": 1.5},
    {"inter_request_time_mean": 0},
    {"req_count_1m": float("nan")},
])
def test_insufficient_evidence(overrides):
    assert detect_suspicious_bot(
        features(**overrides)
    ) is None


def test_missing_features():
    assert detect_suspicious_bot({}) is None


def test_behavioral_integration():
    signals = detect_behavioral_signals(features())

    assert any(
        signal.name == "SUSPICIOUS_BOT"
        for signal in signals
    )


def test_score_protection():
    assert protect_behavioral_score(
        0.30, {"SUSPICIOUS_BOT": 0.75}
    ) == 0.75


def test_distributed_flood_priority():
    signals = detect_behavioral_signals(
        features(
            target_requests_1m=1000,
            target_unique_sources_1m=40,
            target_server_error_rate_1m=0.50,
        )
    )

    assert any(
        s.name == "HTTP_DDOS" for s in signals
    )

    assert not any(
        s.name == "SUSPICIOUS_BOT" for s in signals
    )
