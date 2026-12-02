import pytest

from app.core.detection.behavioral import (
    detect_behavioral_signals,
    detect_http_dos,
)


def sample(**overrides):
    features = {
        "req_count_1m": 500,
        "error_rate_5m": 0.50,
        "unique_paths_5m": 3,
        "inter_request_time_mean": 100,
    }
    features.update(overrides)
    return features


def test_http_dos_high_risk():
    result = detect_http_dos(sample())
    assert result is not None
    assert result.name == "HTTP_DOS"
    assert result.score == 0.85


def test_http_dos_successful_requests():
    result = detect_http_dos(
        sample(error_rate_5m=0.0)
    )
    assert result is not None
    assert result.score == 0.70


def test_http_dos_multiple_paths():
    result = detect_http_dos(
        sample(unique_paths_5m=100)
    )
    assert result is not None
    assert result.score == 0.65


def test_normal_traffic():
    assert detect_http_dos(
        sample(req_count_1m=20)
    ) is None


def test_high_volume_diverse_traffic():
    assert detect_http_dos(
        sample(
            unique_paths_5m=200,
            error_rate_5m=0.01,
        )
    ) is None


def test_missing_features():
    assert detect_http_dos({}) is None


@pytest.mark.parametrize(
    "value",
    [None, True, "500", -1, float("nan"), float("inf")],
)
def test_invalid_request_count(value):
    assert detect_http_dos(
        sample(req_count_1m=value)
    ) is None


def test_behavioral_signal_collection():
    signals = detect_behavioral_signals(sample())
    assert len(signals) == 1
    assert signals[0].name == "HTTP_DOS"


from app.core.detection.behavioral import protect_behavioral_score
from app.core.detection.ensemble import blend_scores, classify_severity


def test_behavioral_score_survives_ml_blending():
    blended = blend_scores(0.10, 0.85)

    result = protect_behavioral_score(
        blended, {"HTTP_DOS": 0.85}
    )

    assert result == 0.85
    assert classify_severity(result) == "HIGH"


def test_higher_ml_score_preserved():
    assert protect_behavioral_score(
        0.95, {"HTTP_DOS": 0.70}
    ) == 0.95


def test_existing_rules_not_overridden():
    assert protect_behavioral_score(
        0.30, {"SQL_INJECTION": 0.85}
    ) == 0.30


def test_no_behavioral_signals():
    assert protect_behavioral_score(
        0.20, {}
    ) == 0.20


def test_invalid_behavioral_score():
    assert protect_behavioral_score(
        0.20, {"HTTP_DOS": float("nan")}
    ) == 0.20


def test_medium_behavioral_alert_preserved():
    result = protect_behavioral_score(
        0.25, {"HTTP_DOS": 0.65}
    )

    assert classify_severity(result) == "MEDIUM"
