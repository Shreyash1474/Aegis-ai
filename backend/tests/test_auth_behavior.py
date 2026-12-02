"""Authentication behavior regression tests."""

import pytest

from app.core.detection.auth_behavior import (
    detect_brute_force,
)


@pytest.mark.parametrize(
    "attempts,failures,expected",
    [
        (25, 24, 0.90),
        (12, 10, 0.75),
        (3, 3, None),
        (100, 10, None),
        (20, 0, None),
        (5, 10, None),
        (0, 0, None),
        (10, -1, None),
        (20, "invalid", None),
        (20, float("nan"), None),
    ],
)
def test_brute_force(attempts, failures, expected):
    signal = detect_brute_force({
        "auth_attempts_5m": attempts,
        "auth_failures_5m": failures,
    })

    if expected is None:
        assert signal is None
    else:
        assert signal is not None
        assert signal.name == "BRUTE_FORCE"
        assert signal.score == expected


def test_missing_authentication_features():
    assert detect_brute_force({}) is None


def test_http_errors_are_not_auth_failures():
    assert detect_brute_force({
        "status_code": 401,
        "req_count_5m": 100,
        "error_rate_5m": 1.0,
    }) is None


from app.core.detection.auth_behavior import (
    detect_credential_stuffing,
    detect_auth_signals,
)


@pytest.mark.parametrize(
    "attempts,failures,accounts,expected",
    [
        (50, 45, 35, 0.90),
        (25, 20, 15, 0.75),
        (50, 45, 1, None),
        (50, 5, 35, None),
        (5, 5, 5, None),
        (20, 25, 15, None),
        (20, 18, 30, None),
        (0, 0, 0, None),
        (50, 45, -1, None),
        (50, 45, float("nan"), None),
    ],
)
def test_credential_stuffing(
    attempts, failures, accounts, expected
):
    signal = detect_credential_stuffing({
        "auth_attempts_5m": attempts,
        "auth_failures_5m": failures,
        "auth_unique_accounts_5m": accounts,
    })

    if expected is None:
        assert signal is None
    else:
        assert signal is not None
        assert signal.name == "CREDENTIAL_STUFFING"
        assert signal.score == expected


def test_stuffing_priority():
    signals = detect_auth_signals({
        "auth_attempts_5m": 50,
        "auth_failures_5m": 48,
        "auth_unique_accounts_5m": 35,
    })

    assert len(signals) == 1
    assert signals[0].name == "CREDENTIAL_STUFFING"


def test_brute_force_preserved():
    signals = detect_auth_signals({
        "auth_attempts_5m": 30,
        "auth_failures_5m": 29,
        "auth_unique_accounts_5m": 1,
    })

    assert len(signals) == 1
    assert signals[0].name == "BRUTE_FORCE"


def test_normal_authentication():
    assert detect_auth_signals({
        "auth_attempts_5m": 10,
        "auth_failures_5m": 1,
        "auth_unique_accounts_5m": 8,
    }) == []
