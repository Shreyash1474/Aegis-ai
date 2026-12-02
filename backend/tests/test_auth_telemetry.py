import pytest

from app.core.security.auth_telemetry import (
    account_identifier,
    normalize_source,
    summarize_attempts,
    record_auth_attempt,
)

from app.core.detection.auth_behavior import (
    detect_auth_signals,
)


def test_account_normalization():
    assert account_identifier(
        " Admin ", "test-secret"
    ) == account_identifier(
        "admin", "test-secret"
    )


def test_account_pseudonymization():
    digest = account_identifier(
        "test@example.com", "test-secret"
    )

    assert len(digest) == 64
    assert "test@example.com" not in digest


def test_different_secrets():
    assert account_identifier(
        "admin", "secret-one"
    ) != account_identifier(
        "admin", "secret-two"
    )


def test_empty_secret_rejected():
    with pytest.raises(ValueError):
        account_identifier("admin", "")


@pytest.mark.parametrize(
    "source,expected",
    [
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("2001:0db8::1", "2001:db8::1"),
        ("invalid", "unknown"),
    ],
)
def test_source_normalization(source, expected):
    assert normalize_source(source) == expected


def test_attempt_summary():
    result = summarize_attempts([
        "1:failure:account-a",
        "2:failure:account-a",
        "3:success:account-b",
    ])

    assert result == {
        "auth_attempts_5m": 3,
        "auth_failures_5m": 2,
        "auth_unique_accounts_5m": 2,
    }


def test_invalid_records():
    result = summarize_attempts([
        "invalid",
        "1:unknown:account-a",
        "2:success:account-b",
    ])

    assert result["auth_attempts_5m"] == 1
    assert result["auth_failures_5m"] == 0


def test_empty_history():
    assert summarize_attempts([]) == {
        "auth_attempts_5m": 0,
        "auth_failures_5m": 0,
        "auth_unique_accounts_5m": 0,
    }


def test_brute_force_from_telemetry():
    records = [
        f"{i}:failure:account-a"
        for i in range(20)
    ]

    signals = detect_auth_signals(
        summarize_attempts(records)
    )

    assert len(signals) == 1
    assert signals[0].name == "BRUTE_FORCE"


def test_stuffing_from_telemetry():
    records = [
        f"{i}:failure:account-{i}"
        for i in range(40)
    ]

    signals = detect_auth_signals(
        summarize_attempts(records)
    )

    assert len(signals) == 1
    assert signals[0].name == "CREDENTIAL_STUFFING"


def test_normal_login_activity():
    records = [
        f"{i}:success:account-a"
        for i in range(10)
    ]

    assert detect_auth_signals(
        summarize_attempts(records)
    ) == []


@pytest.mark.asyncio
async def test_record_attempt():
    class FakeRedis:
        async def eval(self, script, key_count, *args):
            assert key_count == 1
            assert args[0].startswith(
                "aegis:auth:telemetry:"
            )
            assert args[1] == 300
            assert args[3] == 256
            assert args[4] == 360
            assert "admin" not in args[2]

            return [args[2]]

    features, signals = await record_auth_attempt(
        FakeRedis(),
        source="192.0.2.1",
        username="admin",
        success=False,
        secret="test-secret",
    )

    assert features["auth_attempts_5m"] == 1
    assert features["auth_failures_5m"] == 1
    assert features["auth_unique_accounts_5m"] == 1
    assert signals == []
