"""Authentication threat indicators for AEGIS-AI."""

from app.core.detection.behavioral import (
    BehavioralSignal,
    _number,
)


def detect_brute_force(features: dict) -> BehavioralSignal | None:
    """Detect repeated verified authentication failures."""

    attempts = _number(features, "auth_attempts_5m")
    failures = _number(features, "auth_failures_5m")

    if attempts == 0 or failures > attempts:
        return None

    failure_rate = failures / attempts

    if failures >= 20 and failure_rate >= 0.90:
        return BehavioralSignal("BRUTE_FORCE", 0.90)

    if failures >= 10 and failure_rate >= 0.80:
        return BehavioralSignal("BRUTE_FORCE", 0.75)

    return None


def detect_credential_stuffing(
    features: dict,
) -> BehavioralSignal | None:
    """Identify suspicious multi-account authentication behavior."""

    attempts = _number(features, "auth_attempts_5m")
    failures = _number(features, "auth_failures_5m")
    accounts = _number(features, "auth_unique_accounts_5m")

    if attempts == 0 or failures > attempts or accounts > attempts:
        return None

    failure_rate = failures / attempts
    account_ratio = accounts / attempts

    if (
        attempts >= 40
        and accounts >= 25
        and failure_rate >= 0.80
        and account_ratio >= 0.50
    ):
        return BehavioralSignal("CREDENTIAL_STUFFING", 0.90)

    if (
        attempts >= 20
        and accounts >= 12
        and failure_rate >= 0.70
        and account_ratio >= 0.40
    ):
        return BehavioralSignal("CREDENTIAL_STUFFING", 0.75)

    return None


def detect_auth_signals(
    features: dict,
) -> list[BehavioralSignal]:
    stuffing = detect_credential_stuffing(features)

    if stuffing is not None:
        return [stuffing]

    brute_force = detect_brute_force(features)

    if brute_force is not None:
        return [brute_force]

    return []
