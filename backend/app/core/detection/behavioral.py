"""Behavioral threat detection for AEGIS-AI."""

from dataclasses import dataclass
from math import isfinite


@dataclass(frozen=True, slots=True)
class BehavioralSignal:
    name: str
    score: float


def _number(features: dict, key: str) -> float:
    value = features.get(key, 0)

    if isinstance(value, bool):
        return 0.0

    if isinstance(value, (int, float)):
        if isfinite(value) and value >= 0:
            return float(value)

    return 0.0


def detect_http_dos(features: dict) -> BehavioralSignal | None:
    """Identify suspicious single-source HTTP flood behavior."""

    requests = _number(features, "req_count_1m")
    errors = _number(features, "error_rate_5m")
    paths = _number(features, "unique_paths_5m")
    interval = _number(features, "inter_request_time_mean")

    if requests < 300:
        return None

    concentrated = 0 < paths <= 5
    rapid = 0 < interval <= 200
    elevated_errors = 0.30 <= errors <= 1.0

    if rapid and concentrated and elevated_errors:
        return BehavioralSignal("HTTP_DOS", 0.85)

    if rapid and concentrated:
        return BehavioralSignal("HTTP_DOS", 0.70)

    if rapid and elevated_errors:
        return BehavioralSignal("HTTP_DOS", 0.65)

    return None


def detect_http_ddos(features: dict) -> BehavioralSignal | None:
    """Identify suspicious distributed HTTP flood indicators."""

    requests = _number(features, "target_requests_1m")
    sources = _number(features, "target_unique_sources_1m")
    errors = _number(features, "target_server_error_rate_1m")

    if sources > requests or errors > 1.0:
        return None

    if requests >= 1000 and sources >= 30 and errors >= 0.30:
        return BehavioralSignal("HTTP_DDOS", 0.90)

    if requests >= 600 and sources >= 20 and errors >= 0.20:
        return BehavioralSignal("HTTP_DDOS", 0.75)

    return None


def detect_suspicious_bot(
    features: dict,
) -> BehavioralSignal | None:
    """Identify suspicious automated request behavior."""

    requests = _number(features, "req_count_1m")
    paths = _number(features, "unique_paths_5m")
    errors = _number(features, "error_rate_5m")
    interval = _number(features, "inter_request_time_mean")

    scanner = features.get("is_known_scanner") is True
    bot = features.get("is_known_bot") is True

    if errors > 1.0 or requests < 60:
        return None

    rapid = 0 < interval <= 500
    broad_access = paths >= 25
    elevated_errors = errors >= 0.40

    if scanner and rapid and broad_access and elevated_errors:
        return BehavioralSignal("SUSPICIOUS_BOT", 0.85)

    if rapid and broad_access and elevated_errors:
        return BehavioralSignal("SUSPICIOUS_BOT", 0.75)

    if bot and rapid and broad_access and errors >= 0.30:
        return BehavioralSignal("SUSPICIOUS_BOT", 0.65)

    return None


def detect_behavioral_signals(
    features: dict,
) -> list[BehavioralSignal]:
    signals = []

    dos = detect_http_dos(features)

    if dos is not None:
        signals.append(dos)

    ddos = detect_http_ddos(features)

    if ddos is not None:
        signals.append(ddos)

    if dos is None and ddos is None:
        bot = detect_suspicious_bot(features)

        if bot is not None:
            signals.append(bot)

    return signals


PROTECTED_BEHAVIORAL_RULES = frozenset({
    "HTTP_DOS",
    "HTTP_DDOS",
    "SUSPICIOUS_BOT",
})


def protect_behavioral_score(
    final_score: float,
    component_scores: dict[str, float],
) -> float:
    """Preserve dedicated behavioral detection evidence."""
    floor = max(
        (
            score
            for name, score in component_scores.items()
            if name in PROTECTED_BEHAVIORAL_RULES
            and isfinite(score)
            and 0.0 <= score <= 1.0
        ),
        default=0.0,
    )
    return max(final_score, floor)
