"""Tests for conservative evaluation-mode severity."""

import pytest

from app.core.detection.ensemble import (
    apply_evaluation_policy,
    protect_signature_score,
    classify_severity,
)
from app.core.detection.behavioral import (
    protect_behavioral_score,
)


@pytest.mark.parametrize("score", [0.5, 0.64, 0.9, 1.0])
def test_ml_only_remains_low(score):
    result = apply_evaluation_policy(score, {})
    assert classify_severity(result) == "LOW"


def test_low_score_unchanged():
    assert apply_evaluation_policy(0.1, {}) == 0.1


def test_weak_indicator_not_high():
    result = apply_evaluation_policy(
        0.95, {"SCANNER_UA": 0.35}
    )
    assert classify_severity(result) == "MEDIUM"


@pytest.mark.parametrize(
    "name,score",
    [
        ("SQL_INJECTION", 0.85),
        ("XSS", 0.80),
        ("LOG4SHELL", 0.95),
        ("COMMAND_INJECTION", 0.90),
        ("SSRF", 0.70),
        ("XXE_INJECTION", 0.82),
        ("FILE_INCLUSION", 0.75),
    ],
)
def test_signature_protection_retained(name, score):
    evidence = {name: score}
    result = apply_evaluation_policy(0.95, evidence)
    result = protect_signature_score(result, evidence)
    assert result == score
    assert classify_severity(result) == "HIGH"


@pytest.mark.parametrize(
    "name,score",
    [
        ("HTTP_DOS", 0.85),
        ("HTTP_DDOS", 0.90),
        ("SUSPICIOUS_BOT", 0.75),
    ],
)
def test_behavioral_protection_retained(name, score):
    evidence = {name: score}
    result = apply_evaluation_policy(0.95, evidence)
    result = protect_behavioral_score(result, evidence)
    assert result == score
    assert classify_severity(result) == "HIGH"
