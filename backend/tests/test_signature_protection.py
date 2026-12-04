"""Regression tests for protected attack signatures."""

import pytest

from app.core.detection.ensemble import (
    blend_scores,
    classify_severity,
    protect_signature_score,
)


@pytest.mark.parametrize(
    "name,score",
    [
        ("LOG4SHELL", 0.95),
        ("COMMAND_INJECTION", 0.90),
        ("SQL_INJECTION", 0.85),
        ("XXE_INJECTION", 0.82),
        ("XSS", 0.80),
        ("FILE_INCLUSION", 0.75),
        ("SSRF", 0.70),
    ],
)
def test_signature_not_suppressed(name, score):
    blended = blend_scores(0.10, score)

    protected = protect_signature_score(
        blended, {name: score}
    )

    assert protected == score
    assert classify_severity(protected) == "HIGH"


@pytest.mark.parametrize(
    "name,score",
    [
        ("SCANNER_UA", 0.35),
        ("DOUBLE_ENCODING", 0.40),
        ("RATE_ANOMALY", 0.30),
        ("HIGH_ERROR_RATE", 0.25),
        ("OPEN_REDIRECT", 0.55),
        ("PATH_TRAVERSAL", 0.60),
        ("CRLF_INJECTION", 0.65),
        ("UNKNOWN", 0.95),
    ],
)
def test_other_rules_do_not_override(name, score):
    assert protect_signature_score(
        0.10, {name: score}
    ) == 0.10


def test_no_signatures():
    assert protect_signature_score(0.20, {}) == 0.20


def test_existing_higher_score_preserved():
    assert protect_signature_score(
        0.99, {"SQL_INJECTION": 0.85}
    ) == 0.99


def test_multiple_signatures():
    assert protect_signature_score(
        0.10,
        {
            "XSS": 0.80,
            "LOG4SHELL": 0.95,
        },
    ) == 0.95


@pytest.mark.parametrize(
    "invalid",
    [
        -1.0,
        1.1,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_invalid_scores_ignored(invalid):
    assert protect_signature_score(
        0.10, {"SQL_INJECTION": invalid}
    ) == 0.10
