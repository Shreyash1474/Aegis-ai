"""Tests for the versioned HTTP content feature schema."""

import math
from dataclasses import replace
from datetime import UTC, datetime

from app.core.features.http_v2 import (
    FEATURE_ORDER_V2,
    extract_http_v2,
    decode_content,
)
from app.core.ingestion.parsers import (
    ParsedLogEntry,
    parse_combined,
)


def sample(**changes):
    entry = ParsedLogEntry(
        ip="192.0.2.10",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        method="GET",
        path="/products",
        query_string="category=books&page=2",
        status_code=200,
        response_size=1024,
        referer="",
        user_agent="Mozilla/5.0",
        raw_line="",
    )

    return replace(entry, **changes)


def named_features(entry):
    return dict(zip(
        FEATURE_ORDER_V2,
        extract_http_v2(entry),
        strict=True,
    ))


def test_schema_size():
    assert len(FEATURE_ORDER_V2) == 77
    assert len(set(FEATURE_ORDER_V2)) == 77


def test_finite_features():
    values = extract_http_v2(sample())

    assert len(values) == 77
    assert all(math.isfinite(v) for v in values)


def test_independent_of_missing_dataset_metadata():
    original = sample()

    changed = replace(
        original,
        ip="203.0.113.20",
        timestamp=datetime(2025, 5, 1, tzinfo=UTC),
        status_code=503,
        response_size=999999,
        referer="https://example.com",
        raw_line="different",
    )

    assert extract_http_v2(original) == extract_http_v2(changed)


def test_method_encoding():
    features = named_features(sample(method="POST"))

    assert features["method_post"] == 1
    assert features["method_get"] == 0
    assert features["method_other"] == 0


def test_unknown_method():
    features = named_features(sample(method="CUSTOM"))

    assert features["method_other"] == 1


def test_query_content_distinction():
    first = sample(query_string="value=abcd")
    second = sample(query_string="value=1234")

    assert extract_http_v2(first) != extract_http_v2(second)


def test_empty_content():
    values = extract_http_v2(sample(
        path="",
        query_string="",
        user_agent="",
    ))

    assert all(math.isfinite(v) for v in values)


def test_bounded_decoding():
    assert decode_content("%2520") == " "
    assert decode_content("%252520") == "%20"


def test_normal_encoded_query():
    features = named_features(sample(
        query_string="search=hello%20world",
    ))

    assert features["query_encoded_count"] == 1
    assert features["decoded_query_whitespace_ratio"] > 0


def test_real_log_parser_compatibility():
    line = (
        '192.0.2.10 - - '
        '[01/Jan/2026:00:00:00 +0000] '
        '"GET /products?category=books&page=2 HTTP/1.1" '
        '200 1024 "-" "Mozilla/5.0"'
    )

    parsed = parse_combined(line)

    assert parsed is not None
    assert extract_http_v2(parsed) == extract_http_v2(sample())
