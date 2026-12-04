"""Versioned HTTP content features for AEGIS-AI."""

import math
from collections import Counter
from urllib.parse import unquote

from app.core.features import patterns
from app.core.features.signatures import (
    BOT_USER_AGENTS,
    SCANNER_USER_AGENTS,
)
from app.core.ingestion.parsers import ParsedLogEntry

SCHEMA_VERSION = "http-content-v2"

METHODS = (
    "GET", "POST", "PUT", "DELETE",
    "PATCH", "HEAD", "OPTIONS", "TRACE",
)

PATTERNS = {
    "sqli": patterns.SQLI,
    "xss": patterns.XSS,
    "traversal": patterns.PATH_TRAVERSAL,
    "command": patterns.COMMAND_INJECTION,
    "file_inclusion": patterns.FILE_INCLUSION,
    "xxe": patterns.XXE_INJECTION,
    "ssrf": patterns.SSRF,
    "log4shell": patterns.LOG4SHELL,
    "crlf": patterns.CRLF_INJECTION,
    "redirect": patterns.OPEN_REDIRECT,
}

TEXT_FEATURES = (
    "length",
    "entropy",
    "digit_ratio",
    "alpha_ratio",
    "special_ratio",
    "whitespace_ratio",
    "unique_ratio",
    "encoded_count",
    "non_ascii_ratio",
    "quote_count",
    "bracket_count",
    "separator_count",
)

FEATURE_ORDER_V2 = (
    tuple(f"method_{m.lower()}" for m in METHODS)
    + ("method_other",)
    + tuple(
        f"{section}_{feature}"
        for section in (
            "path",
            "query",
            "decoded_path",
            "decoded_query",
        )
        for feature in TEXT_FEATURES
    )
    + (
        "path_depth",
        "query_parameter_count",
        "query_has_double_encoding",
        "path_has_double_encoding",
        "decode_length_difference",
        "ua_length",
        "ua_entropy",
        "ua_known_bot",
        "ua_known_scanner",
        "ua_missing",
    )
    + tuple(f"pattern_{name}" for name in PATTERNS)
)


def entropy(text: str) -> float:
    if not text:
        return 0.0

    size = len(text)

    return -sum(
        (count / size) * math.log2(count / size)
        for count in Counter(text).values()
    )


def text_features(text: str) -> list[float]:
    length = len(text)
    denominator = max(length, 1)

    return [
        float(length),
        entropy(text),
        sum(c.isdigit() for c in text) / denominator,
        sum(c.isalpha() for c in text) / denominator,
        sum(not c.isalnum() for c in text) / denominator,
        sum(c.isspace() for c in text) / denominator,
        len(set(text)) / denominator,
        float(len(patterns.ENCODED_CHARS.findall(text))),
        sum(ord(c) > 127 for c in text) / denominator,
        float(sum(c in "'\"" for c in text)),
        float(sum(c in "()[]{}<>" for c in text)),
        float(sum(c in "&;=|,:" for c in text)),
    ]


def decode_content(text: str) -> str:
    """Bound decoding to two passes."""

    for _ in range(2):
        decoded = unquote(text, errors="replace")

        if decoded == text:
            break

        text = decoded

    return text


def extract_http_v2(entry: ParsedLogEntry) -> list[float]:
    """Extract features observable in standard HTTP access logs."""

    method = entry.method.upper()
    path = entry.path
    query = entry.query_string

    decoded_path = decode_content(path)
    decoded_query = decode_content(query)

    ua = entry.user_agent
    ua_lower = ua.lower()

    values = [
        float(method == name)
        for name in METHODS
    ]

    values.append(float(method not in METHODS))

    for text in (
        path,
        query,
        decoded_path,
        decoded_query,
    ):
        values.extend(text_features(text))

    values.extend([
        float(sum(bool(p) for p in path.split("/"))),
        float(len(query.split("&")) if query else 0),
        float(bool(patterns.DOUBLE_ENCODED.search(query))),
        float(bool(patterns.DOUBLE_ENCODED.search(path))),
        float(
            len(path) + len(query)
            - len(decoded_path) - len(decoded_query)
        ),
        float(len(ua)),
        entropy(ua),
        float(any(s in ua_lower for s in BOT_USER_AGENTS)),
        float(any(s in ua_lower for s in SCANNER_USER_AGENTS)),
        float(not ua or ua == "-"),
    ])

    raw_uri = f"{path}?{query}"
    decoded_uri = f"{decoded_path}?{decoded_query}"

    values.extend(
        float(bool(
            pattern.search(raw_uri)
            or pattern.search(decoded_uri)
        ))
        for pattern in PATTERNS.values()
    )

    assert len(values) == len(FEATURE_ORDER_V2)

    return values
