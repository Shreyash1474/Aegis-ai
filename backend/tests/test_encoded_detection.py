import pytest

from app.core.detection.rules import RuleEngine
from app.core.ingestion.parsers import parse_combined


@pytest.mark.parametrize("uri", [
    "/search?q=<script>alert(1)</script>",
    "/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
])
def test_xss_detection(uri):
    line = (
        f'192.0.2.10 - - [04/Dec/2026:20:00:00 +0000] '
        f'"GET {uri} HTTP/1.1" 200 1251 "-" "TestClient"'
    )

    entry = parse_combined(line)
    assert entry is not None

    result = RuleEngine().score_request({}, entry)

    assert result.matched_rules.count("XSS") == 1
    assert result.component_scores["XSS"] == 0.80


@pytest.mark.parametrize("uri", [
    "/search?q=hello%20world",
    "/products?category=books",
    "/search?q=Python%20Programming",
])
def test_benign_encoded_requests(uri):
    line = (
        f'192.0.2.10 - - [04/Dec/2026:20:00:00 +0000] '
        f'"GET {uri} HTTP/1.1" 200 1251 "-" "TestClient"'
    )

    entry = parse_combined(line)
    assert entry is not None

    result = RuleEngine().score_request({}, entry)

    assert result.threat_score == 0.0
    assert result.severity == "LOW"
