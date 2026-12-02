"""Offline phishing analyzer regression tests."""

import pytest

from app.core.detection.phishing import analyze_url


def test_normal_url():
    result = analyze_url("https://example.com")
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"


def test_suspicious_url():
    result = analyze_url(
        "http://example.com@192.0.2.10/verify/account"
    )
    assert result["risk_score"] >= 70
    assert result["severity"] == "HIGH"


def test_punycode_indicator():
    result = analyze_url("https://xn--bcher-kva.example")
    assert any(
        i["name"] == "PUNYCODE_DOMAIN"
        for i in result["indicators"]
    )


def test_no_network_access():
    result = analyze_url("https://example.invalid/login")
    assert result["network_accessed"] is False


def test_credentials_not_returned():
    result = analyze_url(
        "https://demo:secret@example.com"
    )
    assert "secret" not in str(result)


def test_score_capped():
    result = analyze_url(
        "http://demo@192.0.2.10/verify/"
        + "a" * 200
    )
    assert 0 <= result["risk_score"] <= 100


@pytest.mark.parametrize("url", [
    "",
    "example.com",
    "ftp://example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://",
    "https://example.com:99999",
    "https://[invalid",
    "https://example.com/a b",
    "https://example.com\\test",
    "https://example.com/" + "a" * 2050,
])
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_https_does_not_guarantee_safety():
    result = analyze_url(
        "https://example.com@192.0.2.10/verify"
    )
    assert result["risk_score"] >= 70
