"""Offline phishing URL analysis for AEGIS-AI."""

import re
from ipaddress import ip_address
from urllib.parse import urlsplit


SUSPICIOUS_WORDS = {
    "login", "verify", "password", "secure",
    "account", "update", "wallet", "signin",
    "confirm", "reset",
}


def analyze_url(url: str) -> dict:
    """Assess lexical URL indicators without network access."""

    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise ValueError("Invalid URL length")

    if any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("Invalid URL characters")

    if "\\" in url:
        raise ValueError("Backslashes are not supported")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        raise ValueError("Malformed URL") from None

    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Invalid hostname")

    indicators = []

    def add(name, weight, description):
        indicators.append({
            "name": name,
            "weight": weight,
            "description": description,
        })

    try:
        ip_address(hostname)
    except ValueError:
        pass
    else:
        add(
            "IP_ADDRESS_HOST", 25,
            "The URL uses an IP address instead of a domain."
        )

    if parsed.username is not None:
        add(
            "EMBEDDED_USERINFO", 30,
            "The URL contains potentially misleading user information."
        )

    if parsed.scheme == "http":
        add(
            "INSECURE_HTTP", 10,
            "The URL does not use HTTPS."
        )

    if any(
        label.startswith("xn--")
        for label in hostname.split(".")
    ):
        add(
            "PUNYCODE_DOMAIN", 20,
            "The hostname contains internationalized domain encoding."
        )

    if len(hostname.split(".")) >= 5:
        add(
            "EXCESSIVE_DOMAIN_LABELS", 15,
            "The hostname contains numerous domain labels."
        )

    tokens = set(
        re.findall(
            r"[a-z]+",
            f"{hostname} {parsed.path}".lower()
        )
    )

    if tokens.intersection(SUSPICIOUS_WORDS):
        add(
            "AUTHENTICATION_KEYWORDS", 15,
            "The URL contains authentication-related keywords."
        )

    if len(url) >= 150:
        add(
            "LONG_URL", 10,
            "The URL is unusually long."
        )

    if hostname.count("-") >= 3:
        add(
            "HYPHENATED_HOSTNAME", 10,
            "The hostname contains multiple hyphens."
        )

    score = min(100, sum(
        item["weight"] for item in indicators
    ))

    if score >= 70:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "hostname": hostname,
        "risk_score": score,
        "severity": severity,
        "indicators": indicators,
        "analysis_type": "lexical",
        "network_accessed": False,
        "limitations": [
            "Heuristic assessment, not a confirmed phishing verdict.",
            "No domain reputation or website content was checked.",
            "A low score does not establish that a URL is safe.",
        ],
    }
