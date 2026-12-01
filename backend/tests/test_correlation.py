"""Tests for AEGIS-AI incident correlation."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.core.intelligence.correlation import correlate_events
from app.core.intelligence.mitre import map_techniques


def make_event(
    event_id,
    ip="203.0.113.50",
    minute=0,
    score=0.8,
    rules=None,
):
    return SimpleNamespace(
        id=event_id,
        source_ip=ip,
        created_at=datetime(
            2026, 1, 1, tzinfo=timezone.utc
        ) + timedelta(minutes=minute),
        threat_score=score,
        matched_rules=rules or [],
        request_path="/test",
    )


def test_same_ip_correlation():
    events = [
        make_event(1),
        make_event(2, minute=5),
    ]
    incidents = correlate_events(events)
    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 2


def test_different_ips_not_correlated():
    events = [
        make_event(1),
        make_event(2, ip="192.0.2.10"),
    ]
    assert correlate_events(events) == []


def test_outside_time_window():
    events = [
        make_event(1),
        make_event(2, minute=20),
    ]
    assert correlate_events(events) == []


def test_single_event():
    assert correlate_events([make_event(1)]) == []


def test_risk_score():
    events = [
        make_event(1, rules=["SQL_INJECTION"]),
        make_event(2, rules=["XSS"]),
    ]
    incident = correlate_events(events)[0]
    assert incident["risk_score"] == 90
    assert incident["severity"] == "CRITICAL"


def test_risk_score_cap():
    events = [
        make_event(i, score=0.99)
        for i in range(10)
    ]
    assert correlate_events(events)[0]["risk_score"] == 100


def test_mitre_mapping():
    result = map_techniques([
        "SQL_INJECTION",
        "XSS",
        "PATH_TRAVERSAL",
    ])
    assert len(result) == 1
    assert result[0]["technique_id"] == "T1190"
    assert len(result[0]["matched_rules"]) == 3


def test_unknown_mitre_rule():
    assert map_techniques(["UNKNOWN_RULE"]) == []


def test_extended_mitre_mapping():
    rules = [
        "LOG4SHELL",
        "XXE_INJECTION",
        "FILE_INCLUSION",
        "SSRF",
    ]

    result = map_techniques(rules)

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1190"
    assert result[0]["confidence"] == "candidate"
    assert set(result[0]["matched_rules"]) == set(rules)


def test_synthetic_incident():
    events = [make_event(1), make_event(2)]

    for event in events:
        event.user_agent = "AEGIS-AI-SYNTHETIC-TEST/1.0"

    incident = correlate_events(events)[0]

    assert incident["evidence_origin"] == "synthetic"
    assert incident["synthetic_event_count"] == 2


def test_mixed_incident():
    events = [make_event(1), make_event(2)]
    events[0].user_agent = "AEGIS-AI-SYNTHETIC-TEST/1.0"
    events[1].user_agent = "Mozilla/5.0"

    incident = correlate_events(events)[0]

    assert incident["evidence_origin"] == "mixed"
    assert incident["synthetic_event_count"] == 1


def test_unverified_incident():
    events = [make_event(1), make_event(2)]

    incident = correlate_events(events)[0]

    assert incident["evidence_origin"] == "unverified"
    assert incident["synthetic_event_count"] == 0
