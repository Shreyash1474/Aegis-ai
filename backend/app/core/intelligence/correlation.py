"""AEGIS-AI incident correlation and risk scoring."""

from collections import defaultdict
from datetime import timedelta
from hashlib import sha256


def correlate_events(
    events,
    window_minutes=15,
    min_events=2,
):
    grouped = defaultdict(list)

    for event in events:
        grouped[
            (
                getattr(event, "data_source_id", None),
                event.source_ip,
            )
        ].append(event)

    incidents = []

    for (_, source_ip), group in grouped.items():
        group.sort(key=lambda event: event.created_at)
        cluster = []

        for event in group:
            if cluster and (
                event.created_at - cluster[0].created_at
                > timedelta(minutes=window_minutes)
            ):
                if len(cluster) >= min_events:
                    incidents.append(
                        build_incident(source_ip, cluster)
                    )
                cluster = []

            cluster.append(event)

        if len(cluster) >= min_events:
            incidents.append(
                build_incident(source_ip, cluster)
            )

    return sorted(
        incidents,
        key=lambda incident: incident["risk_score"],
        reverse=True,
    )


def build_incident(source_ip, events):
    rules = sorted({
        rule
        for event in events
        for rule in (event.matched_rules or [])
    })

    paths = sorted({
        event.request_path for event in events
    })

    synthetic_event_count = sum(
        1 for event in events
        if (getattr(event, "user_agent", "") or "").startswith(
            "AEGIS-AI-SYNTHETIC-TEST/"
        )
    )

    if synthetic_event_count == len(events):
        evidence_origin = "synthetic"
    elif synthetic_event_count:
        evidence_origin = "mixed"
    else:
        evidence_origin = "unverified"

    base_score = max(
        event.threat_score for event in events
    ) * 100

    frequency_bonus = min(
        20, (len(events) - 1) * 5
    )

    diversity_bonus = min(
        15, max(0, len(rules) - 1) * 5
    )

    risk_score = round(min(
        100,
        max(0, base_score)
        + frequency_bonus
        + diversity_bonus
    ), 2)

    if risk_score >= 90:
        severity = "CRITICAL"
    elif risk_score >= 70:
        severity = "HIGH"
    elif risk_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    incident_id = sha256(
        f"{source_ip}:{events[0].id}".encode()
    ).hexdigest()[:16]

    return {
        "incident_id": incident_id,
        "data_source_id": (
            str(events[0].data_source_id)
            if getattr(events[0], "data_source_id", None)
            else None
        ),
        "source_ip": source_ip,
        "event_count": len(events),
        "synthetic_event_count": synthetic_event_count,
        "evidence_origin": evidence_origin,
        "risk_score": risk_score,
        "severity": severity,
        "first_seen": events[0].created_at.isoformat(),
        "last_seen": events[-1].created_at.isoformat(),
        "matched_rules": rules,
        "targeted_paths": paths,
        "event_ids": [
            str(event.id) for event in events
        ],
        "risk_breakdown": {
            "base_score": round(base_score, 2),
            "frequency_bonus": frequency_bonus,
            "diversity_bonus": diversity_bonus,
        },
    }
