"""Persist and publish authentication security signals."""

import hashlib
import logging
from datetime import datetime, timezone

from app.core.alerts import ALERTS_CHANNEL
from app.core.detection.ensemble import classify_severity
from app.core.security.auth_telemetry import normalize_source
from app.models.threat_event import ThreatEvent
from app.schemas.websocket import WebSocketAlert

logger = logging.getLogger(__name__)

AUTH_EVENT_COOLDOWN = 60

ALLOWED_RULES = {
    "BRUTE_FORCE",
    "CREDENTIAL_STUFFING",
}


async def persist_auth_signal(
    redis,
    session_factory,
    *,
    source: str,
    signal,
    features: dict,
    test_tagged: bool = False,
) -> bool:
    """Store a bounded authentication security observation."""

    if signal.name not in ALLOWED_RULES:
        return False

    if not 0.7 <= signal.score <= 1.0:
        return False

    source = normalize_source(source)
    severity = classify_severity(signal.score)

    fingerprint = hashlib.sha256(
        f"{source}:{signal.name}:{signal.score}".encode()
    ).hexdigest()

    key = f"aegis:auth:event-cooldown:{fingerprint}"

    acquired = await redis.set(
        key,
        "1",
        nx=True,
        ex=AUTH_EVENT_COOLDOWN,
    )

    if not acquired:
        return False

    timestamp = datetime.now(timezone.utc)

    scores = {
        signal.name: float(signal.score),
    }

    event = ThreatEvent(
        created_at=timestamp,
        source_ip=source,
        request_method="POST",
        request_path="/auth/login",
        status_code=401,
        response_size=0,
        user_agent=(
            "AEGIS-AI-SYNTHETIC-TEST/auth"
            if test_tagged
            else "AEGIS-AI-AUTH-MONITOR/1.0"
        ),
        threat_score=signal.score,
        severity=severity,
        component_scores=scores,
        feature_vector=[],
        matched_rules=[signal.name],
        model_version="auth-behavioral",
    )

    async with session_factory() as session:
        session.add(event)
        await session.flush()
        event_id = event.id
        await session.commit()

    alert = WebSocketAlert(
        id=event_id,
        timestamp=timestamp,
        source_ip=source,
        request_method="POST",
        request_path="/auth/login",
        threat_score=signal.score,
        severity=severity,
        component_scores=scores,
        matched_rules=[signal.name],
        test_tagged=test_tagged,
    )

    await redis.publish(
        ALERTS_CHANNEL,
        alert.model_dump_json(),
    )

    logger.warning(
        "auth_security_event id=%s rule=%s severity=%s "
        "attempts=%d failures=%d unique_accounts=%d",
        event_id,
        signal.name,
        severity,
        features["auth_attempts_5m"],
        features["auth_failures_5m"],
        features["auth_unique_accounts_5m"],
    )

    return True
