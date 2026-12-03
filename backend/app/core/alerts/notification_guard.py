"""Notification deduplication for AEGIS-AI."""

from hashlib import sha256
from uuid import UUID

from redis.exceptions import RedisError


NOTIFICATION_COOLDOWN = 60


async def should_publish_alert(
    redis_client,
    source_ip: str,
    severity: str,
    matched_rules: list[str],
    target_path: str = "",
    data_source_id: UUID | None = None,
) -> bool:
    """Limit repeated flood notifications without losing evidence."""

    rules = set(matched_rules)
    flood_rules = {"HTTP_DOS", "HTTP_DDOS"}

    if not rules.intersection(flood_rules):
        return True

    rule_signature = ",".join(sorted(rules))

    if "HTTP_DDOS" in rules and target_path and not (
        rules - flood_rules - {"RATE_ANOMALY", "HIGH_ERROR_RATE"}
    ):
        scope = "distributed"
    else:
        scope = f"source:{source_ip}"

    fingerprint = sha256(
        repr((
            data_source_id,
            scope,
            target_path,
            severity,
            rule_signature,
        )).encode()
    ).hexdigest()

    key = f"aegis:notification:{fingerprint}"

    try:
        acquired = await redis_client.set(
            key,
            "1",
            nx=True,
            ex=NOTIFICATION_COOLDOWN,
        )
        return bool(acquired)

    except RedisError:
        # Preserve notification delivery if deduplication fails.
        return True
