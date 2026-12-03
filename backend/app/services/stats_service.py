"""
©AngelaMos | 2026
stats_service.py

Threat statistics aggregation service computing time-
windowed metrics from stored events

get_stats accepts a time_range string (1h, 6h, 24h, 7d,
30d) mapped to timedeltas via _RANGE_MAP, queries threat
events since the cutoff, and returns a StatsResponse with
total count, severity breakdown (HIGH/MEDIUM/LOW counts
via GROUP BY), top 10 source IPs, and top 10 attacked
paths ordered by frequency

Connects to:
  models/threat_event  - ThreatEvent queries
  schemas/stats        - StatsResponse, SeverityBreakdown,
                          AttackCategoryEntry,
    IPStatEntry, PathStatEntry
  api/stats            - called from GET /stats endpoint
"""

from datetime import datetime, timedelta, UTC

from sqlalchemy import func, select, text, bindparam, Uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.threat_event import ThreatEvent
from app.models.user import User
from app.core.security.workspace import workspace_filter
from app.schemas.stats import AttackCategoryEntry
from app.schemas.stats import (
    IPStatEntry,
    PathStatEntry,
    SeverityBreakdown,
    StatsResponse,
)

_RANGE_MAP: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


async def get_attack_categories(
    session: AsyncSession,
    cutoff: datetime,
    user: User | None = None,
) -> list[AttackCategoryEntry]:
    """Count distinct stored events per matched rule."""

    dialect = session.get_bind().dialect.name

    if dialect == "postgresql":
        query = text("""
            SELECT rule.value AS category,
                   COUNT(DISTINCT t.id) AS count
            FROM threat_events AS t
            CROSS JOIN LATERAL json_array_elements_text(
                CASE
                    WHEN json_typeof(t.matched_rules) = 'array'
                    THEN t.matched_rules
                    ELSE '[]'::json
                END
            ) AS rule(value)
            WHERE t.created_at >= :cutoff
              AND (
                  (:allow_legacy AND t.data_source_id IS NULL)
                  OR t.data_source_id IN (
                      SELECT id FROM data_sources
                      WHERE owner_id = :owner_id
                  )
              )
            GROUP BY rule.value
            ORDER BY count DESC, category ASC
        """)
    elif dialect == "sqlite":
        query = text("""
            SELECT rule.value AS category,
                   COUNT(DISTINCT t.id) AS count
            FROM threat_events AS t
            CROSS JOIN json_each(t.matched_rules) AS rule
            WHERE t.created_at >= :cutoff
              AND (
                  (:allow_legacy AND t.data_source_id IS NULL)
                  OR t.data_source_id IN (
                      SELECT id FROM data_sources
                      WHERE owner_id = :owner_id
                  )
              )
              AND json_type(t.matched_rules) = 'array'
              AND rule.type = 'text'
            GROUP BY rule.value
            ORDER BY count DESC, category ASC
        """)
    else:
        raise RuntimeError("Unsupported statistics database")

    authorized = (
        user is not None
        and user.is_active
        and user.role in ("admin", "analyst")
    )

    allow_legacy = (
        user is None
        or (authorized and user.role == "admin")
    )

    query = query.bindparams(
        bindparam("owner_id", type_=Uuid())
    )

    rows = (
        await session.execute(
            query,
            {
                "cutoff": cutoff,
                "allow_legacy": allow_legacy,
                "owner_id": user.id if authorized else None,
            },
        )
    ).all()

    return [
        AttackCategoryEntry(category=row[0], count=row[1])
        for row in rows
        if isinstance(row[0], str) and row[0]
    ]


async def get_stats(
    session: AsyncSession,
    time_range: str = "24h",
    user: User | None = None,
) -> StatsResponse:
    """
    Compute aggregate threat statistics for a given time window.
    """
    delta = _RANGE_MAP.get(time_range, timedelta(hours=24))
    cutoff = datetime.now(UTC) - delta

    visibility = (
        workspace_filter(user)
        if user is not None
        else ThreatEvent.data_source_id.is_(None)
    )

    base = select(ThreatEvent).where(
        ThreatEvent.created_at >= cutoff,
        visibility,
    )  # type: ignore[arg-type]

    total_q = select(func.count()).select_from(base.subquery())
    total = (await session.execute(total_q)).scalar_one()

    sev_q = (
        select(ThreatEvent.severity,
               func.count())  # type: ignore[call-overload]
        .where(ThreatEvent.created_at >= cutoff, visibility).group_by(
            ThreatEvent.severity))
    sev_rows = (await session.execute(sev_q)).all()
    sev_map = {row[0]: row[1] for row in sev_rows}

    threats_detected = total

    ip_q = (
        select(ThreatEvent.source_ip,
               func.count().label("cnt"))  # type: ignore[call-overload]
        .where(ThreatEvent.created_at >= cutoff, visibility).group_by(
            ThreatEvent.source_ip).order_by(func.count().desc()).limit(10))
    ip_rows = (await session.execute(ip_q)).all()

    path_q = (
        select(ThreatEvent.request_path,
               func.count().label("cnt"))  # type: ignore[call-overload]
        .where(ThreatEvent.created_at >= cutoff, visibility).group_by(
            ThreatEvent.request_path).order_by(func.count().desc()).limit(10))
    path_rows = (await session.execute(path_q)).all()

    attack_categories = await get_attack_categories(
        session, cutoff, user=user
    )

    return StatsResponse(
        attack_categories=attack_categories,
        time_range=time_range,
        threats_stored=total,
        threats_detected=threats_detected,
        severity_breakdown=SeverityBreakdown(
            high=sev_map.get("HIGH", 0),
            medium=sev_map.get("MEDIUM", 0),
            low=sev_map.get("LOW", 0),
        ),
        top_source_ips=[
            IPStatEntry(source_ip=row[0], count=row[1]) for row in ip_rows
        ],
        top_attacked_paths=[
            PathStatEntry(path=row[0], count=row[1]) for row in path_rows
        ],
    )
