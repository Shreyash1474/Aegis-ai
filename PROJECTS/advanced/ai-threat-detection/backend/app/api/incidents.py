"""AEGIS-AI incident investigation endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session, require_api_key
from app.models.threat_event import ThreatEvent
from app.core.intelligence.correlation import correlate_events
from app.core.intelligence.mitre import map_techniques

router = APIRouter(
    prefix="/incidents",
    tags=["incidents"],
    dependencies=[Depends(require_api_key)],
)


@router.get("")
async def list_incidents(
    session: AsyncSession = Depends(get_session),
    window_minutes: int = Query(15, ge=1, le=1440),
    min_events: int = Query(2, ge=2, le=100),
    limit: int = Query(500, ge=1, le=2000),
):
    query = (
        select(ThreatEvent)
        .order_by(ThreatEvent.created_at.desc())
        .limit(limit + 1)
    )

    result = await session.execute(query)
    rows = result.scalars().all()
    truncated = len(rows) > limit
    events = rows[:limit]

    incidents = correlate_events(
        events,
        window_minutes=window_minutes,
        min_events=min_events,
    )

    for incident in incidents:
        incident["mitre_attack"] = map_techniques(
            incident["matched_rules"]
        )

    return {
        "total_incidents": len(incidents),
        "events_analyzed": len(events),
        "truncated": truncated,
        "correlation_window_minutes": window_minutes,
        "minimum_events": min_events,
        "incidents": incidents,
    }
