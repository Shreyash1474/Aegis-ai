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


@router.post("/{incident_id}/analyze")
async def analyze_security_incident(
    incident_id: str,
    session: AsyncSession = Depends(get_session),
    window_minutes: int = Query(15, ge=1, le=1440),
    min_events: int = Query(2, ge=2, le=100),
    limit: int = Query(500, ge=1, le=2000),
):
    """Generate an AI-powered SOC investigation report."""

    from fastapi import HTTPException
    from app.core.intelligence.cache import (
        InvestigationBusyError,
    InvestigationRateLimitError,
        InvestigationCacheError,
        analyze_with_cache,
    )

    result = await session.execute(
        select(ThreatEvent)
        .order_by(ThreatEvent.created_at.desc())
        .limit(limit)
    )

    events = result.scalars().all()

    incidents = correlate_events(
        events,
        window_minutes=window_minutes,
        min_events=min_events,
    )

    incident = next(
        (
            item for item in incidents
            if item["incident_id"] == incident_id
        ),
        None,
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    incident["mitre_attack"] = map_techniques(
        incident["matched_rules"]
    )

    try:
        analysis = await analyze_with_cache(incident)
    except InvestigationRateLimitError as exc:
        raise HTTPException(
            status_code=429,
            detail="Investigation request limit reached",
            headers={"Retry-After": "60"},
        ) from exc
    except InvestigationBusyError:
        raise HTTPException(
            status_code=409,
            detail="Investigation already in progress. Try again shortly.",
            headers={"Retry-After": "5"},
        )
    except InvestigationCacheError:
        raise HTTPException(
            status_code=503,
            detail="Investigation service temporarily unavailable.",
        )

    return {
        "incident_id": incident_id,
        "risk_score": incident["risk_score"],
        "severity": incident["severity"],
        "event_count": incident["event_count"],
        "synthetic_event_count": incident["synthetic_event_count"],
        "evidence_origin": incident["evidence_origin"],
        "mitre_attack": incident["mitre_attack"],
        **analysis,
    }
