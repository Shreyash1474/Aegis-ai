"""
©AngelaMos | 2026
threats.py

Threat event CRUD endpoints with filtering and
pagination

GET /threats lists events with optional severity,
source_ip, since/until datetime filters, and limit/
offset pagination (max 100). GET /threats/{threat_id}
fetches a single event by UUID, returning 404 if not
found. Both delegate to threat_service for database
queries

Connects to:
  deps.py               - get_session dependency
  schemas/threats       - ThreatEventResponse,
                           ThreatListResponse
  services/threat_
    service             - get_threats, get_threat_by_id
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.auth_deps import require_permission
from app.core.security.permissions import Permission
from app.models.user import User
from app.schemas.threats import ThreatEventResponse, ThreatListResponse
from app.services import threat_service

view_threats = require_permission(Permission.VIEW_THREATS)

router = APIRouter(
    prefix="/threats",
    tags=["threats"],
)


@router.get("", response_model=ThreatListResponse)
async def list_threats(
        session: AsyncSession = Depends(get_session),
        user: User = Depends(view_threats),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
        severity: str | None = Query(None),
        source_ip: str | None = Query(None),
        since: datetime | None = Query(None),
        until: datetime | None = Query(None),
        mapped_only: bool = Query(False),
) -> ThreatListResponse:
    """
    List threat events with optional filters and pagination.
    """
    return await threat_service.get_threats(
        session,
        limit,
        offset,
        severity,
        source_ip,
        since,
        until,
        mapped_only=mapped_only,
        user=user,
    )


@router.get("/{threat_id}", response_model=ThreatEventResponse)
async def get_threat(
        threat_id: uuid.UUID,
        session: AsyncSession = Depends(get_session),
        user: User = Depends(view_threats),
) -> ThreatEventResponse:
    """
    Fetch a single threat event by ID.
    """
    result = await threat_service.get_threat_by_id(session, threat_id, user=user)
    if result is None:
        raise HTTPException(status_code=404, detail="Threat event not found")
    return result
