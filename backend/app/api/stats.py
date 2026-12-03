"""
©AngelaMos | 2026
stats.py

Threat statistics endpoint returning aggregated metrics
for a configurable time window

GET /stats accepts a range query parameter (default
"24h") and delegates to stats_service.get_stats for
database aggregation, returning a StatsResponse

Connects to:
  deps.py             - get_session dependency
  schemas/stats       - StatsResponse model
  services/stats_
    service           - get_stats business logic
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.auth_deps import require_permission
from app.core.security.permissions import Permission
from app.models.user import User
from app.schemas.stats import StatsResponse
from app.services import stats_service

view_dashboard = require_permission(Permission.VIEW_DASHBOARD)

router = APIRouter(
    prefix="/stats",
    tags=["stats"],
)


@router.get("", response_model=StatsResponse)
async def get_stats(
        session: AsyncSession = Depends(get_session),
        user: User = Depends(view_dashboard),
        time_range: str = Query("24h", alias="range"),
) -> StatsResponse:
    """
    Aggregate threat statistics for a given time window.
    """
    return await stats_service.get_stats(session, time_range, user=user)
