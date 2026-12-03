"""Database-level workspace visibility policies."""

from sqlalchemy import false, or_, select

from app.models.data_source import DataSource
from app.models.threat_event import ThreatEvent
from app.models.user import User


def workspace_filter(user: User):
    """Restrict threat queries to authorized infrastructure."""

    if not user.is_active:
        return false()

    owned_sources = select(DataSource.id).where(
        DataSource.owner_id == user.id
    )

    owned_events = ThreatEvent.data_source_id.in_(
        owned_sources
    )

    if user.role == "admin":
        return or_(
            ThreatEvent.data_source_id.is_(None),
            owned_events,
        )

    if user.role == "analyst":
        return owned_events

    return false()
