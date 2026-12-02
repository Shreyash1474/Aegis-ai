"""Security audit API response schemas."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    created_at: datetime
    actor_id: UUID | None
    action: str
    outcome: str
    source_ip: str | None
    resource_type: str | None
    resource_id: str | None
    reason: str | None


class AuditListResponse(BaseModel):
    events: list[AuditEventResponse]
    total: int
    limit: int
    offset: int


class AuditSummaryResponse(BaseModel):
    total: int
    successful: int
    failed: int
    denied: int
    accepted: int
    failed_logins: int
    access_denied: int
    by_action: dict[str, int]


class AuditSuppressionResponse(BaseModel):
    available: bool
    duplicates: int | None = None
    rate_limited: int | None = None
    total_suppressed: int | None = None
    scope: str = "cumulative"
