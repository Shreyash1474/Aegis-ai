"""Phishing URL analysis endpoint."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.auth_deps import require_permission
from app.api.auth import require_same_origin
from app.core.security.permissions import Permission
from app.core.detection.phishing import analyze_url


router = APIRouter(
    prefix="/phishing",
    tags=["Phishing Intelligence"],
    dependencies=[
        Depends(require_permission(Permission.ANALYZE_PHISHING)),
        Depends(require_same_origin),
    ],
)


class PhishingRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@router.post("/analyze")
def analyze_phishing_url(request: PhishingRequest):
    try:
        return analyze_url(request.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from None
