"""Phishing URL analysis endpoint."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.deps import require_api_key
from app.core.detection.phishing import analyze_url


router = APIRouter(
    prefix="/phishing",
    tags=["Phishing Intelligence"],
    dependencies=[Depends(require_api_key)],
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
