from __future__ import annotations

from typing import List

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from services.url_intelligence import (
    UrlAnalysisResponse,
    get_url_intelligence_engine,
)

router = APIRouter(prefix="/api/v1/url", tags=["URL Intelligence"])


class UrlBatchRequest(BaseModel):
    urls: List[str] = Field(
        ...,
        min_length=1,
        max_length=50,
        description="List of standalone URLs or extracted_entities.urls from Step 1",
    )


@router.post("/analyze", response_model=UrlAnalysisResponse)
async def analyze_urls_endpoint(payload: UrlBatchRequest) -> UrlAnalysisResponse:
    """
    Step 2 URL & Link Intelligence endpoint.
    Accepts `{"urls": ["..."]}` (including `extracted_entities.urls` from Step 1),
    normalizes defanged links, safely expands redirects, and runs lexical + reputation analysis.
    """
    cleaned_urls = [u.strip() for u in payload.urls if u and u.strip()]
    if not cleaned_urls:
        raise HTTPException(status_code=422, detail="Provide at least one non-empty URL in 'urls'.")

    engine = get_url_intelligence_engine()
    try:
        return await engine.analyze_urls(cleaned_urls)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
