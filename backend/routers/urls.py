from __future__ import annotations

import asyncio
from typing import List

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from services.url_intelligence import (
    UrlIntelligenceResponse,
    get_url_intelligence_engine,
)

router = APIRouter(prefix="/api/v1/urls", tags=["URL Intelligence"])


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, description="URL or domain to trace and analyze")


class UrlBatchAnalyzeRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=25, description="List of URLs to inspect")


class UrlBatchAnalyzeResponse(BaseModel):
    results: List[UrlIntelligenceResponse]
    highest_risk_score: int


@router.post("/analyze", response_model=UrlIntelligenceResponse)
async def analyze_single_url(payload: UrlAnalyzeRequest) -> UrlIntelligenceResponse:
    """
    Step 2 URL & Link Intelligence endpoint.
    Safely traces redirects (with SSRF protection), performs RapidFuzz lexical/typosquatting
    analysis, and queries WHOIS/SSL/Safe Browsing/VirusTotal reputation signals.
    """
    engine = get_url_intelligence_engine()
    try:
        return await engine.analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/analyze-batch", response_model=UrlBatchAnalyzeResponse)
async def analyze_batch_urls(payload: UrlBatchAnalyzeRequest) -> UrlBatchAnalyzeResponse:
    """Concurrently inspect multiple URLs using the URL & Link Intelligence Engine."""
    engine = get_url_intelligence_engine()
    try:
        results = await asyncio.gather(*(engine.analyze_url(u) for u in payload.urls))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    highest = max((r.risk_score for r in results), default=0)
    return UrlBatchAnalyzeResponse(results=results, highest_risk_score=highest)
