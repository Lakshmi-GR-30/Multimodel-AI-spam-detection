from __future__ import annotations

import asyncio
from typing import Dict, List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile

from core.security import validate_audio_size, validate_text_payload
from database import ScanHistoryResponse, get_recent_scans, log_scan_history
from services.audio_pipeline import (
    AudioExtractionResponse,
    AudioTranscriber,
    EntityExtractor,
    ExtractedEntities,
    run_audio_extraction_pipeline,
)
from services.cache import UrlAnalysisCache, get_url_cache
from services.nlp_classifier import (
    LlmScamReasoner,
    NlpAnalyzeRequest,
    SemanticScamAssessment,
    get_llm_reasoner,
)
from services.risk_aggregator import UnifiedRiskReport, aggregate_unified_report
from services.url_intelligence import (
    UrlAnalysisItem,
    UrlIntelligenceEngine,
    get_url_intelligence_engine,
)

router = APIRouter(prefix="/api/v1", tags=["Unified Orchestration"])


def _merge_entities(
    primary: Optional[ExtractedEntities],
    secondary: Optional[ExtractedEntities],
    extra_urls: List[str],
) -> ExtractedEntities:
    def _dedup(items: List[str]) -> List[str]:
        seen = set()
        out = []
        for item in items:
            cleaned = item.strip()
            if not cleaned:
                continue
            key = cleaned.lower()
            if key not in seen:
                seen.add(key)
                out.append(cleaned)
        return out

    p = primary or ExtractedEntities()
    s = secondary or ExtractedEntities()
    return ExtractedEntities(
        urls=_dedup([*extra_urls, *p.urls, *s.urls]),
        phone_numbers=_dedup([*p.phone_numbers, *s.phone_numbers]),
        crypto_wallets=_dedup([*p.crypto_wallets, *s.crypto_wallets]),
        payment_handles=_dedup([*p.payment_handles, *s.payment_handles]),
        organizations=_dedup([*p.organizations, *s.organizations]),
        amounts=_dedup([*p.amounts, *s.amounts]),
    )


async def _analyze_urls_with_cache(
    urls: List[str],
    url_engine: UrlIntelligenceEngine,
    cache: UrlAnalysisCache,
) -> List[UrlAnalysisItem]:
    if not urls:
        return []

    results_by_url: Dict[str, UrlAnalysisItem] = {}
    uncached: List[str] = []
    for u in urls:
        cached = cache.get(u)
        if cached is not None:
            results_by_url[u] = cached
        else:
            uncached.append(u)

    if uncached:
        batch_resp = await url_engine.analyze_urls(uncached)
        for req_url, item in zip(uncached, batch_resp.results):
            cache.set(req_url, item)
            results_by_url[req_url] = item

    return [results_by_url[u] for u in urls if u in results_by_url]


@router.post("/analyze", response_model=UnifiedRiskReport)
async def unified_analyze(
    request: Request,
    text: Optional[str] = Form(default=None),
    url: Optional[str] = Form(default=None),
    audio_file: Optional[UploadFile] = File(default=None),
) -> UnifiedRiskReport:
    """
    Unified Step 4 Orchestration Endpoint (`POST /api/v1/analyze`).
    Accepts `multipart/form-data` (or `application/json`) containing `text`, `url`,
    and/or `audio_file`, executes Steps 1–3, aggregates risk with hard safety overrides,
    logs anonymized telemetry to SQLite, and returns `UnifiedRiskReport`.
    """
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if isinstance(body, dict):
            text = body.get("text")
            url = body.get("url")
            audio_file = None

    cleaned_text = validate_text_payload(text)
    cleaned_url = (url or "").strip()

    audio_result: Optional[AudioExtractionResponse] = None
    modes: List[str] = []

    if audio_file is not None and audio_file.filename:
        file_bytes = await audio_file.read()
        validate_audio_size(file_bytes)
        try:
            audio_result = await run_audio_extraction_pipeline(
                file_bytes=file_bytes,
                filename=audio_file.filename,
            )
            modes.append("audio")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    if cleaned_text:
        modes.append("text")
    if cleaned_url:
        modes.append("url")

    if not modes:
        raise HTTPException(
            status_code=422,
            detail="Provide at least one input: 'text', 'url', or 'audio_file'.",
        )

    # Combine raw text + normalized audio transcript
    text_parts = [p for p in (cleaned_text, audio_result.normalized_transcript if audio_result else "") if p]
    analyzed_text = "\n\n".join(text_parts)

    # Extract entities/URLs from pasted text as well
    text_entities: Optional[ExtractedEntities] = None
    if cleaned_text:
        entity_extractor = EntityExtractor()
        _, text_entities = entity_extractor.extract(cleaned_text)

    merged_entities = _merge_entities(
        primary=audio_result.extracted_entities if audio_result else None,
        secondary=text_entities,
        extra_urls=[cleaned_url] if cleaned_url else [],
    )

    url_engine = get_url_intelligence_engine()
    url_cache = get_url_cache()
    llm_reasoner: LlmScamReasoner = get_llm_reasoner()

    source_type = "voice_transcript" if audio_result is not None and not cleaned_text else "sms"

    async def _run_nlp() -> Optional[SemanticScamAssessment]:
        if not analyzed_text.strip():
            return None
        nlp_req = NlpAnalyzeRequest(
            text=analyzed_text,
            source_type=source_type,
            extracted_urls=merged_entities.urls,
            extracted_entities={
                "phone_numbers": merged_entities.phone_numbers,
                "crypto_wallets": merged_entities.crypto_wallets,
                "payment_handles": merged_entities.payment_handles,
                "organizations": merged_entities.organizations,
                "amounts": merged_entities.amounts,
            },
        )
        return await llm_reasoner.analyze(nlp_req)

    try:
        url_results, nlp_assessment = await asyncio.gather(
            _analyze_urls_with_cache(merged_entities.urls, url_engine, url_cache),
            _run_nlp(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    input_type = "+".join(modes)
    report = aggregate_unified_report(
        input_type=input_type,
        analyzed_text=analyzed_text,
        audio_result=audio_result,
        entities=merged_entities,
        url_results=url_results,
        nlp_assessment=nlp_assessment,
    )

    # Persist anonymized scan summary to SQLite
    await log_scan_history(
        scan_id=report.scan_id,
        input_type=report.input_type,
        overall_score=report.overall_score,
        risk_tier=report.risk_tier,
        scam_category=report.scam_category,
        created_at=report.created_at,
    )

    return report


@router.get("/history", response_model=ScanHistoryResponse)
async def fetch_scan_history(limit: int = Query(default=20, ge=1, le=100)) -> ScanHistoryResponse:
    """Return recent anonymized scan history entries from SQLite."""
    scans = await get_recent_scans(limit=limit)
    return ScanHistoryResponse(scans=scans)


@router.get("/health")
async def v1_health_check() -> dict:
    """Non-blocking health endpoint reporting API readiness and Whisper model load status."""
    instance = AudioTranscriber._instance
    whisper_loaded = bool(instance is not None and getattr(instance, "_model", None) is not None)
    return {
        "status": "ok",
        "whisper_loaded": whisper_loaded,
    }
