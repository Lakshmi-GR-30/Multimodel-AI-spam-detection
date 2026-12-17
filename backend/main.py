from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from config import get_settings
from core.security import rate_limit_analyze_middleware
from database import init_db
from routers.analyze import router as analyze_v1_router
from routers.audio import router as audio_router
from routers.report import router as report_router
from routers.text_check import router as text_check_router
from routers.url_check import router as url_check_router
from routers.urls import router as urls_router
from schemas.response import AnalyzeJsonRequest, AnalyzeResponse
from services.analyzers.nlp_analyzer import analyze_nlp_social_engineering
from services.analyzers.reputation_analyzer import analyze_urls_reputation
from services.analyzers.url_analyzer import analyze_urls_technical
from services.extractor import extract_and_expand_urls, transcribe_audio
from services.scorer import aggregate_risk_assessment

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="ScamGuard AI API",
    description="Multi-modal AI Scam Detection System analyzing text, voice notes, and URLs.",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=r"^(chrome-extension|moz-extension|extension)://.*$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.middleware("http")(rate_limit_analyze_middleware)

app.include_router(audio_router)
app.include_router(url_check_router)
app.include_router(urls_router)
app.include_router(text_check_router)
app.include_router(analyze_v1_router)
app.include_router(report_router)


@app.get("/health")
async def health_check() -> dict:
    return {
        "status": "ok",
        "service": "ScamGuard AI",
        "gemini_configured": bool(settings.gemini_api_key),
        "safe_browsing_configured": bool(settings.safe_browsing_api_key),
        "virustotal_configured": bool(settings.virustotal_api_key),
    }


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_submission(
    request: Request,
    text: Optional[str] = Form(default=None),
    url: Optional[str] = Form(default=None),
    audio_file: Optional[UploadFile] = File(default=None),
) -> AnalyzeResponse:
    """
    Central Ingestion & Orchestration Endpoint.
    Accepts either `application/json` (`{"text": ..., "url": ...}`) or `multipart/form-data`
    (`text`, `url`, `audio_file` supporting .mp3, .wav, .ogg).
    """
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            raw_body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        parsed = AnalyzeJsonRequest.model_validate(raw_body)
        text = parsed.text
        url = parsed.url
        audio_file = None

    input_modes: list[str] = []
    cleaned_text = (text or "").strip()
    cleaned_url = (url or "").strip()

    transcript: Optional[str] = None
    transcription_provider: Optional[str] = None

    if audio_file is not None and audio_file.filename:
        try:
            file_bytes = await audio_file.read()
            transcript, transcription_provider = await transcribe_audio(
                file_bytes=file_bytes,
                filename=audio_file.filename,
                content_type=audio_file.content_type,
            )
            input_modes.append("audio")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if cleaned_text:
        input_modes.append("text")
    if cleaned_url:
        input_modes.append("url")

    if not input_modes:
        raise HTTPException(
            status_code=422,
            detail="Please provide at least one input: 'text', 'url', or 'audio_file' (.mp3, .wav, .ogg).",
        )

    # Combine provided text and audio transcript for unified NLP + URL extraction
    text_segments = [seg for seg in (cleaned_text, transcript) if seg]
    combined_text = "\n\n".join(text_segments)

    # 1. Extraction Layer
    url_candidates = await extract_and_expand_urls(
        text=combined_text,
        standalone_url=cleaned_url or None,
        timeout=settings.http_timeout_seconds,
    )

    # 2. Parallel Analysis Layer (Engine A + Engine B + Engine C via asyncio.gather)
    url_batch, rep_batch, nlp_result = await asyncio.gather(
        analyze_urls_technical(url_candidates),
        analyze_urls_reputation(url_candidates),
        analyze_nlp_social_engineering(combined_text, url_candidates),
    )

    # 3. Risk Aggregation & Scoring Engine + Explanation Payload
    return aggregate_risk_assessment(
        input_modes=input_modes,
        analyzed_text=combined_text,
        transcript=transcript,
        transcription_provider=transcription_provider,
        url_batch=url_batch,
        rep_batch=rep_batch,
        nlp_result=nlp_result,
    )
