from __future__ import annotations

from fastapi import APIRouter, HTTPException

from services.nlp_classifier import (
    NlpAnalyzeRequest,
    SemanticScamAssessment,
    get_llm_reasoner,
)

router = APIRouter(prefix="/api/v1/nlp", tags=["NLP Classification"])


@router.post("/analyze", response_model=SemanticScamAssessment)
async def analyze_text_scam(payload: NlpAnalyzeRequest) -> SemanticScamAssessment:
    """
    Step 3 Text & Transcript Scam Classification endpoint.
    Accepts raw SMS/email text or `normalized_transcript` from Step 1 alongside
    optional extracted URLs/entities, and runs Stage A (local classifier/tactile scanner)
    + Stage B (Gemini 2.5 Flash structured semantic reasoning with fallback).
    """
    if not payload.text.strip():
        raise HTTPException(status_code=422, detail="Input 'text' cannot be empty.")

    reasoner = get_llm_reasoner()
    return await reasoner.analyze(payload)
