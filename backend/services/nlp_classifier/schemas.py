from __future__ import annotations

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SourceType = Literal["sms", "email", "voice_transcript"]


class HighlightedPhraseReason(BaseModel):
    phrase: str = Field(..., description="Exact substring from the analyzed text")
    reason: str = Field(..., description="Plain-language explanation of why this phrase is risky")


class DetectedSpan(BaseModel):
    start: int
    end: int
    phrase: str
    tactic: str
    reason: str
    weight: int


class LocalClassificationResult(BaseModel):
    local_score: int = Field(..., ge=0, le=100)
    local_probability: float = Field(..., ge=0.0, le=1.0)
    transformer_used: bool = False
    transformer_label: Optional[str] = None
    transformer_probability: Optional[float] = None
    tactics_detected: List[str] = Field(default_factory=list)
    detected_spans: List[DetectedSpan] = Field(default_factory=list)
    inferred_category: str = "benign_communication"
    is_likely_legitimate_alert: bool = False


class NlpAnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Raw SMS/email text or normalized_transcript from Step 1")
    source_type: SourceType = Field(default="sms")
    extracted_urls: List[str] = Field(default_factory=list)
    extracted_entities: Optional[Dict[str, List[str]]] = Field(
        default=None,
        description="Optional Step 1 extracted_entities context (phone_numbers, crypto_wallets, payment_handles, etc.)",
    )


class SemanticScamAssessment(BaseModel):
    scam_probability: float = Field(..., ge=0.0, le=1.0)
    nlp_risk_score: int = Field(..., ge=0, le=100)
    scam_category: str = Field(..., description="Classified scam or communication category")
    tactics_detected: List[str] = Field(default_factory=list)
    highlighted_phrases: List[HighlightedPhraseReason] = Field(default_factory=list)
    plain_language_explanation: str
    is_likely_legitimate_alert: bool = False
