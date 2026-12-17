from typing import List, Literal, Optional
from pydantic import BaseModel, Field


RiskTier = Literal["Low Risk", "Suspicious", "High Risk"]
UrlVerdict = Literal["safe", "suspicious", "malicious", "unknown"]
PhraseSeverity = Literal["high", "medium", "low"]


class HighlightedPhrase(BaseModel):
    phrase: str = Field(..., description="Exact substring from the analyzed text to highlight")
    category: str = Field(..., description="Social engineering or technical category")
    severity: PhraseSeverity = Field(..., description="Severity of the flagged phrase")
    explanation: str = Field(..., description="Why this phrase is risky")


class ExtractedUrlDetail(BaseModel):
    original_url: str
    expanded_url: str
    was_shortened: bool = False
    domain: str
    registered_domain: str
    subdomain: str = ""
    tld: str = ""
    verdict: UrlVerdict = "unknown"
    risk_score: int = Field(0, ge=0, le=100)
    is_typosquatting: bool = False
    typosquat_target: Optional[str] = None
    levenshtein_distance: Optional[int] = None
    domain_age_days: Optional[int] = None
    is_newly_registered: bool = False
    ssl_valid: Optional[bool] = None
    reputation_source: str = "heuristic"
    reputation_flagged: bool = False
    anomalies: List[str] = Field(default_factory=list)


class NlpAnalysisResult(BaseModel):
    scam_likelihood_score: int = Field(0, ge=0, le=100)
    tactics_detected: List[str] = Field(default_factory=list)
    urgency_score: int = Field(0, ge=0, le=100)
    authority_impersonation: bool = False
    fear_tactics: bool = False
    credential_harvesting: bool = False
    financial_or_giftcard_demand: bool = False
    summary: str = ""
    red_flags: List[str] = Field(default_factory=list)
    highlighted_phrases: List[HighlightedPhrase] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    analysis_provider: str = "heuristic-fallback"


class EngineBreakdown(BaseModel):
    url_score: int = Field(0, ge=0, le=100)
    reputation_score: int = Field(0, ge=0, le=100)
    nlp_score: int = Field(0, ge=0, le=100)
    override_applied: bool = False
    override_reason: Optional[str] = None


class AnalyzeJsonRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = None


class AnalyzeResponse(BaseModel):
    overall_score: int = Field(..., ge=0, le=100)
    risk_tier: RiskTier
    input_modes: List[str] = Field(default_factory=list)
    analyzed_text: str = ""
    transcript: Optional[str] = None
    transcription_provider: Optional[str] = None
    extracted_urls: List[ExtractedUrlDetail] = Field(default_factory=list)
    red_flags: List[str] = Field(default_factory=list)
    highlighted_phrases: List[HighlightedPhrase] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    summary: str = ""
    engine_breakdown: EngineBreakdown
