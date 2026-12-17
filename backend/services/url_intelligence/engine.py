from __future__ import annotations

import asyncio
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from config import get_settings
from services.url_intelligence.expander import RedirectTraceResult, RedirectTracer
from services.url_intelligence.lexical_analyzer import (
    TRUSTED_SAFE_DOMAINS,
    LexicalAnalysisResult,
    LexicalAnalyzer,
)
from services.url_intelligence.reputation_analyzer import (
    DomainReputationAnalyzer,
    DomainReputationResult,
)


class UrlAnalysisItem(BaseModel):
    original_url: str
    final_url: str
    redirect_chain: List[str] = Field(default_factory=list)
    domain_age_days: Optional[int] = None
    is_shortened: bool = False
    typosquat_target: Optional[str] = None
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Literal["safe", "suspicious", "malicious"]
    flags: List[str] = Field(default_factory=list)
    # Extended diagnostic metadata
    risk_tier: Literal["Low Risk", "Suspicious", "High Risk"] = "Low Risk"
    registrar: Optional[str] = None
    country: Optional[str] = None
    ssl_valid: Optional[bool] = None
    ssl_issuer: Optional[str] = None
    ssrf_blocked: bool = False
    override_applied: bool = False
    override_reason: Optional[str] = None


class UrlAnalysisResponse(BaseModel):
    results: List[UrlAnalysisItem] = Field(default_factory=list)


class UrlIntelligenceResponse(BaseModel):
    original_url: str
    final_url: str
    verdict: Literal["safe", "suspicious", "malicious"]
    risk_score: int = Field(..., ge=0, le=100)
    risk_tier: Literal["Low Risk", "Suspicious", "High Risk"]
    override_applied: bool = False
    override_reason: Optional[str] = None
    redirect_trace: RedirectTraceResult
    lexical_analysis: LexicalAnalysisResult
    reputation_analysis: DomainReputationResult
    anomalies: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)


class UrlIntelligenceEngine:
    """Orchestrates RedirectTracer -> parallel LexicalAnalyzer & DomainReputationAnalyzer -> scoring."""

    def __init__(
        self,
        tracer: Optional[RedirectTracer] = None,
        lexical_analyzer: Optional[LexicalAnalyzer] = None,
        reputation_analyzer: Optional[DomainReputationAnalyzer] = None,
    ) -> None:
        settings = get_settings()
        self.tracer = tracer or RedirectTracer(timeout=settings.http_timeout_seconds)
        self.lexical_analyzer = lexical_analyzer or LexicalAnalyzer()
        self.reputation_analyzer = reputation_analyzer or DomainReputationAnalyzer()

    async def analyze_url(self, raw_url: str) -> UrlIntelligenceResponse:
        trace = await self.tracer.trace(raw_url)

        if trace.ssrf_blocked:
            lexical = self.lexical_analyzer.analyze(trace.final_url)
            reputation = DomainReputationResult(
                registered_domain=lexical.registered_domain,
                reputation_source="ssrf-policy-block",
                reputation_score=95,
                notes=[trace.ssrf_reason or "Blocked private/internal network target"],
            )
            anomalies = [trace.ssrf_reason or "SSRF target blocked"] + lexical.anomalies
            return UrlIntelligenceResponse(
                original_url=trace.original_url,
                final_url=trace.final_url,
                verdict="malicious",
                risk_score=95,
                risk_tier="High Risk",
                override_applied=True,
                override_reason=trace.ssrf_reason or "SSRF protection blocked private/internal IP target.",
                redirect_trace=trace,
                lexical_analysis=lexical,
                reputation_analysis=reputation,
                anomalies=anomalies,
                recommended_actions=[
                    "Do not open this link — it targets a private or internal network address.",
                ],
            )

        lexical, reputation = await asyncio.gather(
            asyncio.to_thread(self.lexical_analyzer.analyze, trace.final_url),
            self.reputation_analyzer.analyze(trace.final_url),
        )

        is_unverified = lexical.registered_domain not in TRUSTED_SAFE_DOMAINS
        shortener_bonus = 12 if trace.is_shortened and is_unverified else 0
        weighted = int(
            round(0.60 * lexical.lexical_score + 0.45 * reputation.reputation_score + shortener_bonus)
        )
        risk_score = min(100, max(lexical.lexical_score, weighted))

        override_applied = False
        override_reasons: List[str] = []
        if lexical.is_typosquatting:
            override_reasons.append(
                f"Confirmed typosquatting/impersonation of '{lexical.typosquat_target}'"
            )
        if reputation.is_newly_registered and (lexical.lexical_score >= 25 or trace.is_shortened):
            override_reasons.append(
                f"Newly registered domain ({reputation.domain_age_days} days old) with suspicious link signals"
            )
        if reputation.safe_browsing_flagged:
            override_reasons.append("Flagged by Google Safe Browsing")
        if reputation.virustotal_flagged:
            override_reasons.append("Flagged by VirusTotal threat intelligence")

        if override_reasons:
            risk_score = max(risk_score, 75)
            override_applied = True

        if risk_score >= 70:
            risk_tier: Literal["Low Risk", "Suspicious", "High Risk"] = "High Risk"
            verdict: Literal["safe", "suspicious", "malicious"] = "malicious"
        elif risk_score >= 30:
            risk_tier = "Suspicious"
            verdict = "suspicious"
        else:
            risk_tier = "Low Risk"
            verdict = "safe"

        flags: List[str] = []
        if trace.is_shortened and is_unverified:
            flags.append("Shortened URL redirects to an unverified domain")
        elif trace.is_shortened:
            flags.append(f"Shortened URL expanded across {trace.hop_count} hop(s) to '{trace.final_url}'")

        for item in [*lexical.anomalies, *reputation.notes]:
            if item not in flags:
                flags.append(item)

        if verdict == "malicious":
            actions = [
                "Do not open this link or enter any credentials, OTPs, or payment details.",
                "Navigate to the official organization website directly via bookmark or search.",
            ]
        elif verdict == "suspicious":
            actions = [
                "Verify the destination domain carefully before proceeding or signing in.",
                "Avoid submitting sensitive personal data on unverified domains.",
            ]
        else:
            actions = [
                "No strong technical threats detected; verify unexpected links if received unsolicited.",
            ]

        return UrlIntelligenceResponse(
            original_url=trace.original_url,
            final_url=trace.final_url,
            verdict=verdict,
            risk_score=risk_score,
            risk_tier=risk_tier,
            override_applied=override_applied,
            override_reason="; ".join(override_reasons) if override_reasons else None,
            redirect_trace=trace,
            lexical_analysis=lexical,
            reputation_analysis=reputation,
            anomalies=flags,
            recommended_actions=actions,
        )

    async def analyze_urls(self, raw_urls: List[str]) -> UrlAnalysisResponse:
        """Analyze a list of URLs concurrently and format into UrlAnalysisResponse."""
        detailed_results = await asyncio.gather(*(self.analyze_url(u) for u in raw_urls))
        items = [
            UrlAnalysisItem(
                original_url=res.original_url,
                final_url=res.final_url,
                redirect_chain=res.redirect_trace.redirect_chain,
                domain_age_days=res.reputation_analysis.domain_age_days,
                is_shortened=res.redirect_trace.is_shortened,
                typosquat_target=res.lexical_analysis.typosquat_target,
                risk_score=res.risk_score,
                verdict=res.verdict,
                flags=res.anomalies,
                risk_tier=res.risk_tier,
                registrar=res.reputation_analysis.registrar,
                country=res.reputation_analysis.country,
                ssl_valid=res.reputation_analysis.ssl_valid,
                ssl_issuer=res.reputation_analysis.ssl_issuer,
                ssrf_blocked=res.redirect_trace.ssrf_blocked,
                override_applied=res.override_applied,
                override_reason=res.override_reason,
            )
            for res in detailed_results
        ]
        return UrlAnalysisResponse(results=items)


def get_url_intelligence_engine() -> UrlIntelligenceEngine:
    return UrlIntelligenceEngine()
