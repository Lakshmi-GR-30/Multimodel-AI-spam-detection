from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Literal, Optional
import uuid

from pydantic import BaseModel, Field

from services.audio_pipeline import (
    AudioExtractionResponse,
    ExtractedEntities,
    TranscriptSegment,
)
from services.nlp_classifier import (
    HighlightedPhraseReason,
    SemanticScamAssessment,
)
from services.url_intelligence import UrlAnalysisItem


RiskTier = Literal["Low Risk", "Suspicious", "High Risk"]


class AudioMetadataSummary(BaseModel):
    raw_transcript: str
    normalized_transcript: str
    language: str = "en"
    language_probability: float = 0.0
    duration_seconds: float = 0.0
    segments: List[TranscriptSegment] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    nlp_risk_score: int = 0
    max_url_risk_score: int = 0
    entity_bonus: int = 0
    formula_used: str = ""


class UnifiedRiskReport(BaseModel):
    scan_id: str
    input_type: str
    overall_score: int = Field(..., ge=0, le=100)
    risk_tier: RiskTier
    scam_category: str
    is_likely_legitimate_alert: bool = False
    override_applied: bool = False
    override_reason: Optional[str] = None
    analyzed_text: str = ""
    audio_metadata: Optional[AudioMetadataSummary] = None
    extracted_entities: ExtractedEntities = Field(default_factory=ExtractedEntities)
    url_results: List[UrlAnalysisItem] = Field(default_factory=list)
    nlp_assessment: Optional[SemanticScamAssessment] = None
    highlighted_phrases: List[HighlightedPhraseReason] = Field(default_factory=list)
    red_flags: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    plain_language_explanation: str = ""
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    created_at: str


def _determine_risk_tier(score: int) -> RiskTier:
    if score >= 70:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Low Risk"


def _format_category_label(raw_category: str, has_malicious_url: bool, has_url: bool) -> str:
    mapping = {
        "kyc_bank_impersonation": "KYC / Bank Impersonation",
        "delivery_customs_phishing": "Delivery / Customs Phishing",
        "government_authority_extortion": "Government / Authority Extortion",
        "financial_lure_scam": "Financial / Gift-Card Lure",
        "crypto_fraud": "Cryptocurrency Fraud",
        "social_engineering_phishing": "Social Engineering Phishing",
        "legitimate_transactional_alert": "Legitimate Transactional Alert",
        "benign_communication": "Low-Risk / Benign",
    }
    if has_malicious_url and raw_category in ("", "benign_communication", "legitimate_transactional_alert"):
        return "Malicious Link / Typosquatting"
    if raw_category in mapping:
        return mapping[raw_category]
    if has_url and not raw_category:
        return "URL Threat Inspection"
    return raw_category.replace("_", " ").title() or "General Assessment"


def aggregate_unified_report(
    *,
    input_type: str,
    analyzed_text: str,
    audio_result: Optional[AudioExtractionResponse],
    entities: ExtractedEntities,
    url_results: List[UrlAnalysisItem],
    nlp_assessment: Optional[SemanticScamAssessment],
) -> UnifiedRiskReport:
    """
    Combine outputs from Step 1 (Entities/Audio), Step 2 (URL Intelligence),
    and Step 3 (NLP & LLM Semantic Reasoning) into a calibrated UnifiedRiskReport.
    """
    has_text = bool(analyzed_text.strip())
    has_urls = len(url_results) > 0

    max_url_score = max((u.risk_score for u in url_results), default=0)
    nlp_score = nlp_assessment.nlp_risk_score if nlp_assessment is not None else 0
    is_legit_alert = bool(nlp_assessment and nlp_assessment.is_likely_legitimate_alert)

    has_crypto_or_payment = bool(entities.crypto_wallets or entities.payment_handles)
    entity_bonus = 10 if (has_crypto_or_payment and not is_legit_alert) else 0

    if has_text and has_urls:
        base_score = int(round(0.50 * max_url_score + 0.50 * nlp_score)) + entity_bonus
        formula_used = "0.50 * max_url_risk_score + 0.50 * nlp_risk_score" + (" + 10 (entity_bonus)" if entity_bonus else "")
    elif has_text:
        base_score = nlp_score + entity_bonus
        formula_used = "nlp_risk_score" + (" + 10 (entity_bonus)" if entity_bonus else "")
    else:
        base_score = max_url_score
        formula_used = "max_url_risk_score"

    overall_score = max(0, min(100, base_score))

    # Hard Safety Overrides
    override_applied = False
    override_reason: Optional[str] = None

    malicious_or_typo_urls = [
        u for u in url_results if u.verdict == "malicious" or bool(u.typosquat_target)
    ]
    all_urls_safe = all(u.verdict == "safe" for u in url_results)

    if malicious_or_typo_urls:
        if overall_score < 80:
            overall_score = 80
        override_applied = True
        targets = [u.typosquat_target or u.final_url for u in malicious_or_typo_urls]
        override_reason = (
            "Hard safety override enforced (>= 80): malicious or typosquatted link detected "
            f"({', '.join(targets[:3])})."
        )
    elif is_legit_alert and all_urls_safe:
        if overall_score > 25:
            overall_score = 25
            override_applied = True
            override_reason = (
                "False-positive calibration cap (<= 25): recognized legitimate transactional/OTP alert "
                "with no malicious URLs."
            )

    risk_tier = _determine_risk_tier(overall_score)
    raw_category = nlp_assessment.scam_category if nlp_assessment else ""
    scam_category = _format_category_label(raw_category, bool(malicious_or_typo_urls), has_urls)

    # Highlighted phrases (include any malicious/suspicious URL substrings present in analyzed_text)
    highlighted: List[HighlightedPhraseReason] = list(
        nlp_assessment.highlighted_phrases if nlp_assessment else []
    )
    seen_phrases = {p.phrase.lower() for p in highlighted}
    if analyzed_text:
        lowered_text = analyzed_text.lower()
        for url_item in url_results:
            if url_item.verdict in {"malicious", "suspicious"}:
                for candidate in (url_item.original_url, url_item.final_url):
                    idx = lowered_text.find(candidate.lower())
                    if idx != -1:
                        exact = analyzed_text[idx : idx + len(candidate)]
                        if exact.lower() not in seen_phrases:
                            seen_phrases.add(exact.lower())
                            highlighted.append(
                                HighlightedPhraseReason(
                                    phrase=exact,
                                    reason=url_item.flags[0] if url_item.flags else "Flagged suspicious destination link",
                                )
                            )
                        break

    # Unified Red-Flag Merger (prioritize URL critical flags -> NLP reasons -> entity signals)
    ranked_flags: List[str] = []

    def _add_flag(msg: str) -> None:
        cleaned = msg.strip()
        if cleaned and cleaned not in ranked_flags:
            ranked_flags.append(cleaned)

    for u in sorted(url_results, key=lambda x: x.risk_score, reverse=True):
        if u.verdict in {"malicious", "suspicious"} or u.risk_score >= 30:
            for fl in u.flags:
                _add_flag(fl)

    for hp in highlighted:
        _add_flag(f"Phrase \"{hp.phrase}\": {hp.reason}")

    if entities.crypto_wallets and not is_legit_alert:
        _add_flag(f"Contains cryptocurrency wallet address ({entities.crypto_wallets[0]})")
    if entities.payment_handles and not is_legit_alert:
        _add_flag(f"Requests or references external payment handle ({', '.join(entities.payment_handles[:2])})")
    if entities.phone_numbers and risk_tier != "Low Risk":
        _add_flag(f"Includes callback phone number ({', '.join(entities.phone_numbers[:2])})")

    # Tailored Recommended Actions
    if risk_tier == "High Risk":
        actions = [
            "Do not click the link or enter credentials, OTPs, PINs, or banking details.",
            "Block the sender and report to cybercrime.gov.in / 1930 (or your national fraud hotline).",
            "If you already interacted or shared details, immediately contact your bank via the official number on your card and freeze compromised accounts.",
        ]
    elif risk_tier == "Suspicious":
        actions = [
            "Pause and independently verify the sender using an official website or trusted phone number.",
            "Do not enter passwords, one-time passcodes (OTPs), or payment card information from this message.",
            "Avoid forwarding or opening shortened links without verifying the final destination.",
        ]
    else:
        actions = [
            "No major scam indicators were detected.",
            "As a general precaution, never share one-time passcodes (OTPs) or PINs with anyone, even if they claim to be bank staff.",
        ]

    # Unified plain-language explanation
    if override_applied and malicious_or_typo_urls and nlp_score < 40 and has_text:
        explanation = (
            f"High Risk ({overall_score}/100): Even though the surrounding wording appears calm, "
            f"a dangerous or typosquatted link ({malicious_or_typo_urls[0].final_url}) was detected."
        )
    elif nlp_assessment and nlp_assessment.plain_language_explanation:
        explanation = nlp_assessment.plain_language_explanation
    elif malicious_or_typo_urls:
        explanation = (
            f"High Risk ({overall_score}/100): Link inspection flagged '{malicious_or_typo_urls[0].final_url}' "
            "due to brand impersonation or malicious domain signals."
        )
    elif risk_tier == "Suspicious":
        explanation = f"Suspicious ({overall_score}/100): Moderate warning signs require independent verification."
    else:
        explanation = f"Low Risk ({overall_score}/100): No significant phishing or social-engineering threats detected."

    audio_meta = (
        AudioMetadataSummary(
            raw_transcript=audio_result.raw_transcript,
            normalized_transcript=audio_result.normalized_transcript,
            language=audio_result.language,
            language_probability=audio_result.language_probability,
            duration_seconds=audio_result.duration_seconds,
            segments=audio_result.segments,
        )
        if audio_result is not None
        else None
    )

    return UnifiedRiskReport(
        scan_id=str(uuid.uuid4()),
        input_type=input_type,
        overall_score=overall_score,
        risk_tier=risk_tier,
        scam_category=scam_category,
        is_likely_legitimate_alert=is_legit_alert and all_urls_safe,
        override_applied=override_applied,
        override_reason=override_reason,
        analyzed_text=analyzed_text,
        audio_metadata=audio_meta,
        extracted_entities=entities,
        url_results=url_results,
        nlp_assessment=nlp_assessment,
        highlighted_phrases=highlighted,
        red_flags=ranked_flags,
        recommended_actions=actions,
        plain_language_explanation=explanation,
        score_breakdown=ScoreBreakdown(
            nlp_risk_score=nlp_score,
            max_url_risk_score=max_url_score,
            entity_bonus=entity_bonus,
            formula_used=formula_used,
        ),
        created_at=datetime.now(timezone.utc).isoformat(),
    )
