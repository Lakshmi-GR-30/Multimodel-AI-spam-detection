from __future__ import annotations

from typing import List

from schemas.response import (
    AnalyzeResponse,
    EngineBreakdown,
    ExtractedUrlDetail,
    HighlightedPhrase,
    NlpAnalysisResult,
    RiskTier,
    UrlVerdict,
)
from services.analyzers.reputation_analyzer import ReputationAnalysisBatch
from services.analyzers.url_analyzer import UrlAnalysisBatch


def _determine_tier(score: int) -> RiskTier:
    if score >= 70:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Low Risk"


def _determine_url_verdict(url_score: int, is_typosquatting: bool, reputation_flagged: bool) -> UrlVerdict:
    if is_typosquatting or reputation_flagged or url_score >= 70:
        return "malicious"
    if url_score >= 30:
        return "suspicious"
    return "safe"


def aggregate_risk_assessment(
    *,
    input_modes: List[str],
    analyzed_text: str,
    transcript: str | None,
    transcription_provider: str | None,
    url_batch: UrlAnalysisBatch,
    rep_batch: ReputationAnalysisBatch,
    nlp_result: NlpAnalysisResult,
) -> AnalyzeResponse:
    """Combine parallel engine outputs into a calibrated 0-100 risk assessment with deterministic overrides."""
    extracted_details: List[ExtractedUrlDetail] = []
    override_reasons: List[str] = []

    for finding in url_batch.findings:
        rep = rep_batch.findings.get(finding.original_url)
        rep_score = rep.reputation_score if rep else 0
        rep_flagged = rep.reputation_flagged if rep else False
        combined_anomalies = list(finding.anomalies)
        if rep:
            for note in rep.notes:
                if note not in combined_anomalies:
                    combined_anomalies.append(note)

        combined_link_score = min(100, max(finding.technical_score, int(finding.technical_score * 0.7 + rep_score * 0.55)))
        if finding.is_typosquatting or rep_flagged:
            combined_link_score = max(combined_link_score, 75)

        verdict = _determine_url_verdict(combined_link_score, finding.is_typosquatting, rep_flagged)
        if finding.is_typosquatting:
            override_reasons.append(
                f"Confirmed typosquatting/brand impersonation on '{finding.domain}' (target: {finding.typosquat_target})"
            )
        elif rep_flagged:
            override_reasons.append(f"Malicious threat-intelligence verdict on '{finding.domain}'")

        extracted_details.append(
            ExtractedUrlDetail(
                original_url=finding.original_url,
                expanded_url=finding.expanded_url,
                was_shortened=finding.was_shortened,
                domain=finding.domain,
                registered_domain=finding.registered_domain,
                subdomain=finding.subdomain,
                tld=finding.tld,
                verdict=verdict,
                risk_score=combined_link_score,
                is_typosquatting=finding.is_typosquatting,
                typosquat_target=finding.typosquat_target,
                levenshtein_distance=finding.levenshtein_distance,
                domain_age_days=rep.domain_age_days if rep else None,
                is_newly_registered=rep.is_newly_registered if rep else False,
                ssl_valid=rep.ssl_valid if rep else None,
                reputation_source=rep.reputation_source if rep else "heuristic",
                reputation_flagged=rep_flagged,
                anomalies=combined_anomalies,
            )
        )

    url_score = url_batch.aggregate_score
    rep_score = rep_batch.aggregate_score
    nlp_score = nlp_result.scam_likelihood_score

    has_urls = len(extracted_details) > 0
    has_text = bool(analyzed_text.strip())

    if has_urls and has_text:
        weighted = int(round(0.45 * nlp_score + 0.35 * url_score + 0.20 * rep_score))
        # Prevent high-confidence threat signals in one modality from being diluted by benign text or vice versa
        peak_signal = max(nlp_score, url_score, rep_score)
        overall_score = max(weighted, int(round(peak_signal * 0.85)))
    elif has_urls:
        weighted = int(round(0.65 * url_score + 0.35 * rep_score))
        overall_score = max(weighted, url_score)
    else:
        overall_score = nlp_score

    overall_score = max(0, min(100, overall_score))

    # Mandatory security override rule:
    # Any confirmed typosquatting or malicious URL forces minimum score >= 75 (High Risk)
    override_applied = False
    override_reason = None
    if url_batch.has_confirmed_typosquatting or rep_batch.has_malicious_reputation or any(
        u.verdict == "malicious" for u in extracted_details
    ):
        if overall_score < 75:
            overall_score = 75
        override_applied = True
        override_reason = "; ".join(override_reasons) if override_reasons else (
            "Malicious or typosquatted URL detected — minimum risk score enforced at 75 (High Risk)."
        )

    risk_tier = _determine_tier(overall_score)

    # Highlight extracted risky URLs inside analyzed_text if not already highlighted by NLP
    highlighted_phrases: List[HighlightedPhrase] = list(nlp_result.highlighted_phrases)
    existing_phrase_keys = {p.phrase.lower() for p in highlighted_phrases}
    if analyzed_text:
        lowered_text = analyzed_text.lower()
        for url_detail in extracted_details:
            if url_detail.verdict in {"malicious", "suspicious"}:
                for candidate_str in (url_detail.original_url, url_detail.domain):
                    if not candidate_str:
                        continue
                    idx = lowered_text.find(candidate_str.lower())
                    if idx != -1:
                        exact = analyzed_text[idx : idx + len(candidate_str)]
                        if exact.lower() not in existing_phrase_keys:
                            existing_phrase_keys.add(exact.lower())
                            highlighted_phrases.append(
                                HighlightedPhrase(
                                    phrase=exact,
                                    category="suspicious_link",
                                    severity="high" if url_detail.verdict == "malicious" else "medium",
                                    explanation=(
                                        url_detail.anomalies[0]
                                        if url_detail.anomalies
                                        else "Flagged suspicious destination URL."
                                    ),
                                )
                            )
                        break

    # Merge and deduplicate plain-language red flags
    merged_flags: List[str] = []
    for flag in [*url_batch.red_flags, *rep_batch.red_flags, *nlp_result.red_flags]:
        cleaned = flag.strip()
        if cleaned and cleaned not in merged_flags:
            merged_flags.append(cleaned)

    if override_applied and not merged_flags:
        merged_flags.append(override_reason or "Confirmed malicious or lookalike URL detected.")

    # Build actionable recommendations
    actions: List[str] = []
    if risk_tier == "High Risk":
        actions.extend(
            [
                "Do not click any links, download attachments, or reply to this message.",
                "Never share passwords, one-time verification codes (OTP), banking PINs, or SSNs.",
                "If this claims to be from a known company or bank, open a new browser tab and visit their official site directly.",
            ]
        )
    elif risk_tier == "Suspicious":
        actions.extend(
            [
                "Pause and verify the sender through a trusted, independent phone number or official website.",
                "Avoid entering personal or payment details until the source is confirmed.",
            ]
        )
    else:
        actions.append("No major scam signals detected, though you should always verify unexpected requests before sharing sensitive data.")

    for act in nlp_result.recommended_actions:
        if act.strip() and act.strip() not in actions:
            actions.append(act.strip())

    # Craft clear summary
    if override_applied and nlp_score < 40 and analyzed_text:
        summary = (
            f"High Risk detected ({overall_score}/100): Although the surrounding message text appears relatively calm, "
            f"a dangerous or typosquatted link was identified ({override_reason})."
        )
    elif nlp_result.summary:
        summary = nlp_result.summary
    elif risk_tier == "High Risk":
        summary = f"High Risk ({overall_score}/100): Multiple severe fraud indicators were detected."
    elif risk_tier == "Suspicious":
        summary = f"Suspicious ({overall_score}/100): Moderate warning signs require manual verification."
    else:
        summary = f"Low Risk ({overall_score}/100): No significant phishing or social-engineering threats detected."

    return AnalyzeResponse(
        overall_score=overall_score,
        risk_tier=risk_tier,
        input_modes=input_modes,
        analyzed_text=analyzed_text,
        transcript=transcript,
        transcription_provider=transcription_provider,
        extracted_urls=extracted_details,
        red_flags=merged_flags,
        highlighted_phrases=highlighted_phrases,
        recommended_actions=actions[:6],
        summary=summary,
        engine_breakdown=EngineBreakdown(
            url_score=url_score,
            reputation_score=rep_score,
            nlp_score=nlp_score,
            override_applied=override_applied,
            override_reason=override_reason,
        ),
    )
