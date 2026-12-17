from __future__ import annotations

import asyncio
import json
import re
from typing import List, Tuple

from pydantic import BaseModel, Field

from config import get_settings
from schemas.response import HighlightedPhrase, NlpAnalysisResult, PhraseSeverity
from services.extractor import ExtractedUrlCandidate


class _GeminiNlpOutput(BaseModel):
    scam_likelihood_score: int = Field(..., ge=0, le=100)
    tactics_detected: List[str] = Field(default_factory=list)
    urgency_score: int = Field(..., ge=0, le=100)
    authority_impersonation: bool = False
    fear_tactics: bool = False
    credential_harvesting: bool = False
    financial_or_giftcard_demand: bool = False
    summary: str
    red_flags: List[str] = Field(default_factory=list)
    highlighted_phrases: List[HighlightedPhrase] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)


# Heuristic pattern catalog: (regex, category, severity, weight, explanation)
HEURISTIC_PATTERNS: List[Tuple[str, str, PhraseSeverity, int, str]] = [
    (
        r"\b(?:urgent|immediately|act now|right away|within \d+ hours?|final warning|expires today|last chance|action required|time[- ]sensitive)\b",
        "urgency",
        "high",
        24,
        "Creates artificial time pressure to rush you into acting without verifying.",
    ),
    (
        r"\b(?:irs|fbi|social security|federal|tax authority|fraud department|security team|paypal security|amazon support|microsoft support|bank security|customs|usps|fedex|dhl)\b",
        "authority_impersonation",
        "high",
        24,
        "Claims to represent a trusted government agency, bank, courier, or tech brand.",
    ),
    (
        r"\b(?:arrest warrant|legal action|lawsuit|suspended|locked|frozen|compromised|unauthorized (?:transaction|charge|access|login)|fraudulent activity|permanently closed|terminated)\b",
        "fear_tactic",
        "high",
        24,
        "Uses threats or panic-inducing claims of account loss or legal trouble.",
    ),
    (
        r"\b(?:verify your (?:account|identity|details|info)|confirm your (?:identity|account|address)|update (?:your )?payment|enter your password|social security number|ssn|otp|one[- ]time (?:code|passcode)|pin number|log ?in (?:here|now))\b",
        "credential_harvesting",
        "high",
        26,
        "Requests sensitive credentials, personal identifiers, or account verification via an unverified channel.",
    ),
    (
        r"\b(?:gift ?cards?|apple card|google play card|itunes card|steam card|wire transfer|western union|moneygram|bitcoin|crypto(?:currency)?|zelle|venmo|redelivery fee|clearance fee|processing fee|release your package)\b",
        "financial_demand",
        "high",
        30,
        "Demands untraceable payment methods (gift cards, crypto, wire) or unexpected fees.",
    ),
    (
        r"\b(?:congratulations|you(?:'ve| have) won|claim your prize|lottery|inheritance|guaranteed return|risk[- ]free investment|double your money)\b",
        "lure_or_prize",
        "medium",
        22,
        "Uses too-good-to-be-true rewards or financial promises to hook the recipient.",
    ),
    (
        r"\b(?:do not share|keep this confidential|reply yes|call this number|click (?:the )?link below)\b",
        "manipulation",
        "medium",
        14,
        "Attempts to isolate the target or steer them to an attacker-controlled channel.",
    ),
]


def _align_highlighted_phrases(text: str, phrases: List[HighlightedPhrase]) -> List[HighlightedPhrase]:
    """Ensure every highlighted phrase maps to an exact substring in `text`."""
    if not text:
        return []
    aligned: List[HighlightedPhrase] = []
    seen = set()
    lowered_text = text.lower()

    for item in phrases:
        candidate = item.phrase.strip()
        if not candidate:
            continue
        idx = lowered_text.find(candidate.lower())
        if idx == -1:
            continue
        exact = text[idx : idx + len(candidate)]
        key = exact.lower()
        if key in seen:
            continue
        seen.add(key)
        aligned.append(
            HighlightedPhrase(
                phrase=exact,
                category=item.category,
                severity=item.severity,
                explanation=item.explanation,
            )
        )
    return aligned


def _run_heuristic_nlp(text: str, url_candidates: List[ExtractedUrlCandidate]) -> NlpAnalysisResult:
    if not text.strip():
        # URL-only check with no surrounding message text
        if url_candidates:
            return NlpAnalysisResult(
                scam_likelihood_score=15,
                tactics_detected=[],
                urgency_score=0,
                summary="No message body was provided; assessment relies primarily on technical URL and domain reputation checks.",
                red_flags=[],
                highlighted_phrases=[],
                recommended_actions=[
                    "Inspect the destination domain carefully before entering any credentials.",
                    "Navigate to official websites via bookmarks rather than pasted links.",
                ],
                analysis_provider="heuristic-fallback",
            )
        return NlpAnalysisResult(analysis_provider="heuristic-fallback")

    score = 0
    urgency_score = 0
    tactics: List[str] = []
    red_flags: List[str] = []
    highlighted: List[HighlightedPhrase] = []
    seen_phrases = set()

    authority_impersonation = False
    fear_tactics = False
    credential_harvesting = False
    financial_demand = False

    for pattern, category, severity, weight, explanation in HEURISTIC_PATTERNS:
        matches = list(re.finditer(pattern, text, flags=re.IGNORECASE))
        if not matches:
            continue

        score += weight
        if category == "urgency":
            urgency_score = min(100, urgency_score + 45 + 10 * (len(matches) - 1))
            if "Urgency & Pressure" not in tactics:
                tactics.append("Urgency & Pressure")
        elif category == "authority_impersonation":
            authority_impersonation = True
            if "Authority Impersonation" not in tactics:
                tactics.append("Authority Impersonation")
        elif category == "fear_tactic":
            fear_tactics = True
            if "Fear & Threats" not in tactics:
                tactics.append("Fear & Threats")
        elif category == "credential_harvesting":
            credential_harvesting = True
            if "Credential Harvesting" not in tactics:
                tactics.append("Credential Harvesting")
        elif category == "financial_demand":
            financial_demand = True
            if "Financial / Gift-Card Demand" not in tactics:
                tactics.append("Financial / Gift-Card Demand")
        elif category == "lure_or_prize":
            if "Unrealistic Reward Lure" not in tactics:
                tactics.append("Unrealistic Reward Lure")

        for m in matches[:4]:
            exact = text[m.start() : m.end()]
            key = exact.lower()
            if key not in seen_phrases:
                seen_phrases.add(key)
                highlighted.append(
                    HighlightedPhrase(
                        phrase=exact,
                        category=category,
                        severity=severity,
                        explanation=explanation,
                    )
                )

        flag_msg = f"{category.replace('_', ' ').title()}: {explanation} (matched \"{text[matches[0].start():matches[0].end()]}\")."
        if flag_msg not in red_flags:
            red_flags.append(flag_msg)

    # Multi-tactic compounding boost
    if len(tactics) >= 3:
        score += 18
    elif len(tactics) == 2:
        score += 10

    if url_candidates and (credential_harvesting or urgency_score >= 40 or authority_impersonation):
        score += 12

    capped_score = min(score, 98)

    if capped_score >= 70:
        summary = (
            "Strong social-engineering indicators detected, combining manipulative language "
            f"({', '.join(tactics[:3]) or 'high-pressure framing'}) commonly used in phishing and impersonation scams."
        )
        actions = [
            "Do not click any links, reply, or call phone numbers contained in this message.",
            "If an organization is named, contact them directly via their official website or phone number on the back of your card.",
            "Never pay fees or settle debts with gift cards, cryptocurrency, or wire transfers.",
        ]
    elif capped_score >= 30:
        summary = (
            "Moderate warning signs detected in the wording. Verify the sender independently before taking action."
        )
        actions = [
            "Verify the request through an independent, trusted channel before clicking links or sharing information.",
            "Do not enter passwords, PINs, or one-time passcodes from unsolicited messages.",
        ]
    else:
        summary = "No strong linguistic indicators of social engineering were found in the message text."
        actions = [
            "Remain cautious with unsolicited requests, and confirm any unexpected links before signing in.",
        ]

    return NlpAnalysisResult(
        scam_likelihood_score=capped_score,
        tactics_detected=tactics,
        urgency_score=min(urgency_score, 100),
        authority_impersonation=authority_impersonation,
        fear_tactics=fear_tactics,
        credential_harvesting=credential_harvesting,
        financial_or_giftcard_demand=financial_demand,
        summary=summary,
        red_flags=red_flags,
        highlighted_phrases=highlighted,
        recommended_actions=actions,
        analysis_provider="heuristic-fallback",
    )


def _call_gemini_structured(prompt: str, api_key: str) -> _GeminiNlpOutput:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=_GeminiNlpOutput,
            temperature=0.1,
        ),
    )
    raw_text = response.text or "{}"
    parsed_json = json.loads(raw_text)
    return _GeminiNlpOutput.model_validate(parsed_json)


async def analyze_nlp_social_engineering(
    text: str,
    url_candidates: List[ExtractedUrlCandidate],
) -> NlpAnalysisResult:
    """Engine C: Linguistic & Social Engineering Analyzer powered by Gemini 2.5 Flash with structured outputs."""
    settings = get_settings()
    if not text.strip():
        return _run_heuristic_nlp(text, url_candidates)

    if not settings.gemini_api_key:
        return _run_heuristic_nlp(text, url_candidates)

    url_summary = (
        "\n".join(
            f"- original={c.original_url}, expanded={c.expanded_url}, domain={c.registered_domain}"
            for c in url_candidates
        )
        or "None"
    )

    prompt = (
        "You are ScamGuard AI, a cybersecurity and fraud-prevention analyst. "
        "Analyze the following message/transcript and extracted URL context for social engineering, "
        "urgency, authority impersonation, fear tactics, credential harvesting, and financial or gift-card demands.\n\n"
        "Requirements:\n"
        "1. Return concise, plain-language `red_flags` explaining why the content is risky (or empty if benign).\n"
        "2. For `highlighted_phrases`, each `phrase` MUST be an exact verbatim substring copied from the Analyzed Text below.\n"
        "3. Provide practical, concrete `recommended_actions` for a non-technical user.\n\n"
        f"Extracted URLs:\n{url_summary}\n\n"
        f"Analyzed Text:\n\"\"\"\n{text}\n\"\"\""
    )

    try:
        gemini_result = await asyncio.wait_for(
            asyncio.to_thread(_call_gemini_structured, prompt, settings.gemini_api_key),
            timeout=12.0,
        )
        aligned_phrases = _align_highlighted_phrases(text, gemini_result.highlighted_phrases)
        return NlpAnalysisResult(
            scam_likelihood_score=gemini_result.scam_likelihood_score,
            tactics_detected=gemini_result.tactics_detected,
            urgency_score=gemini_result.urgency_score,
            authority_impersonation=gemini_result.authority_impersonation,
            fear_tactics=gemini_result.fear_tactics,
            credential_harvesting=gemini_result.credential_harvesting,
            financial_or_giftcard_demand=gemini_result.financial_or_giftcard_demand,
            summary=gemini_result.summary,
            red_flags=gemini_result.red_flags,
            highlighted_phrases=aligned_phrases,
            recommended_actions=gemini_result.recommended_actions,
            analysis_provider="gemini-2.5-flash",
        )
    except Exception:
        return _run_heuristic_nlp(text, url_candidates)
