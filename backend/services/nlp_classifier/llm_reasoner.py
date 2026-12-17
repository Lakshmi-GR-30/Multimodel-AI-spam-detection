from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Dict, List, Optional

from config import get_settings
from services.nlp_classifier.local_classifier import LocalScamClassifier
from services.nlp_classifier.schemas import (
    HighlightedPhraseReason,
    LocalClassificationResult,
    NlpAnalyzeRequest,
    SemanticScamAssessment,
)


class LlmScamReasoner:
    """
    Stage B: Context-aware semantic reasoner using Google Gemini (`gemini-2.5-flash`)
    with strict JSON Schema Structured Outputs and deterministic Stage A fallback.
    """

    def __init__(
        self,
        local_classifier: Optional[LocalScamClassifier] = None,
        gemini_caller: Optional[Callable[[str, str], Dict[str, Any]]] = None,
    ) -> None:
        self.local_classifier = local_classifier or LocalScamClassifier()
        self._gemini_caller = gemini_caller

    @staticmethod
    def _default_gemini_call(prompt: str, api_key: str) -> Dict[str, Any]:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_json_schema=SemanticScamAssessment.model_json_schema(),
                temperature=0.1,
            ),
        )
        raw_text = response.text or "{}"
        return json.loads(raw_text)

    @staticmethod
    def _build_prompt(request: NlpAnalyzeRequest, stage_a: LocalClassificationResult) -> str:
        urls_str = ", ".join(request.extracted_urls) if request.extracted_urls else "None"
        entities_str = json.dumps(request.extracted_entities) if request.extracted_entities else "None"
        spans_str = (
            json.dumps([{"phrase": s.phrase, "tactic": s.tactic} for s in stage_a.detected_spans])
            if stage_a.detected_spans
            else "None"
        )

        return (
            "You are ScamGuard AI, an expert fraud and social-engineering analyst.\n"
            "Analyze the following communication together with extracted URLs, entities, and Stage A signals.\n\n"
            "FALSE-POSITIVE CALIBRATION RULES (CRITICAL):\n"
            "- Legitimate transactional bank debit/credit alerts with NO external link, standard 2FA OTP messages "
            "explicitly warning 'Do not share this OTP', and normal delivery status updates WITHOUT suspicious links "
            "or credential requests MUST be marked `is_likely_legitimate_alert=true` with a low `nlp_risk_score` (< 25).\n"
            "- Social engineering attacks demanding urgent action, KYC updates, OTP sharing, credential entry, "
            "or payments via unverified/shortened links or unknown phone numbers MUST be flagged with high `nlp_risk_score`.\n\n"
            "OUTPUT REQUIREMENTS:\n"
            "- `highlighted_phrases`: Each `phrase` MUST be an exact verbatim substring from the Message Text.\n"
            "- `plain_language_explanation`: Concise, non-technical summary explaining why this is a scam or legitimate.\n\n"
            f"Source Type: {request.source_type}\n"
            f"Extracted URLs: {urls_str}\n"
            f"Extracted Entities: {entities_str}\n"
            f"Stage A Local Score: {stage_a.local_score}/100 | Tactics: {stage_a.tactics_detected} | Spans: {spans_str}\n\n"
            f"Message Text:\n\"\"\"\n{request.text}\n\"\"\""
        )

    @staticmethod
    def _align_phrases(text: str, phrases: List[HighlightedPhraseReason]) -> List[HighlightedPhraseReason]:
        lowered = text.lower()
        aligned: List[HighlightedPhraseReason] = []
        seen = set()
        for item in phrases:
            candidate = item.phrase.strip()
            if not candidate:
                continue
            idx = lowered.find(candidate.lower())
            if idx == -1:
                continue
            exact = text[idx : idx + len(candidate)]
            if exact.lower() in seen:
                continue
            seen.add(exact.lower())
            aligned.append(HighlightedPhraseReason(phrase=exact, reason=item.reason))
        return aligned

    @staticmethod
    def _synthesize_fallback(
        request: NlpAnalyzeRequest,
        stage_a: LocalClassificationResult,
    ) -> SemanticScamAssessment:
        highlighted = [
            HighlightedPhraseReason(phrase=span.phrase, reason=span.reason)
            for span in stage_a.detected_spans
        ]

        if stage_a.is_likely_legitimate_alert:
            explanation = (
                "This appears to be a legitimate transactional or security notification. "
                "It includes standard protective wording (such as advising not to share OTPs or reporting "
                "a transaction) without pressuring you to click an unverified link or submit credentials."
            )
        elif stage_a.local_score >= 70:
            explanation = (
                "Strong social-engineering indicators detected"
                + (f" ({', '.join(stage_a.tactics_detected)})" if stage_a.tactics_detected else "")
                + ". Legitimate banks and government agencies do not pressure users with urgent deadlines "
                "or demand credentials, OTPs, or payments through unverified links."
            )
        elif stage_a.local_score >= 30:
            explanation = (
                "Moderate suspicious patterns were detected in this message. "
                "Verify the sender independently through official channels before clicking links or responding."
            )
        else:
            explanation = "No strong linguistic indicators of social engineering or phishing were detected."

        return SemanticScamAssessment(
            scam_probability=stage_a.local_probability,
            nlp_risk_score=stage_a.local_score,
            scam_category=stage_a.inferred_category,
            tactics_detected=stage_a.tactics_detected,
            highlighted_phrases=highlighted,
            plain_language_explanation=explanation,
            is_likely_legitimate_alert=stage_a.is_likely_legitimate_alert,
        )

    async def analyze(self, request: NlpAnalyzeRequest) -> SemanticScamAssessment:
        stage_a = await self.local_classifier.classify(
            text=request.text,
            extracted_urls=request.extracted_urls,
        )

        settings = get_settings()
        api_key = settings.gemini_api_key
        if not api_key and self._gemini_caller is None:
            return self._synthesize_fallback(request, stage_a)

        prompt = self._build_prompt(request, stage_a)
        caller = self._gemini_caller or self._default_gemini_call

        try:
            raw_dict = await asyncio.wait_for(
                asyncio.to_thread(caller, prompt, api_key),
                timeout=12.0,
            )
            assessment = SemanticScamAssessment.model_validate(raw_dict)
            aligned_phrases = self._align_phrases(request.text, assessment.highlighted_phrases)
            if not aligned_phrases and stage_a.detected_spans and not assessment.is_likely_legitimate_alert:
                aligned_phrases = [
                    HighlightedPhraseReason(phrase=s.phrase, reason=s.reason)
                    for s in stage_a.detected_spans
                ]

            return SemanticScamAssessment(
                scam_probability=round(max(0.0, min(1.0, assessment.scam_probability)), 4),
                nlp_risk_score=max(0, min(100, assessment.nlp_risk_score)),
                scam_category=assessment.scam_category,
                tactics_detected=assessment.tactics_detected,
                highlighted_phrases=aligned_phrases,
                plain_language_explanation=assessment.plain_language_explanation,
                is_likely_legitimate_alert=assessment.is_likely_legitimate_alert,
            )
        except Exception:
            return self._synthesize_fallback(request, stage_a)


def get_llm_reasoner() -> LlmScamReasoner:
    return LlmScamReasoner()
