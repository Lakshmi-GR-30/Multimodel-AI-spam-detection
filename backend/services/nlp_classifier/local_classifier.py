from __future__ import annotations

import asyncio
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from urllib.parse import urlparse

import tldextract

from config import get_settings
from services.nlp_classifier.schemas import DetectedSpan, LocalClassificationResult
from services.url_intelligence.lexical_analyzer import TRUSTED_SAFE_DOMAINS

_NLP_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
TRUSTED_PUBLIC_SUFFIXES = {"edu", "ac.in", "edu.in", "gov", "gov.in", "nic.in"}

# (pattern, tactic, reason, weight)
TACTILE_PATTERNS: List[Tuple[str, str, str, int]] = [
    # 1. Artificial Urgency
    (
        r"\b(?:kyc|account|card|sim|service)\s+will\s+be\s+(?:blocked|suspended|deactivated|frozen|closed)(?:\s+within\s+\d+\s*(?:hours?|hrs?|minutes?|days?))?\b",
        "artificial_urgency",
        "Creates false urgency by threatening immediate account or KYC suspension",
        30,
    ),
    (
        r"\b(?:within\s+\d+\s*(?:hours?|hrs?|minutes?)|within\s+24\s+hours|account\s+suspended|immediate\s+action|final\s+notice|act\s+now|expires\s+today|last\s+chance|urgent\s+notice|urgent\s+alert)\b",
        "artificial_urgency",
        "Creates false urgency to pressure you into acting before verifying",
        24,
    ),
    # 2. Authority Impersonation
    (
        r"\b(?:rbi|reserve\s+bank|income\s+tax|customs(?:\s+department)?|bank\s+security|fraud\s+department|fedex|dhl|police|cbi|trai|sbi|hdfc|icici|irs|fbi|usps|cyber\s+crime)\b",
        "authority_impersonation",
        "Claims authority from a bank, courier, tax agency, or law enforcement body",
        20,
    ),
    # 3. Credential / OTP & Financial Lures
    (
        r"\bclick\s+\S+\s+to\s+(?:verify|update|claim|unlock|confirm)(?:\s+[a-z0-9]+){0,3}\b",
        "credential_harvesting",
        "Directs the target to click an unverified link to verify sensitive information",
        32,
    ),
    (
        r"\b(?:share\s+(?:your\s+)?otp|provide\s+(?:your\s+)?otp|enter\s+(?:your\s+)?(?:otp|pin|password|cvv|pan|aadhaar)|verify\s+(?:your\s+)?(?:pan|kyc|aadhaar|identity|account)|kyc\s+update|update\s+(?:your\s+)?kyc)\b",
        "credential_harvesting",
        "Requests sensitive identity credentials, KYC details, or one-time passcodes",
        32,
    ),
    (
        r"\b(?:gift\s*cards?|apple\s*card|google\s*play\s*card|claim\s+(?:your\s+)?prize|won\s+a?\s*(?:lottery|prize)|refund\s+link|clearance\s+fee|redelivery\s+fee|processing\s+fee|wire\s+transfer|crypto\s+transfer)\b",
        "financial_lure",
        "Uses prize/refund lures or requests untraceable payments like gift cards or fees",
        30,
    ),
    # 4. Fear / Legal Threat & Digital Arrest
    (
        r"\b(?:digital\s+arrest|arrest\s+warrant|legal\s+action|court\s+summons|money\s+laundering|narcotics|seized\s+parcel|illegal\s+package|case\s+registered|transfer\s+to\s+(?:a\s+)?safe\s+account)\b",
        "fear_tactic",
        "Uses legal threats, arrest intimidation, or coercion to induce panic",
        30,
    ),
    # 5. Pig-Butchering / Wrong-Number & Investment Lures
    (
        r"\b(?:wrong\s+number|passive\s+returns?|guaranteed\s+(?:profit|returns?)|(?:private|vip)\s+signal\s+group|usdt\s+futures|crypto\s+futures|\d+%\s+(?:weekly|daily)\s+(?:profit|returns?)|double\s+your\s+money)\b",
        "investment_lure",
        "Uses unsolicited investment, wrong-number rapport, or unrealistic crypto/trading return promises",
        35,
    ),
]

PROTECTIVE_ALERT_PATTERNS = (
    r"\b(?:do\s+not|never|don't)\s+share\s+(?:this\s+|your\s+)?(?:otp|pin|cvv|code|passcode)\b",
    r"\b(?:debited|credited)\s+(?:from|to|with)\s+(?:your\s+)?(?:a/c|account|card)\b",
    r"\b(?:avl\.?\s*bal|available\s+balance)\b",
    r"\bif\s+(?:not\s+done\s+by\s+you|you\s+did\s+not\s+authorize)\b",
    r"\b(?:out\s+for\s+delivery|delivered\s+successfully|order\s+(?:#?\S+\s+)?(?:has\s+been\s+)?shipped|order\s+confirmed|exam\s+timetable)\b",
)


class LocalScamClassifier:
    """
    Stage A: Lazy-loaded local Hugging Face transformer classifier paired with
    a deterministic social-engineering tactile scanner and protective-alert calibrator.
    """

    def __init__(
        self,
        model_name: Optional[str] = None,
        use_transformer: bool = True,
        pipeline_factory: Optional[Callable[[str], Any]] = None,
    ) -> None:
        settings = get_settings()
        self.model_name = model_name or settings.hf_scam_model
        self.use_transformer = use_transformer
        self._pipeline_factory = pipeline_factory
        self._pipeline: Any = None
        self._load_attempted = False
        self._lock = threading.Lock()

    def _get_pipeline(self) -> Any:
        if not self.use_transformer:
            return None
        if self._pipeline is not None or self._load_attempted:
            return self._pipeline
        with self._lock:
            if not self._load_attempted:
                self._load_attempted = True
                try:
                    if self._pipeline_factory is not None:
                        self._pipeline = self._pipeline_factory(self.model_name)
                    else:
                        from transformers import pipeline  # type: ignore

                        self._pipeline = pipeline(
                            "text-classification",
                            model=self.model_name,
                            truncation=True,
                        )
                except Exception:
                    self._pipeline = None
        return self._pipeline

    def _run_transformer(self, text: str) -> Tuple[bool, Optional[str], Optional[float]]:
        pipe = self._get_pipeline()
        if pipe is None:
            return False, None, None
        try:
            outputs = pipe(text[:1024])
            if not outputs:
                return False, None, None
            top = outputs[0] if isinstance(outputs, list) else outputs
            label = str(top.get("label", "")).strip()
            score = float(top.get("score", 0.0))

            upper = label.upper()
            if upper in {"LABEL_1", "SPAM", "SCAM", "PHISHING", "MALICIOUS", "SMISHING", "1"}:
                scam_prob = score
            elif upper in {"LABEL_0", "HAM", "SAFE", "LEGITIMATE", "BENIGN", "0"}:
                scam_prob = 1.0 - score
            else:
                scam_prob = score if "SPAM" in upper or "SCAM" in upper else 0.5
            return True, label, round(max(0.0, min(1.0, scam_prob)), 4)
        except Exception:
            return False, None, None

    @staticmethod
    def _infer_category(tactics: List[str], text: str, is_legit: bool) -> str:
        if is_legit:
            return "legitimate_transactional_alert"
        lowered = text.lower()
        if "kyc" in lowered or ("authority_impersonation" in tactics and any(
            k in lowered for k in ("sbi", "hdfc", "icici", "rbi", "bank", "pan", "account")
        )):
            return "kyc_bank_impersonation"
        if any(k in lowered for k in ("fedex", "dhl", "usps", "parcel", "package", "customs", "redelivery")):
            return "delivery_customs_phishing"
        if any(k in lowered for k in ("income tax", "irs", "police", "cbi", "arrest", "trai")):
            return "government_authority_extortion"
        if any(k in lowered for k in ("prize", "lottery", "refund", "gift card")):
            return "financial_lure_scam"
        if any(k in lowered for k in ("bitcoin", "crypto", "usdt", "wallet", "0x")):
            return "crypto_fraud"
        if tactics:
            return "social_engineering_phishing"
        return "benign_communication"

    def classify_sync(
        self,
        text: str,
        extracted_urls: Optional[List[str]] = None,
    ) -> LocalClassificationResult:
        urls = extracted_urls or []
        spans: List[DetectedSpan] = []
        tactics: List[str] = []
        heuristic_score = 0

        for pattern, tactic, reason, weight in TACTILE_PATTERNS:
            matches = list(re.finditer(pattern, text, flags=re.IGNORECASE))
            if not matches:
                continue

            matched_any_non_protective = False
            for m in matches:
                phrase = text[m.start() : m.end()]
                # Avoid flagging protective "Do not share this OTP" disclaimers as "share OTP"
                prefix_window = text[max(0, m.start() - 16) : m.start()].lower()
                if tactic == "credential_harvesting" and re.search(r"\b(?:do\s+not|never|don't)\s+$", prefix_window):
                    continue
                matched_any_non_protective = True
                if not any(not (m.end() <= s.start or m.start() >= s.end) for s in spans):
                    spans.append(
                        DetectedSpan(
                            start=m.start(),
                            end=m.end(),
                            phrase=phrase,
                            tactic=tactic,
                            reason=reason,
                            weight=weight,
                        )
                    )

            if matched_any_non_protective:
                heuristic_score += weight
                if tactic not in tactics:
                    tactics.append(tactic)

        # Multi-tactic & external-link compounding (plus pig-butchering combo boost)
        if "investment_lure" in tactics and heuristic_score < 68:
            if any(k in text.lower() for k in ("whatsapp", "telegram", "crypto", "usdt", "gold", "trade", "uncle", "assistant", "mentor")):
                heuristic_score = max(heuristic_score, 68)

        # Protective transactional / 2FA disclaimer check
        has_protective = any(re.search(pat, text, flags=re.IGNORECASE) for pat in PROTECTIVE_ALERT_PATTERNS)
        has_action_demand = any(
            t in tactics
            for t in ("artificial_urgency", "credential_harvesting", "financial_lure", "fear_tactic", "investment_lure")
        )

        def _is_official_or_trusted_url(u: str) -> bool:
            ext = _NLP_TLD_EXTRACTOR(urlparse(u if "://" in u else f"http://{u}").hostname or "")
            reg = (ext.top_domain_under_public_suffix or "").lower()
            return reg in TRUSTED_SAFE_DOMAINS or (ext.suffix or "").lower() in TRUSTED_PUBLIC_SUFFIXES

        all_urls_trusted = all(_is_official_or_trusted_url(u) for u in urls) if urls else True

        is_likely_legit = False
        if has_protective and not has_action_demand and all_urls_trusted:
            is_likely_legit = True
            heuristic_score = min(heuristic_score, 12)
            spans = []
            tactics = []

        # Multi-tactic & external-link compounding
        if len(tactics) >= 3:
            heuristic_score += 18
        elif len(tactics) == 2:
            heuristic_score += 10

        if urls and has_action_demand:
            heuristic_score += 12

        heuristic_score = max(0, min(98, heuristic_score))

        # Transformer inference (if available)
        tx_used, tx_label, tx_prob = self._run_transformer(text)
        if tx_used and tx_prob is not None:
            tx_score = int(round(tx_prob * 100))
            if is_likely_legit:
                combined_score = min(20, int(round(0.3 * tx_score + 0.7 * heuristic_score)))
            else:
                combined_score = min(99, max(heuristic_score, int(round(0.45 * tx_score + 0.55 * heuristic_score))))
        else:
            combined_score = heuristic_score

        inferred_category = self._infer_category(tactics, text, is_likely_legit)

        return LocalClassificationResult(
            local_score=combined_score,
            local_probability=round(combined_score / 100.0, 4),
            transformer_used=tx_used,
            transformer_label=tx_label,
            transformer_probability=tx_prob,
            tactics_detected=tactics,
            detected_spans=spans,
            inferred_category=inferred_category,
            is_likely_legitimate_alert=is_likely_legit,
        )

    async def classify(
        self,
        text: str,
        extracted_urls: Optional[List[str]] = None,
    ) -> LocalClassificationResult:
        return await asyncio.to_thread(self.classify_sync, text, extracted_urls)
