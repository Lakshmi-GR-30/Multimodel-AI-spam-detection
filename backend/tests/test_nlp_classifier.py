import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app  # noqa: E402
from services.nlp_classifier import (  # noqa: E402
    LlmScamReasoner,
    LocalScamClassifier,
    NlpAnalyzeRequest,
    SemanticScamAssessment,
)

client = TestClient(app)


@pytest.mark.anyio
async def test_local_classifier_lazy_loads_transformer_and_extracts_spans():
    load_count = 0

    def fake_pipeline_factory(model_name: str):
        nonlocal load_count
        load_count += 1
        return lambda _txt: [{"label": "LABEL_1", "score": 0.94}]

    clf = LocalScamClassifier(
        model_name="mrm8488/bert-tiny-finetuned-sms-spam-detection",
        use_transformer=True,
        pipeline_factory=fake_pipeline_factory,
    )
    # Must be lazy: not loaded at init time
    assert load_count == 0

    sms = (
        "URGENT RBI NOTICE: Your KYC will be blocked within 2 hours. "
        "Click bit.ly/3xyz to verify PAN and share OTP immediately."
    )
    res1 = await clf.classify(sms, extracted_urls=["http://bit.ly/3xyz"])
    res2 = await clf.classify(sms, extracted_urls=["http://bit.ly/3xyz"])

    assert load_count == 1
    assert res1.transformer_used is True
    assert res1.transformer_probability == 0.94
    assert res1.local_score >= 80
    assert res1.inferred_category == "kyc_bank_impersonation"
    assert "artificial_urgency" in res1.tactics_detected
    assert "authority_impersonation" in res1.tactics_detected
    assert "credential_harvesting" in res1.tactics_detected
    assert any("KYC will be blocked within 2 hours" in s.phrase for s in res1.detected_spans)
    assert any("Click bit.ly/3xyz to verify PAN" in s.phrase for s in res1.detected_spans)
    assert res2.local_score == res1.local_score


@pytest.mark.anyio
async def test_false_positive_calibration_legitimate_alerts():
    clf = LocalScamClassifier(use_transformer=False)
    reasoner = LlmScamReasoner(local_classifier=clf)

    # 1. Genuine 2FA OTP message containing bank name + OTP warning
    otp_req = NlpAnalyzeRequest(
        text="Your OTP for SBI NetBanking login is 849201. Do not share this OTP with anyone, including bank staff.",
        source_type="sms",
        extracted_urls=[],
    )
    otp_res = await reasoner.analyze(otp_req)
    assert otp_res.is_likely_legitimate_alert is True
    assert otp_res.nlp_risk_score < 25
    assert otp_res.scam_category == "legitimate_transactional_alert"

    # 2. Genuine bank debit alert with no external phishing links
    debit_req = NlpAnalyzeRequest(
        text="Your A/C XX1234 is debited for Rs. 1,250.00 at Amazon on 14-Dec. Avl Bal: Rs. 45,320.00. If not done by you, call 1800-11-2211.",
        source_type="sms",
        extracted_urls=[],
    )
    debit_res = await reasoner.analyze(debit_req)
    assert debit_res.is_likely_legitimate_alert is True
    assert debit_res.nlp_risk_score < 25


@pytest.mark.anyio
async def test_stage_b_gemini_structured_output_and_phrase_alignment():
    captured_prompts = []

    def fake_gemini_caller(prompt: str, api_key: str):
        captured_prompts.append((prompt, api_key))
        return {
            "scam_probability": 0.94,
            "nlp_risk_score": 94,
            "scam_category": "kyc_bank_impersonation",
            "tactics_detected": [
                "artificial_urgency",
                "authority_impersonation",
                "credential_harvesting",
            ],
            "highlighted_phrases": [
                {
                    "phrase": "kyc will be blocked within 2 hours",  # lowercased to test exact alignment
                    "reason": "Creates false urgency to bypass critical thinking",
                },
                {
                    "phrase": "click bit.ly/3xyz to verify PAN",
                    "reason": "Requests sensitive identity credentials via an unverified shortened link",
                },
                {
                    "phrase": "hallucinated phrase not in text",
                    "reason": "Should be filtered out by alignment",
                },
            ],
            "plain_language_explanation": (
                "This message impersonates a bank and pressures you with a 2-hour deadline "
                "to click a shortened link and submit PAN details."
            ),
            "is_likely_legitimate_alert": False,
        }

    clf = LocalScamClassifier(use_transformer=False)
    reasoner = LlmScamReasoner(local_classifier=clf, gemini_caller=fake_gemini_caller)

    req = NlpAnalyzeRequest(
        text="SBI Alert: Your KYC will be blocked within 2 hours. Please click bit.ly/3xyz to verify PAN immediately.",
        source_type="voice_transcript",
        extracted_urls=["http://bit.ly/3xyz"],
        extracted_entities={"organizations": ["SBI"], "phone_numbers": ["+919876543210"]},
    )

    res = await reasoner.analyze(req)

    assert len(captured_prompts) == 1
    assert "voice_transcript" in captured_prompts[0][0]
    assert "http://bit.ly/3xyz" in captured_prompts[0][0]
    assert "+919876543210" in captured_prompts[0][0]

    assert res.scam_probability == 0.94
    assert res.nlp_risk_score == 94
    assert res.scam_category == "kyc_bank_impersonation"
    assert res.is_likely_legitimate_alert is False
    # Exact substring casing restored and hallucinated phrase dropped
    phrases = [p.phrase for p in res.highlighted_phrases]
    assert "KYC will be blocked within 2 hours" in phrases
    assert "click bit.ly/3xyz to verify PAN" in phrases
    assert "hallucinated phrase not in text" not in phrases


@pytest.mark.anyio
async def test_stage_b_falls_back_gracefully_on_gemini_error():
    def failing_gemini_caller(_prompt: str, _api_key: str):
        raise TimeoutError("Gemini API timed out")

    clf = LocalScamClassifier(use_transformer=False)
    reasoner = LlmScamReasoner(local_classifier=clf, gemini_caller=failing_gemini_caller)

    req = NlpAnalyzeRequest(
        text="Customs department final notice: your parcel is seized. Pay clearance fee via Apple gift card within 24 hours.",
        source_type="email",
        extracted_urls=["http://customs-clearance.top/pay"],
    )
    res = await reasoner.analyze(req)
    assert res.nlp_risk_score >= 70
    assert res.scam_probability >= 0.70
    assert "artificial_urgency" in res.tactics_detected
    assert "financial_lure" in res.tactics_detected
    assert res.is_likely_legitimate_alert is False


def test_nlp_analyze_endpoint_and_validation():
    clf = LocalScamClassifier(use_transformer=False)
    reasoner = LlmScamReasoner(local_classifier=clf)

    with patch("routers.text_check.get_llm_reasoner", return_value=reasoner):
        resp = client.post(
            "/api/v1/nlp/analyze",
            json={
                "text": "Dear customer, your SBI KYC will be blocked within 2 hours. Click bit.ly/3xyz to verify PAN.",
                "source_type": "sms",
                "extracted_urls": ["http://bit.ly/3xyz"],
            },
        )

    assert resp.status_code == 200
    parsed = SemanticScamAssessment.model_validate(resp.json())
    assert parsed.nlp_risk_score >= 70
    assert parsed.scam_category == "kyc_bank_impersonation"
    assert len(parsed.highlighted_phrases) >= 2
    assert parsed.is_likely_legitimate_alert is False

    bad_resp = client.post("/api/v1/nlp/analyze", json={"text": "   ", "source_type": "sms"})
    assert bad_resp.status_code == 422
