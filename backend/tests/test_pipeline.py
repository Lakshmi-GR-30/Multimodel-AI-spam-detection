import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app  # noqa: E402

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "ScamGuard AI"


def test_fake_bank_sms_high_risk():
    payload = {
        "text": (
            "URGENT: Chase Fraud Department detected unauthorized activity. "
            "Your account will be suspended within 24 hours unless you verify your identity "
            "and OTP at http://chase-verify-security.xyz/login immediately."
        )
    }
    resp = client.post("/api/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_score"] >= 75
    assert data["risk_tier"] == "High Risk"
    assert len(data["extracted_urls"]) == 1
    assert data["extracted_urls"][0]["is_typosquatting"] is True
    assert data["extracted_urls"][0]["typosquat_target"] == "chase"
    assert len(data["red_flags"]) >= 2
    assert len(data["highlighted_phrases"]) >= 1
    assert len(data["recommended_actions"]) >= 1


def test_benign_text_with_typosquatted_url_triggers_override():
    payload = {
        "text": "Hey, here is the invoice receipt from earlier today: https://paypa1-billing.top/receipt"
    }
    resp = client.post("/api/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_score"] >= 75
    assert data["risk_tier"] == "High Risk"
    assert data["engine_breakdown"]["override_applied"] is True
    assert data["extracted_urls"][0]["is_typosquatting"] is True


def test_benign_message_low_risk():
    payload = {
        "text": "Hi Sam, looking forward to grabbing coffee tomorrow at 10am near the library!"
    }
    resp = client.post("/api/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_score"] < 30
    assert data["risk_tier"] == "Low Risk"


def test_audio_upload_transcription_and_analysis():
    fake_wav = b"RIFF0000WAVEfmt " + b"\x00" * 64
    resp = client.post(
        "/api/analyze",
        files={"audio_file": ("urgent_irs_voicemail.wav", fake_wav, "audio/wav")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "audio" in data["input_modes"]
    assert data["transcript"]
    assert data["overall_score"] >= 70
    assert data["risk_tier"] == "High Risk"


def test_empty_input_rejected():
    resp = client.post("/api/analyze", json={})
    assert resp.status_code == 422
