import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BACKEND_DIR.parent
EXTENSION_DIR = ROOT_DIR / "extension"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from core.security import get_analyze_rate_limiter  # noqa: E402
from main import app  # noqa: E402
from routers.report import redact_sensitive_text  # noqa: E402

client = TestClient(app)


def _sample_unified_report() -> dict:
    return {
        "scan_id": "11111111-2222-3333-4444-555555555555",
        "input_type": "text",
        "overall_score": 92,
        "risk_tier": "High Risk",
        "scam_category": "KYC / Bank Impersonation",
        "is_likely_legitimate_alert": False,
        "override_applied": True,
        "override_reason": "Hard safety override enforced (>= 80): malicious link detected.",
        "analyzed_text": (
            "URGENT SBI ALERT: Your KYC will be blocked. OTP is 492810. "
            "Contact fraud@sbi.com or click http://bit.ly/3xyz -> https://sbi-kyc-update.top/login."
        ),
        "audio_metadata": None,
        "extracted_entities": {
            "urls": ["http://bit.ly/3xyz"],
            "phone_numbers": ["+919876543210"],
            "crypto_wallets": ["0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
            "payment_handles": ["ravi@oksbi"],
            "organizations": ["SBI"],
            "amounts": ["50,000 rupees"],
        },
        "url_results": [
            {
                "original_url": "http://bit.ly/3xyz",
                "final_url": "https://sbi-kyc-update.top/login",
                "redirect_chain": ["http://bit.ly/3xyz", "https://sbi-kyc-update.top/login"],
                "domain_age_days": 4,
                "is_shortened": True,
                "typosquat_target": "sbi.co.in",
                "risk_score": 92,
                "verdict": "malicious",
                "flags": [
                    "Shortened URL redirects to an unverified domain",
                    "Brand impersonation detected (mimics sbi.co.in)",
                    "Newly registered domain (4 days old)",
                ],
            }
        ],
        "nlp_assessment": {
            "scam_probability": 0.94,
            "nlp_risk_score": 94,
            "scam_category": "kyc_bank_impersonation",
            "tactics_detected": ["artificial_urgency", "authority_impersonation", "credential_harvesting"],
            "highlighted_phrases": [
                {
                    "phrase": "KYC will be blocked",
                    "reason": "Creates false urgency to rush the victim",
                }
            ],
            "plain_language_explanation": "Impersonates SBI and demands urgent KYC verification via a shortened link.",
            "is_likely_legitimate_alert": False,
        },
        "highlighted_phrases": [
            {
                "phrase": "KYC will be blocked",
                "reason": "Creates false urgency to rush the victim",
            }
        ],
        "red_flags": [
            "Brand impersonation detected (mimics sbi.co.in)",
            "Newly registered domain (4 days old)",
        ],
        "recommended_actions": [
            "Do not click the link or enter credentials, OTPs, PINs, or banking details.",
            "Block the sender and report to cybercrime.gov.in / 1930.",
        ],
        "plain_language_explanation": "Impersonates SBI and demands urgent KYC verification via a shortened link.",
        "score_breakdown": {
            "nlp_risk_score": 94,
            "max_url_risk_score": 92,
            "entity_bonus": 10,
            "formula_used": "0.50 * max_url_risk_score + 0.50 * nlp_risk_score + 10 (entity_bonus)",
        },
        "created_at": "2026-12-14T05:00:00+00:00",
    }


def test_export_pdf_incident_report():
    payload = _sample_unified_report()
    resp = client.post("/api/v1/report/export", json=payload)

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/pdf")
    assert "scamguard-report-11111111.pdf" in resp.headers.get("content-disposition", "")
    assert resp.content.startswith(b"%PDF-")
    assert len(resp.content) > 1000


def test_export_stix_lite_ioc_bundle_json():
    payload = _sample_unified_report()
    resp = client.post("/api/v1/report/export?format=json", json=payload)

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert "ioc_bundle.json" in resp.headers.get("content-disposition", "")

    bundle = resp.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1-lite"
    assert bundle["id"] == "bundle--11111111-2222-3333-4444-555555555555"
    patterns = [obj.get("pattern", "") for obj in bundle["objects"]]
    assert any("https://sbi-kyc-update.top/login" in p for p in patterns)
    assert any("+919876543210" in p for p in patterns)
    assert any("0x742d35Cc6634C0532925a3b844Bc454e4438f44e" in p for p in patterns)
    assert any("ravi@oksbi" in p for p in patterns)


def test_redact_sensitive_text():
    raw = "Your OTP is 849201 for card 4111222233334444 and email alice.smith@example.com"
    redacted = redact_sensitive_text(raw)
    assert "849201" not in redacted
    assert "22223333" not in redacted
    assert "alice.smith@example.com" not in redacted


def test_extension_manifest_v3_schema_and_files():
    manifest_path = EXTENSION_DIR / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "ScamGuard AI"
    assert set(["activeTab", "contextMenus", "storage"]).issubset(set(manifest["permissions"]))
    assert "http://localhost:8000/*" in manifest["host_permissions"]

    sw_path = EXTENSION_DIR / manifest["background"]["service_worker"]
    popup_path = EXTENSION_DIR / manifest["action"]["default_popup"]
    assert sw_path.exists()
    assert popup_path.exists()

    for icon_rel in manifest["icons"].values():
        assert (EXTENSION_DIR / icon_rel).exists(), f"Missing icon: {icon_rel}"


def test_extension_cors_allows_chrome_extension_origin():
    get_analyze_rate_limiter().reset()
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"

    preflight = client.options(
        "/api/v1/analyze",
        headers={
            "Origin": ext_origin,
            "Access-Control-Request-Method": "POST",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == ext_origin

    post_resp = client.post(
        "/api/v1/analyze",
        data={"text": "Hey, are we still meeting at 5 PM?"},
        headers={"Origin": ext_origin},
    )
    assert post_resp.status_code == 200
    assert post_resp.headers.get("access-control-allow-origin") == ext_origin
