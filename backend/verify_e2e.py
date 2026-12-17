"""End-to-end verification script for ScamGuard AI."""

from __future__ import annotations

import json
import os
import sys

import httpx


def main() -> int:
    backend_url = os.environ.get("BACKEND_URL", "http://127.0.0.1:8000")
    frontend_url = os.environ.get("FRONTEND_URL", "http://127.0.0.1:5173")

    with httpx.Client(timeout=20.0) as client:
        # 1. Backend health check
        health = client.get(f"{backend_url}/health")
        assert health.status_code == 200, f"Backend health failed: {health.status_code}"
        print("[PASS] Backend /health:", health.json())

        # 2. Frontend Vite server check
        fe = client.get(frontend_url)
        assert fe.status_code == 200 and "ScamGuard AI" in fe.text, "Frontend did not serve ScamGuard AI HTML"
        print("[PASS] Frontend Vite server responded 200 OK with ScamGuard AI page")

        # 3. Sample scam SMS + typosquatted URL via Vite /api proxy -> FastAPI
        scam_payload = {
            "text": (
                "URGENT SECURITY ALERT: PayPal Security detected unauthorized login. "
                "Verify your identity within 24 hours at http://paypa1-security-verify.xyz/login "
                "or your account will be permanently suspended."
            )
        }
        scam_resp = client.post(f"{frontend_url}/api/analyze", json=scam_payload)
        assert scam_resp.status_code == 200, f"Scam SMS check failed: {scam_resp.text}"
        scam_data = scam_resp.json()
        assert scam_data["overall_score"] >= 75, scam_data
        assert scam_data["risk_tier"] == "High Risk", scam_data
        assert scam_data["extracted_urls"][0]["is_typosquatting"] is True
        print(
            "[PASS] Sample scam SMS via proxy ->",
            json.dumps(
                {
                    "overall_score": scam_data["overall_score"],
                    "risk_tier": scam_data["risk_tier"],
                    "typosquat_target": scam_data["extracted_urls"][0]["typosquat_target"],
                    "red_flags_count": len(scam_data["red_flags"]),
                    "highlighted_phrases_count": len(scam_data["highlighted_phrases"]),
                }
            ),
        )

        # 4. Benign text with typosquatted URL override test
        typo_payload = {
            "text": "Here is the receipt link we talked about earlier.",
            "url": "https://amaz0n-order-update.top/confirm",
        }
        typo_resp = client.post(f"{backend_url}/api/analyze", json=typo_payload)
        assert typo_resp.status_code == 200, f"Typosquat URL check failed: {typo_resp.text}"
        typo_data = typo_resp.json()
        assert typo_data["overall_score"] >= 75
        assert typo_data["risk_tier"] == "High Risk"
        assert typo_data["engine_breakdown"]["override_applied"] is True
        print(
            "[PASS] Typosquat override check ->",
            json.dumps(
                {
                    "overall_score": typo_data["overall_score"],
                    "risk_tier": typo_data["risk_tier"],
                    "override_applied": typo_data["engine_breakdown"]["override_applied"],
                }
            ),
        )

        # 5. Multipart audio upload test
        fake_ogg = b"OggS\x00\x02" + b"\x00" * 64
        audio_resp = client.post(
            f"{backend_url}/api/analyze",
            files={"audio_file": ("irs_scam_voicemail.ogg", fake_ogg, "audio/ogg")},
        )
        assert audio_resp.status_code == 200, f"Audio check failed: {audio_resp.text}"
        audio_data = audio_resp.json()
        assert audio_data["transcript"]
        assert audio_data["risk_tier"] == "High Risk"
        print(
            "[PASS] Audio multipart check ->",
            json.dumps(
                {
                    "overall_score": audio_data["overall_score"],
                    "risk_tier": audio_data["risk_tier"],
                    "provider": audio_data["transcription_provider"],
                }
            ),
        )

    print("\nAll end-to-end verification checks passed!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
