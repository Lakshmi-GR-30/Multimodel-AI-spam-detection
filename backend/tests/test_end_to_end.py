import io
import sys
import wave
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database import init_db  # noqa: E402
from main import app  # noqa: E402
from services.audio_pipeline import AudioTranscriber  # noqa: E402
from services.cache import get_url_cache  # noqa: E402
from services.nlp_classifier import LlmScamReasoner, LocalScamClassifier  # noqa: E402
from services.risk_aggregator import UnifiedRiskReport  # noqa: E402
from services.url_intelligence import (  # noqa: E402
    DomainReputationAnalyzer,
    DomainReputationResult,
    LexicalAnalyzer,
    RedirectTracer,
    UrlIntelligenceEngine,
)

client = TestClient(app)


def _build_silent_wav_bytes(duration_seconds: float = 1.0, sample_rate: int = 16000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * int(duration_seconds * sample_rate))
    return buf.getvalue()


def _build_mock_url_engine():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    tracer = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=lambda _host: ["93.184.216.34"],
    )
    rep = DomainReputationAnalyzer()

    async def fake_rep_analyze(url: str) -> DomainReputationResult:
        return DomainReputationResult(
            registered_domain="mock-domain",
            domain_age_days=4,
            is_newly_registered=True,
            registrar="Test Registrar",
            country="US",
            ssl_valid=True,
            ssl_issuer="Let's Encrypt",
            reputation_source="whois+heuristic",
            reputation_score=50,
            notes=["Newly registered domain (4 days old)"],
        )

    rep.analyze = AsyncMock(side_effect=fake_rep_analyze)  # type: ignore[method-assign]
    return UrlIntelligenceEngine(
        tracer=tracer,
        lexical_analyzer=LexicalAnalyzer(),
        reputation_analyzer=rep,
    )


@pytest.fixture(autouse=True)
def _isolated_cache_and_db(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_history.db")
    monkeypatch.setenv("SCAN_HISTORY_DB", test_db)
    get_settings.cache_clear()
    get_url_cache().clear()
    AudioTranscriber.reset_instance()
    yield
    get_url_cache().clear()
    AudioTranscriber.reset_instance()
    get_settings.cache_clear()


@pytest.mark.anyio
async def test_end_to_end_text_plus_malicious_url_and_history():
    await init_db()
    engine = _build_mock_url_engine()
    reasoner = LlmScamReasoner(local_classifier=LocalScamClassifier(use_transformer=False))

    with (
        patch("routers.analyze.get_url_intelligence_engine", return_value=engine),
        patch("routers.analyze.get_llm_reasoner", return_value=reasoner),
    ):
        resp = client.post(
            "/api/v1/analyze",
            data={
                "text": (
                    "URGENT SBI ALERT: Your KYC will be blocked within 2 hours. "
                    "Click http://sbi-kyc-update.top/login immediately and share OTP."
                )
            },
        )

    assert resp.status_code == 200
    report = UnifiedRiskReport.model_validate(resp.json())
    assert report.overall_score >= 80
    assert report.risk_tier == "High Risk"
    assert report.override_applied is True
    assert len(report.url_results) == 1
    assert report.url_results[0].typosquat_target == "sbi.co.in"
    assert len(report.highlighted_phrases) >= 2
    assert len(report.red_flags) >= 2
    assert any("cybercrime.gov.in" in act for act in report.recommended_actions)

    # Verify anonymized SQLite history logged without raw text
    hist_resp = client.get("/api/v1/history?limit=10")
    assert hist_resp.status_code == 200
    hist_data = hist_resp.json()
    assert len(hist_data["scans"]) == 1
    assert hist_data["scans"][0]["scan_id"] == report.scan_id
    assert hist_data["scans"][0]["risk_tier"] == "High Risk"
    assert "URGENT SBI ALERT" not in str(hist_data)


@pytest.mark.anyio
async def test_end_to_end_audio_upload_pipeline():
    await init_db()

    class FakeWhisperModel:
        def __init__(self, *args, **kwargs):
            pass

        def transcribe(self, path, vad_filter=True, beam_size=5):
            segs = [
                SimpleNamespace(
                    start=0.0,
                    end=6.0,
                    text="Urgent RBI notice: your account will be blocked within 2 hours.",
                ),
                SimpleNamespace(
                    start=6.0,
                    end=12.5,
                    text=(
                        "Visit secure hyphen bank dot xyz slash login or pay 50,000 rupees "
                        "to ravi at oksbi or call plus nine one nine eight seven six five four three two one zero."
                    ),
                ),
            ]
            info = SimpleNamespace(language="en", language_probability=0.98, duration=12.5)
            return iter(segs), info

    transcriber = AudioTranscriber(model_factory=FakeWhisperModel)
    engine = _build_mock_url_engine()
    reasoner = LlmScamReasoner(local_classifier=LocalScamClassifier(use_transformer=False))
    wav_bytes = _build_silent_wav_bytes()

    with (
        patch("services.audio_pipeline.get_audio_transcriber", return_value=transcriber),
        patch("routers.analyze.get_url_intelligence_engine", return_value=engine),
        patch("routers.analyze.get_llm_reasoner", return_value=reasoner),
    ):
        resp = client.post(
            "/api/v1/analyze",
            files={"audio_file": ("vishing_scam.wav", wav_bytes, "audio/wav")},
        )

    assert resp.status_code == 200
    report = UnifiedRiskReport.model_validate(resp.json())
    assert report.input_type == "audio"
    assert report.audio_metadata is not None
    assert report.audio_metadata.language == "en"
    assert report.audio_metadata.duration_seconds == 12.5
    assert "http://secure-bank.xyz/login" in report.extracted_entities.urls
    assert "+919876543210" in report.extracted_entities.phone_numbers
    assert "ravi@oksbi" in report.extracted_entities.payment_handles
    assert report.score_breakdown.entity_bonus == 10
    assert report.overall_score >= 70
    assert report.risk_tier == "High Risk"


@pytest.mark.anyio
async def test_end_to_end_standalone_url_and_ttl_cache():
    await init_db()
    engine = _build_mock_url_engine()
    cache = get_url_cache()

    with patch("routers.analyze.get_url_intelligence_engine", return_value=engine):
        resp1 = client.post(
            "/api/v1/analyze",
            data={"url": "https://fedex-redelivery-verify.xyz/confirm?pkg=FX882910"},
        )
        assert resp1.status_code == 200
        report1 = UnifiedRiskReport.model_validate(resp1.json())
        assert report1.input_type == "url"
        assert report1.overall_score >= 80
        assert report1.risk_tier == "High Risk"
        assert report1.url_results[0].typosquat_target == "fedex.com"
        assert cache.misses == 1
        assert cache.hits == 0

        # Second scan of the exact same URL hits the 15-min TTL cache
        resp2 = client.post(
            "/api/v1/analyze",
            data={"url": "https://fedex-redelivery-verify.xyz/confirm?pkg=FX882910"},
        )
        assert resp2.status_code == 200
        assert cache.hits == 1


@pytest.mark.anyio
async def test_end_to_end_legitimate_bank_alert_calibration():
    await init_db()
    reasoner = LlmScamReasoner(local_classifier=LocalScamClassifier(use_transformer=False))

    with patch("routers.analyze.get_llm_reasoner", return_value=reasoner):
        resp = client.post(
            "/api/v1/analyze",
            data={
                "text": (
                    "Your A/C XX1234 is debited for Rs. 1,250.00 at Amazon on 14-Dec. "
                    "Avl Bal: Rs. 45,320.00. Do not share this OTP or PIN with anyone. "
                    "If not done by you, call 1800-11-2211."
                )
            },
        )

    assert resp.status_code == 200
    report = UnifiedRiskReport.model_validate(resp.json())
    assert report.is_likely_legitimate_alert is True
    assert report.overall_score <= 25
    assert report.risk_tier == "Low Risk"


@pytest.mark.anyio
async def test_hard_safety_override_polite_text_with_phishing_link():
    await init_db()
    engine = _build_mock_url_engine()
    reasoner = LlmScamReasoner(local_classifier=LocalScamClassifier(use_transformer=False))

    with (
        patch("routers.analyze.get_url_intelligence_engine", return_value=engine),
        patch("routers.analyze.get_llm_reasoner", return_value=reasoner),
    ):
        resp = client.post(
            "/api/v1/analyze",
            data={
                "text": "Hi friend, here is the invoice receipt from earlier today: https://paypa1-billing.top/receipt"
            },
        )

    assert resp.status_code == 200
    report = UnifiedRiskReport.model_validate(resp.json())
    assert report.overall_score >= 80
    assert report.risk_tier == "High Risk"
    assert report.override_applied is True
