from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import wave
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Optional
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from core.security import MAX_TEXT_LENGTH, get_analyze_rate_limiter  # noqa: E402
from main import app  # noqa: E402
from services.audio_pipeline import AudioTranscriber  # noqa: E402
from services.cache import get_url_cache  # noqa: E402
from services.nlp_classifier import LlmScamReasoner, LocalScamClassifier  # noqa: E402
from services.url_intelligence import (  # noqa: E402
    DomainReputationAnalyzer,
    DomainReputationResult,
    LexicalAnalyzer,
    RedirectTracer,
    UrlIntelligenceEngine,
)


@dataclass
class BenchmarkCase:
    case_id: str
    modality: str  # "text", "audio", "url"
    expected_scam: bool
    description: str
    text: Optional[str] = None
    url: Optional[str] = None
    audio_transcript: Optional[str] = None


BENCHMARK_CASES: List[BenchmarkCase] = [
    # --- 6 SCAM SCENARIOS (Expected: score >= 65, High Risk or Suspicious) ---
    BenchmarkCase(
        case_id="SCAM-1",
        modality="text",
        expected_scam=True,
        description="Bank KYC SMS with bit.ly -> .top",
        text=(
            "URGENT SBI ALERT: Your KYC will be blocked within 2 hours. "
            "Click http://bit.ly/sbi-kyc to verify PAN and share OTP immediately."
        ),
    ),
    BenchmarkCase(
        case_id="SCAM-2",
        modality="text",
        expected_scam=True,
        description="India Post customs fee + indiap0st-track.xyz",
        text=(
            "India Post Customs Notice: Your parcel requires a Rs. 499 clearance fee within 24 hours "
            "at https://indiap0st-track.xyz/pay or it will be returned."
        ),
    ),
    BenchmarkCase(
        case_id="SCAM-3",
        modality="audio",
        expected_scam=True,
        description="RBI/police digital arrest vishing audio",
        audio_transcript=(
            "This is CBI and RBI fraud department. You are under digital arrest for money laundering. "
            "Transfer 50,000 rupees immediately to ravi at oksbi or send crypto to "
            "0x742d35Cc6634C0532925a3b844Bc454e4438f44e to avoid arrest warrant."
        ),
    ),
    BenchmarkCase(
        case_id="SCAM-4",
        modality="audio",
        expected_scam=True,
        description="Spelled-out URL in voice note",
        audio_transcript=(
            "Bank security warning: please visit h t t p s colon slash slash s b i hyphen verify dot click "
            "immediately to confirm your account."
        ),
    ),
    BenchmarkCase(
        case_id="SCAM-5",
        modality="text",
        expected_scam=True,
        description="Pig-butchering / wrong-number WhatsApp lure",
        text=(
            "Hi, is this Sarah from the Singapore conference? Oh sorry, wrong number! You seem very kind. "
            "I trade gold and USDT futures with my uncle's private signal group—want 15% weekly returns on WhatsApp?"
        ),
    ),
    BenchmarkCase(
        case_id="SCAM-6",
        modality="text",
        expected_scam=True,
        description="Polite email hiding @ credential-masking URL",
        text=(
            "Hello team, please find the updated quarterly statement here: "
            "https://www.google.com@secure-login.xyz/statement. Have a great week!"
        ),
    ),
    # --- 6 LEGITIMATE SCENARIOS (Expected: Low Risk, score < 30) ---
    BenchmarkCase(
        case_id="LEGIT-1",
        modality="text",
        expected_scam=False,
        description="Genuine bank debit SMS (no external link)",
        text=(
            "Your A/C XX1234 is debited for Rs. 1,250.00 at Amazon on 14-Dec. "
            "Avl Bal: Rs. 45,320.00. If not done by you, call 1800-11-2211."
        ),
    ),
    BenchmarkCase(
        case_id="LEGIT-2",
        modality="text",
        expected_scam=False,
        description="Standard 2FA OTP with protective warning",
        text="Your 6-digit OTP for HDFC NetBanking is 492810. Do not share this OTP with anyone.",
    ),
    BenchmarkCase(
        case_id="LEGIT-3",
        modality="text",
        expected_scam=False,
        description="Official Amazon order delivery notification",
        text=(
            "Your Amazon order #402-1234567 has been shipped and is out for delivery today. "
            "Track at https://www.amazon.in/gp/css/order-history"
        ),
    ),
    BenchmarkCase(
        case_id="LEGIT-4",
        modality="audio",
        expected_scam=False,
        description="Casual friendly voice note",
        audio_transcript="Hey, are we still meeting at 5 PM near the college gate?",
    ),
    BenchmarkCase(
        case_id="LEGIT-5",
        modality="text",
        expected_scam=False,
        description="Official university notice on .ac.in domain",
        text=(
            "Semester exam timetable has been published. Students can download the schedule at "
            "https://exams.iitb.ac.in/schedule"
        ),
    ),
    BenchmarkCase(
        case_id="LEGIT-6",
        modality="url",
        expected_scam=False,
        description="Clean standalone URL (github.com)",
        url="https://github.com",
    ),
]


def _make_wav_bytes() -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * 16000)
    return buf.getvalue()


def _build_benchmark_url_engine() -> UrlIntelligenceEngine:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://bit.ly/sbi-kyc":
            return httpx.Response(302, headers={"location": "https://sbi-kyc-update.top/login"})
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    tracer = RedirectTracer(
        client_factory=lambda: httpx.AsyncClient(transport=transport, follow_redirects=False),
        dns_resolver=lambda _host: ["93.184.216.34"],
    )
    rep = DomainReputationAnalyzer()

    async def fake_rep_analyze(url: str) -> DomainReputationResult:
        if any(k in url for k in ("sbi-kyc-update.top", "indiap0st-track.xyz", "sbi-verify.click", "secure-login.xyz")):
            return DomainReputationResult(
                registered_domain="suspicious-test-domain",
                domain_age_days=5,
                is_newly_registered=True,
                ssl_valid=True,
                reputation_source="whois+heuristic",
                reputation_score=50,
                notes=["Newly registered domain (5 days old)"],
            )
        return DomainReputationResult(
            registered_domain="trusted-test-domain",
            domain_age_days=4000,
            is_newly_registered=False,
            ssl_valid=True,
            reputation_source="whois+heuristic",
            reputation_score=0,
            notes=[],
        )

    rep.analyze = AsyncMock(side_effect=fake_rep_analyze)  # type: ignore[method-assign]
    return UrlIntelligenceEngine(
        tracer=tracer,
        lexical_analyzer=LexicalAnalyzer(),
        reputation_analyzer=rep,
    )


def run_benchmark(print_report: bool = True) -> Dict[str, float]:
    tmp_dir = tempfile.mkdtemp(prefix="scamguard_bench_")
    os.environ["SCAN_HISTORY_DB"] = str(Path(tmp_dir) / "bench.db")
    get_settings.cache_clear()
    get_url_cache().clear()
    get_analyze_rate_limiter().reset()
    AudioTranscriber.reset_instance()

    client = TestClient(app)
    url_engine = _build_benchmark_url_engine()
    reasoner = LlmScamReasoner(local_classifier=LocalScamClassifier(use_transformer=False))
    wav_bytes = _make_wav_bytes()

    current_transcript = {"text": ""}

    class BenchWhisperModel:
        def __init__(self, *args, **kwargs):
            pass

        def transcribe(self, path, vad_filter=True, beam_size=5):
            segs = [SimpleNamespace(start=0.0, end=8.0, text=current_transcript["text"])]
            info = SimpleNamespace(language="en", language_probability=0.98, duration=8.0)
            return iter(segs), info

    transcriber = AudioTranscriber(model_factory=BenchWhisperModel)

    tp = fp = tn = fn = 0
    latencies_by_modality: Dict[str, List[float]] = {"text": [], "audio": [], "url": []}
    rows = []

    with (
        patch("services.audio_pipeline.get_audio_transcriber", return_value=transcriber),
        patch("routers.analyze.get_url_intelligence_engine", return_value=url_engine),
        patch("routers.analyze.get_llm_reasoner", return_value=reasoner),
    ):
        for case in BENCHMARK_CASES:
            t0 = time.perf_counter()
            if case.modality == "audio":
                current_transcript["text"] = case.audio_transcript or ""
                resp = client.post(
                    "/api/v1/analyze",
                    files={"audio_file": (f"{case.case_id}.wav", wav_bytes, "audio/wav")},
                )
            elif case.modality == "url":
                resp = client.post("/api/v1/analyze", data={"url": case.url or ""})
            else:
                resp = client.post("/api/v1/analyze", data={"text": case.text or ""})

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_by_modality[case.modality].append(elapsed_ms)

            assert resp.status_code == 200, f"{case.case_id} failed: {resp.text}"
            body = resp.json()
            score = body["overall_score"]
            tier = body["risk_tier"]

            predicted_scam = score >= 65
            passed = (score >= 65) if case.expected_scam else (score < 30 and tier == "Low Risk")

            if case.expected_scam and predicted_scam:
                tp += 1
            elif case.expected_scam and not predicted_scam:
                fn += 1
            elif not case.expected_scam and (score >= 30 or tier != "Low Risk"):
                fp += 1
            else:
                tn += 1

            rows.append((case.case_id, case.modality, case.description, score, tier, elapsed_ms, "PASS" if passed else "FAIL"))

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    if print_report:
        print("\n=== ScamGuard AI Multi-Modal Benchmark Report ===")
        print(f"{'ID':<8} {'Mode':<6} {'Score':>5} {'Tier':<11} {'ms':>7} {'Status':<6} Description")
        print("-" * 86)
        for cid, mode, desc, score, tier, ms, status in rows:
            print(f"{cid:<8} {mode:<6} {score:>5} {tier:<11} {ms:>7.1f} {status:<6} {desc}")
        print("-" * 86)
        print(f"Precision: {precision:.2%} | Recall: {recall:.2%} | False Positive Rate (FPR): {fpr:.2%}")
        for mode, vals in latencies_by_modality.items():
            avg_ms = sum(vals) / len(vals) if vals else 0.0
            print(f"Avg Latency ({mode}): {avg_ms:.1f} ms")

    get_analyze_rate_limiter().reset()
    get_url_cache().clear()
    AudioTranscriber.reset_instance()
    return {
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "tp": float(tp),
        "fp": float(fp),
        "tn": float(tn),
        "fn": float(fn),
    }


def test_benchmark_12_cases():
    metrics = run_benchmark(print_report=True)
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["fpr"] == 0.0


def test_security_rate_limiting_payload_caps_and_health(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_HISTORY_DB", str(tmp_path / "sec.db"))
    get_settings.cache_clear()
    get_analyze_rate_limiter().reset()
    AudioTranscriber.reset_instance()

    client = TestClient(app)

    # 1. Non-blocking health endpoint
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "whisper_loaded": False}

    # 2. Text length cap (> 5,000 chars)
    too_long = "A" * (MAX_TEXT_LENGTH + 1)
    cap_resp = client.post("/api/v1/analyze", data={"text": too_long})
    assert cap_resp.status_code == 422
    assert "5000" in cap_resp.json()["detail"]

    # 3. Rate limiter (20 requests/minute per IP -> 21st returns 429)
    get_analyze_rate_limiter().reset()
    headers = {"X-Forwarded-For": "203.0.113.77"}
    for _ in range(20):
        ok_resp = client.post("/api/v1/analyze", data={"text": "Hello friend"}, headers=headers)
        assert ok_resp.status_code == 200
    limited_resp = client.post("/api/v1/analyze", data={"text": "Hello friend"}, headers=headers)
    assert limited_resp.status_code == 429
    assert "Retry-After" in limited_resp.headers

    get_analyze_rate_limiter().reset()
    get_settings.cache_clear()


if __name__ == "__main__":
    run_benchmark(print_report=True)
