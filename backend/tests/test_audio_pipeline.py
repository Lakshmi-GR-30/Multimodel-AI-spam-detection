import io
import sys
import wave
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from main import app  # noqa: E402
from services.audio_pipeline import (  # noqa: E402
    AudioExtractionResponse,
    AudioTranscriber,
    EntityExtractor,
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


@pytest.fixture(autouse=True)
def _reset_transcriber_singleton():
    AudioTranscriber.reset_instance()
    yield
    AudioTranscriber.reset_instance()


@pytest.mark.anyio
async def test_audio_transcriber_singleton_and_vad_params():
    load_calls = []
    transcribe_calls = []

    class FakeWhisperModel:
        def __init__(self, model_size, device="auto", compute_type="int8"):
            load_calls.append((model_size, device, compute_type))

        def transcribe(self, path, vad_filter=False, beam_size=1):
            transcribe_calls.append((path, vad_filter, beam_size))
            segments = [
                SimpleNamespace(
                    start=0.0,
                    end=4.5,
                    text="Urgent call from SBI about fifty thousand rupees.",
                ),
                SimpleNamespace(
                    start=4.5,
                    end=9.2,
                    text="Visit secure hyphen bank dot xyz slash login now.",
                ),
            ]
            info = SimpleNamespace(language="en", language_probability=0.9842, duration=9.2)
            return iter(segments), info

    t1 = AudioTranscriber(model_size="small", device="auto", compute_type="int8", model_factory=FakeWhisperModel)
    t2 = AudioTranscriber()
    assert t1 is t2

    wav_bytes = _build_silent_wav_bytes(duration_seconds=1.5)
    res1 = await t1.transcribe(wav_bytes, "voicemail_1.wav", allow_fallback=False)
    res2 = await t2.transcribe(wav_bytes, "voicemail_2.wav", allow_fallback=False)

    # Model loaded once, used twice
    assert len(load_calls) == 1
    assert load_calls[0] == ("small", "auto", "int8")
    assert len(transcribe_calls) == 2
    assert all(vad is True and beam == 5 for _, vad, beam in transcribe_calls)

    assert res1.language == "en"
    assert res1.language_probability == 0.9842
    assert res1.duration_seconds == 9.2
    assert len(res1.segments) == 2
    assert res1.segments[0].start == 0.0
    assert res1.segments[0].end == 4.5
    assert "SBI" in res1.raw_transcript
    assert res2.raw_transcript == res1.raw_transcript


@pytest.mark.anyio
async def test_audio_validation_rejects_invalid_and_oversized_files():
    transcriber = AudioTranscriber(max_file_size_bytes=128)

    with pytest.raises(ValueError, match="Unsupported audio extension"):
        await transcriber.transcribe(b"hello", "notes.txt")

    with pytest.raises(ValueError, match="empty"):
        await transcriber.transcribe(b"", "empty.mp3")

    with pytest.raises(ValueError, match="exceeds maximum"):
        await transcriber.transcribe(b"x" * 256, "too_large.ogg")


def test_spoken_to_canonical_normalization_and_entity_extraction():
    extractor = EntityExtractor(default_phone_region="IN")
    raw = (
        "This is the RBI and SBI fraud desk. Your one account needs verification at 5 pm. "
        "Visit h t t p s colon slash slash secure hyphen bank dot xyz slash login "
        "or call plus nine one nine eight seven six double five four three two one. "
        "Transfer 50,000 rupees to ravi at oksbi or send 0.5 BTC to "
        "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or ETH 0x742d35Cc6634C0532925a3b844Bc454e4438f44e "
        "or TRON TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL or $fastcashnow."
    )

    normalized, entities = extractor.extract(raw)

    assert "https://secure-bank.xyz/login" in normalized
    assert "+919876554321" in normalized
    assert "ravi@oksbi" in normalized
    # Normal prose words like "one account" and "at 5 pm" must NOT be mangled
    assert "one account" in normalized
    assert "at 5 pm" in normalized

    assert "https://secure-bank.xyz/login" in entities.urls
    assert "+919876554321" in entities.phone_numbers
    assert "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" in entities.crypto_wallets
    assert "0x742d35Cc6634C0532925a3b844Bc454e4438f44e" in entities.crypto_wallets
    assert "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL" in entities.crypto_wallets
    assert "ravi@oksbi" in entities.payment_handles
    assert "$fastcashnow" in entities.payment_handles
    assert "RBI" in entities.organizations
    assert "SBI" in entities.organizations
    assert any("50,000 rupees" in amt.lower() for amt in entities.amounts)


def test_spoken_bare_domain_reconstruction():
    extractor = EntityExtractor(default_phone_region="US")
    raw = "Please update your billing info on paypa1 hyphen verify dot top slash confirm right away."
    normalized, entities = extractor.extract(raw)

    assert "paypa1-verify.top/confirm" in normalized
    assert "http://paypa1-verify.top/confirm" in entities.urls


def test_audio_extract_endpoint_returns_schema():
    class FakeWhisperModel:
        def __init__(self, *args, **kwargs):
            pass

        def transcribe(self, path, vad_filter=True, beam_size=5):
            segs = [
                SimpleNamespace(
                    start=0.0,
                    end=6.1,
                    text="Urgent SBI alert: visit secure hyphen bank dot xyz slash login and pay Rs. 25,000.",
                ),
                SimpleNamespace(
                    start=6.1,
                    end=11.4,
                    text="Call nine eight seven six five four three two one zero or pay to fraud at ybl.",
                ),
            ]
            info = SimpleNamespace(language="en", language_probability=0.97, duration=11.4)
            return iter(segs), info

    transcriber = AudioTranscriber(model_factory=FakeWhisperModel)
    wav_bytes = _build_silent_wav_bytes(duration_seconds=1.0)

    with patch("services.audio_pipeline.get_audio_transcriber", return_value=transcriber):
        resp = client.post(
            "/api/v1/audio/extract",
            files={"audio_file": ("scam_voice_note.wav", wav_bytes, "audio/wav")},
        )

    assert resp.status_code == 200
    payload = AudioExtractionResponse.model_validate(resp.json())
    assert payload.language == "en"
    assert payload.language_probability == 0.97
    assert payload.duration_seconds == 11.4
    assert len(payload.segments) == 2
    assert "http://secure-bank.xyz/login" in payload.extracted_entities.urls
    assert "+919876543210" in payload.extracted_entities.phone_numbers
    assert "fraud@ybl" in payload.extracted_entities.payment_handles
    assert "SBI" in payload.extracted_entities.organizations
    assert any("25,000" in a for a in payload.extracted_entities.amounts)


def test_audio_extract_endpoint_rejects_bad_extension():
    resp = client.post(
        "/api/v1/audio/extract",
        files={"audio_file": ("not_audio.pdf", b"%PDF-1.4", "application/pdf")},
    )
    assert resp.status_code == 400
    assert "Unsupported audio extension" in resp.json()["detail"]
