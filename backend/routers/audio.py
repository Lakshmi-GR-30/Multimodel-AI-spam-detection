from __future__ import annotations

from fastapi import APIRouter, File, HTTPException, UploadFile

from services.audio_pipeline import (
    AudioExtractionResponse,
    run_audio_extraction_pipeline,
)

router = APIRouter(prefix="/api/v1/audio", tags=["Audio Pipeline"])


@router.post("/extract", response_model=AudioExtractionResponse)
async def extract_audio_entities(
    audio_file: UploadFile = File(..., description="Voice note (.mp3, .wav, .ogg, .m4a, .webm)"),
) -> AudioExtractionResponse:
    """
    Step 1 Audio-to-Text & Entity Extraction endpoint.
    Transcribes the uploaded voice note with Silero VAD filtering and extracts
    normalized URLs, E.164 phone numbers, crypto wallets, UPI/payment handles,
    organizations, and monetary amounts.
    """
    if not audio_file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file must include a filename.")

    file_bytes = await audio_file.read()
    try:
        return await run_audio_extraction_pipeline(
            file_bytes=file_bytes,
            filename=audio_file.filename,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
