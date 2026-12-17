from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env files."""

    gemini_api_key: str = ""
    google_safe_browsing_api_key: str = ""
    safe_browsing_api_key: str = ""
    virustotal_api_key: str = ""
    openai_api_key: str = ""
    whisper_model_size: str = "small"
    whisper_device: str = "auto"
    whisper_compute_type: str = "int8"
    default_phone_region: str = "IN"
    hf_scam_model: str = "mrm8488/bert-tiny-finetuned-sms-spam-detection"

    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    max_audio_size_bytes: int = 25 * 1024 * 1024  # 25 MB
    http_timeout_seconds: float = 5.0
    scan_history_db: str = str(BACKEND_DIR / "scamguard_history.db")
    url_cache_ttl_seconds: int = 900  # 15 minutes

    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        return origins or ["http://localhost:5173"]

    @property
    def effective_safe_browsing_key(self) -> str:
        return self.google_safe_browsing_api_key or self.safe_browsing_api_key


@lru_cache
def get_settings() -> Settings:
    return Settings()
