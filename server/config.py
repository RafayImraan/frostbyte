"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

DEFAULT_ALLOWED_ORIGINS: list[str] = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "https://frostbyte-xfvz.vercel.app",
]

VERCEL_CLIENT_URL: str | None = os.getenv("VERCEL_CLIENT_URL")

API_KEY: str | None = os.getenv("API_KEY")
EXTENSION_ID: str | None = os.getenv("EXTENSION_ID")
RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))

IS_VERCEL: bool = os.getenv("VERCEL") == "1"
IS_PRODUCTION: bool = IS_VERCEL or os.getenv("ENVIRONMENT", "").lower() == "production"
LOCAL_DATA_DIR: Path = Path(__file__).resolve().parent / "data"
DATA_DIR: Path = Path("/tmp/cybershield-data") if IS_VERCEL else LOCAL_DATA_DIR
DATABASE_PATH: Path = Path(os.getenv("DATABASE_PATH", str(DATA_DIR / "scan_history.db")))

VIRUSTOTAL_API_KEY: str | None = os.getenv("VIRUSTOTAL_API_KEY")
URLHAUS_API_KEY: str | None = os.getenv("URLHAUS_API_KEY")
HTTP_TIMEOUT: float = float(os.getenv("THREAT_HTTP_TIMEOUT", "6"))

MODEL_API_URL: str | None = os.getenv("MODEL_API_URL")
MODEL_API_KEY: str | None = os.getenv("MODEL_API_KEY")
MODEL_PROVIDER: str = os.getenv("MODEL_PROVIDER", "huggingface")
MODEL_NAME: str = os.getenv("MODEL_NAME", "distilbert-or-roberta")
MODEL_TIMEOUT: float = float(os.getenv("MODEL_TIMEOUT", "8"))

OPENAI_API_KEY: str | None = os.getenv("OPENAI_API_KEY")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")

URLHAUS_TTL: int = int(os.getenv("URLHAUS_TTL", "3600"))
VT_TTL: int = int(os.getenv("VT_TTL", "3600"))

URLHAUS_RPS: float = float(os.getenv("URLHAUS_RPS", "1"))
VT_RPS: float = float(os.getenv("VT_RPS", "0.5"))


def parse_allowed_origins() -> list[str]:
    configured = os.getenv("CORS_ALLOW_ORIGINS", "")
    origins = [origin.strip() for origin in configured.split(",") if origin.strip()]
    defaults = list(DEFAULT_ALLOWED_ORIGINS)
    if VERCEL_CLIENT_URL:
        defaults.append(VERCEL_CLIENT_URL)
    return list(dict.fromkeys([*defaults, *origins]))
