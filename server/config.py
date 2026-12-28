"""Application configuration loaded from environment variables."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("cybershield.config")

DEFAULT_ALLOWED_ORIGINS: list[str] = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "https://frostbyte-two.vercel.app",
    "https://frostbyte-xfvz.vercel.app",
]

DEVELOPMENT_ORIGIN_PORTS: range = range(3000, 3006)

VERCEL_CLIENT_URL: str | None = os.getenv("VERCEL_CLIENT_URL")

API_KEY: str | None = os.getenv("API_KEY") or None
EXTENSION_ID: str | None = os.getenv("EXTENSION_ID") or None
RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))

IS_VERCEL: bool = os.getenv("VERCEL") == "1"
IS_PRODUCTION: bool = IS_VERCEL or os.getenv("ENVIRONMENT", "").lower() == "production"

# Serverless environments freeze immediately after sending HTTP responses,
# so default to synchronous threat-intel enrichment on Vercel.
_sync_env = os.getenv("SYNC_THREAT_ENRICHMENT")
SYNC_THREAT_ENRICHMENT: bool = (
    IS_VERCEL if _sync_env is None else _sync_env.strip().lower() in ("1", "true", "yes", "on")
)
SYNC_ENRICHMENT_TIMEOUT: float = float(os.getenv("SYNC_ENRICHMENT_TIMEOUT", "8"))

# Production database: PostgreSQL (Supabase / managed Postgres). Falls back to
# SQLite when not set (local development only).
DATABASE_URL: str | None = os.getenv("DATABASE_URL") or None

# Redis for distributed rate limiting + caching (Upstash REST or redis://).
REDIS_URL: str | None = os.getenv("REDIS_URL") or None
UPSTASH_REDIS_REST_URL: str | None = os.getenv("UPSTASH_REDIS_REST_URL") or None
UPSTASH_REDIS_REST_TOKEN: str | None = os.getenv("UPSTASH_REDIS_REST_TOKEN") or None

# Optional WhatsApp Cloud API bot integration (zero-friction forward-to-scan wedge).
WHATSAPP_VERIFY_TOKEN: str | None = os.getenv("WHATSAPP_VERIFY_TOKEN") or None
WHATSAPP_APP_SECRET: str | None = os.getenv("WHATSAPP_APP_SECRET") or None
WHATSAPP_ACCESS_TOKEN: str | None = os.getenv("WHATSAPP_ACCESS_TOKEN") or None
WHATSAPP_PHONE_NUMBER_ID: str | None = os.getenv("WHATSAPP_PHONE_NUMBER_ID") or None
WHATSAPP_GRAPH_VERSION: str = os.getenv("WHATSAPP_GRAPH_VERSION", "v21.0")

# Persistent data directory: prefer explicit CYBERSHIELD_DATA_DIR, then
# local data dir, then /tmp on Vercel (ephemeral).
_SHARED_DATA_DIR: Path | None = (
    Path(os.getenv("CYBERSHIELD_DATA_DIR")) if os.getenv("CYBERSHIELD_DATA_DIR") else None
)
if _SHARED_DATA_DIR:
    DATA_DIR: Path = _SHARED_DATA_DIR
elif IS_VERCEL:
    DATA_DIR = Path("/tmp/cybershield-data")
    logger.warning(
        "Vercel detected: DATA_DIR=%s is ephemeral. Scan history will not persist across deployments. "
        "Set CYBERSHIELD_DATA_DIR env var to a persistent path or use managed Postgres.",
        DATA_DIR,
    )
else:
    LOCAL_DATA_DIR: Path = Path(__file__).resolve().parent / "data"
    DATA_DIR = LOCAL_DATA_DIR

DATABASE_PATH: Path = Path(os.getenv("DATABASE_PATH", str(DATA_DIR / "scan_history.db")))
IS_EPHEMERAL_STORAGE: bool = IS_VERCEL and _SHARED_DATA_DIR is None and not os.getenv("DATABASE_PATH")

VIRUSTOTAL_API_KEY: str | None = os.getenv("VIRUSTOTAL_API_KEY") or None
URLHAUS_API_KEY: str | None = os.getenv("URLHAUS_API_KEY") or None
HTTP_TIMEOUT: float = float(os.getenv("THREAT_HTTP_TIMEOUT", "6"))

MODEL_API_URL: str | None = os.getenv("MODEL_API_URL") or None
MODEL_API_KEY: str | None = os.getenv("MODEL_API_KEY") or None
MODEL_PROVIDER: str = os.getenv("MODEL_PROVIDER", "huggingface")
MODEL_NAME: str = os.getenv("MODEL_NAME", "distilbert-or-roberta")
MODEL_TIMEOUT: float = float(os.getenv("MODEL_TIMEOUT", "5"))

OPENAI_API_KEY: str | None = os.getenv("OPENAI_API_KEY") or None
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")

# Google Gemini (replacement for OpenAI explanation).
GEMINI_API_KEY: str | None = os.getenv("GEMINI_API_KEY") or None
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

URLHAUS_TTL: int = int(os.getenv("URLHAUS_TTL", "3600"))
VT_TTL: int = int(os.getenv("VT_TTL", "3600"))

URLHAUS_RPS: float = float(os.getenv("URLHAUS_RPS", "1"))
VT_RPS: float = float(os.getenv("VT_RPS", "0.5"))


def parse_allowed_origins() -> list[str]:
    configured = os.getenv("CORS_ALLOW_ORIGINS", "")
    origins = [origin.strip() for origin in configured.split(",") if origin.strip()]
    defaults = list(DEFAULT_ALLOWED_ORIGINS)
    if not IS_PRODUCTION:
        defaults.extend(
            f"http://{host}:{port}"
            for host in ("localhost", "127.0.0.1")
            for port in DEVELOPMENT_ORIGIN_PORTS
        )
    if VERCEL_CLIENT_URL:
        defaults.append(VERCEL_CLIENT_URL)
    return list(dict.fromkeys([*defaults, *origins]))
