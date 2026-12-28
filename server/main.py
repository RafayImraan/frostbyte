"""CyberShield FastAPI application entry point."""

from __future__ import annotations

import logging
import re
import secrets
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import (
    API_KEY,
    DATABASE_URL,
    EXTENSION_ID,
    IS_EPHEMERAL_STORAGE,
    IS_PRODUCTION,
    MODEL_API_KEY,
    MODEL_API_URL,
    OPENAI_API_KEY,
    RATE_LIMIT_PER_MINUTE,
    REDIS_URL,
    SYNC_THREAT_ENRICHMENT,
    UPSTASH_REDIS_REST_URL,
    URLHAUS_API_KEY,
    VIRUSTOTAL_API_KEY,
    parse_allowed_origins,
)
from db import init_db
from rate_limit import check_distributed_rate_limit, is_distributed_enabled
from whatsapp import is_whatsapp_configured

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cybershield")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not API_KEY:
        if IS_PRODUCTION:
            logger.critical("API_KEY is not set in production — refusing to start without authentication")
            raise RuntimeError("API_KEY is required in production mode")
        else:
            logger.warning("API_KEY is not set — all endpoints are unauthenticated (development mode)")
    init_db()
    yield


app = FastAPI(title="AI CyberShield API", version="0.2.0", debug=False, lifespan=lifespan)

if not EXTENSION_ID:
    if IS_PRODUCTION:
        logger.warning("EXTENSION_ID not set in production — extension CORS origin will match no extension")
        extension_origin = r"^chrome-extension://$"
    else:
        logger.warning("EXTENSION_ID not set — Chrome extension CORS will use wildcard origin (dev only)")
        extension_origin = r"^chrome-extension://.*$"
else:
    extension_origin = rf"^chrome-extension://{re.escape(EXTENSION_ID)}$"
app.add_middleware(
    CORSMiddleware,
    allow_origins=parse_allowed_origins(),
    allow_origin_regex=extension_origin,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

request_counts: dict[str, list[float]] = defaultdict(list)
_CLEANUP_INTERVAL = 100
_cleanup_counter = 0


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    global _cleanup_counter
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    forwarded_parts = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    client_ip = forwarded_parts[-1] if forwarded_parts else (request.client.host if request.client else "unknown")
    now = time.time()
    window = 60
    if request.url.path in ("/health", "/health/ready"):
        return await call_next(request)

    # Prefer Redis (Upstash REST or redis://) when configured — production default.
    redis_configured = bool(REDIS_URL or UPSTASH_REDIS_REST_URL)
    if redis_configured:
        distributed_allowed = await check_distributed_rate_limit(client_ip, RATE_LIMIT_PER_MINUTE, window)
        if distributed_allowed is False:
            return JSONResponse(status_code=429, content={"detail": "Too many requests. Please slow down."})
        if distributed_allowed is None:
            # Redis unreachable: fail closed with in-memory fallback.
            request_counts[client_ip] = [t for t in request_counts[client_ip] if now - t < window]
            if len(request_counts[client_ip]) >= RATE_LIMIT_PER_MINUTE:
                return JSONResponse(status_code=429, content={"detail": "Too many requests. Please slow down."})
            request_counts[client_ip].append(now)
    else:
        request_counts[client_ip] = [t for t in request_counts[client_ip] if now - t < window]
        if len(request_counts[client_ip]) >= RATE_LIMIT_PER_MINUTE:
            return JSONResponse(status_code=429, content={"detail": "Too many requests. Please slow down."})
        request_counts[client_ip].append(now)

    _cleanup_counter += 1
    if _cleanup_counter >= _CLEANUP_INTERVAL:
        _cleanup_counter = 0
        cutoff = now - 120
        stale = [ip for ip, times in request_counts.items() if not times or max(times) < cutoff]
        for ip in stale:
            del request_counts[ip]
    return await call_next(request)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


CSRF_EXEMPT = frozenset({"/docs", "/openapi.json", "/redoc", "/health", "/health/ready", "/webhooks/whatsapp"})
ALLOWED_ORIGINS_SET = frozenset(parse_allowed_origins())
# Always compile the extension-origin regex (in production with no
# EXTENSION_ID it matches nothing, preserving the fail-closed default);
# previously it was None so dev-mode extension POSTs were CSRF-blocked
# despite the wildcard CORS origin.
ALLOWED_EXTENSION_RE = re.compile(extension_origin)


def _is_allowed_origin(origin: str) -> bool:
    return origin in ALLOWED_ORIGINS_SET or bool(ALLOWED_EXTENSION_RE.fullmatch(origin))


@app.middleware("http")
async def csrf_middleware(request: Request, call_next):
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        path = request.url.path
        if path not in CSRF_EXEMPT:
            origin = request.headers.get("Origin")
            referer = request.headers.get("Referer")
            if origin:
                if not _is_allowed_origin(origin):
                    logger.warning("CSRF: blocked origin %s on %s", origin, path)
                    return JSONResponse(status_code=403, content={"detail": "Forbidden"})
            elif referer:
                parsed = urlparse(referer)
                ref_origin = f"{parsed.scheme}://{parsed.netloc}"
                if not _is_allowed_origin(ref_origin):
                    logger.warning("CSRF: blocked referer %s on %s", referer, path)
                    return JSONResponse(status_code=403, content={"detail": "Forbidden"})
    return await call_next(request)


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
    if API_KEY:
        path = request.url.path
        if path not in ("/docs", "/openapi.json", "/redoc", "/health", "/health/ready", "/webhooks/whatsapp"):
            auth = request.headers.get("Authorization")
            if not auth or not auth.startswith("Bearer "):
                return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
            supplied_key = auth.split(" ", 1)[1]
            if not secrets.compare_digest(supplied_key, API_KEY):
                return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
    return await call_next(request)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/health")
async def health_check():
    return {"status": "ok", "version": "0.2.0"}


@app.get("/health/ready")
async def readiness_check():
    """Production readiness summary — reports capability status without leaking secrets."""
    return {
        "status": "ready",
        "version": "0.2.0",
        "environment": "production" if IS_PRODUCTION else "development",
        "storage": "postgres" if DATABASE_URL else ("ephemeral-tmp" if IS_EPHEMERAL_STORAGE else "persistent-sqlite"),
        "rate_limiter": "redis" if (REDIS_URL or UPSTASH_REDIS_REST_URL) else ("upstash-redis" if is_distributed_enabled() else "in-memory"),
        "auth": "api-key-enforced" if API_KEY else "open-dev",
        "enrichment_mode": "sync" if SYNC_THREAT_ENRICHMENT else "background",
        "whatsapp_webhook": "configured" if is_whatsapp_configured() else "unconfigured",
        "providers": {
            "urlhaus": bool(URLHAUS_API_KEY),
            "virustotal": bool(VIRUSTOTAL_API_KEY),
            "ml_model": bool(MODEL_API_URL and MODEL_API_KEY),
            "openai_explain": bool(OPENAI_API_KEY),
        },
    }


from routes import register_routes

register_routes(app)
