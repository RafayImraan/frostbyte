"""Distributed rate limiter — Redis (redis:// or Upstash REST) with in-memory fallback."""

from __future__ import annotations

import logging
import time

import httpx

from config import (
    DATABASE_URL,  # noqa: F401  (kept for import parity)
    REDIS_URL,
    UPSTASH_REDIS_REST_TOKEN,
    UPSTASH_REDIS_REST_URL,
)

logger = logging.getLogger("cybershield.ratelimit")

_redis_client = None
_redis_client_lock = __import__("threading").Lock()


def is_distributed_enabled() -> bool:
    return bool(REDIS_URL or UPSTASH_REDIS_REST_URL)


def _get_redis_client():
    """Lazy singleton redis client (redis-py). Only connects when REDIS_URL is set."""
    global _redis_client
    if not REDIS_URL:
        return None
    with _redis_client_lock:
        if _redis_client is None:
            try:
                import redis  # type: ignore
                _redis_client = redis.from_url(REDIS_URL, decode_responses=True)
                _redis_client.ping()
            except Exception as exc:
                logger.warning("Redis unavailable (%s); rate limiting falls back to memory", exc)
                _redis_client = False  # sentinel: tried and failed
        return _redis_client if _redis_client is not False else None


async def check_distributed_rate_limit(
    client_ip: str,
    limit: int,
    window_seconds: int = 60,
) -> bool | None:
    """Return True if allowed, False if rate-limited, or None if Redis unavailable.

    Tries redis:// (redis-py INCR + EXPIRE) first, then Upstash REST API.
    Falls back to None (caller uses in-memory limiter).
    """
    # --- redis:// path (native Redis, production default) ---
    client = _get_redis_client()
    if client is not None:
        try:
            bucket = int(time.time() // window_seconds)
            key = f"cybershield:rl:{client_ip}:{bucket}"
            pipe = client.pipeline()
            pipe.incr(key)
            pipe.expire(key, window_seconds + 5)
            results = pipe.execute()
            count = int(results[0])
            return count <= limit
        except Exception as exc:
            logger.warning("Redis rate limit error (%s); falling back", exc)
            return None

    # --- Upstash REST path (serverless-friendly, zero extra deps) ---
    if not is_distributed_enabled():
        return None

    bucket = int(time.time() // window_seconds)
    key = f"cybershield:rl:{client_ip}:{bucket}"
    url = f"{UPSTASH_REDIS_REST_URL.rstrip('/')}/pipeline"
    headers = {"Authorization": f"Bearer {UPSTASH_REDIS_REST_TOKEN}"}
    payload = [
        ["INCR", key],
        ["EXPIRE", key, str(window_seconds + 5), "NX"],
    ]
    try:
        async with httpx.AsyncClient(timeout=2.0) as http:
            res = await http.post(url, headers=headers, json=payload)
            if res.status_code != 200:
                logger.warning("Upstash rate limit HTTP %s; falling back to memory", res.status_code)
                return None
            data = res.json()
            count = int(data[0].get("result", 0))
            return count <= limit
    except Exception as exc:
        logger.warning("Upstash rate limit error (%s); falling back to memory", exc)
        return None
