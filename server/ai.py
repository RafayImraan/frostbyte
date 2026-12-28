"""AI model integration for text classification and explanation generation."""

from __future__ import annotations

import logging
import math

import httpx

from config import (
    GEMINI_API_KEY,
    GEMINI_MODEL,
    MODEL_API_KEY,
    MODEL_API_URL,
    MODEL_TIMEOUT,
    OPENAI_API_KEY,
    OPENAI_MODEL,
)
from models import ExplainRequest
from retry import retry_async

logger = logging.getLogger("cybershield")

_model_debug_logged = False


def fallback_explanation(payload: ExplainRequest) -> str:
    reasons = ", ".join(payload.reasons[:4]) if payload.reasons else "pattern-based signals"
    return (
        f"The system flagged this as {payload.risk_level} risk with a {payload.scam_probability}% scam probability "
        f"because it detected {reasons}. Consider avoiding the link, verifying the sender, and not sharing sensitive data."
    )


def _build_explain_prompt(payload: ExplainRequest) -> str:
    return (
        "Explain to a non-technical user why the following content was flagged as a scam risk. "
        "Use short bullet points and plain language. "
        f"Risk level: {payload.risk_level}. Scam probability: {payload.scam_probability}%.\n"
        f"Reasons: {', '.join(payload.reasons)}\n"
        f"Content:\n{payload.text}\n"
    )


async def gemini_explain(payload: ExplainRequest) -> str:
    """Generate an explanation using Google Gemini API with retry logic."""
    if not GEMINI_API_KEY:
        return fallback_explanation(payload)
    prompt = _build_explain_prompt(payload)
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
        f"?key={GEMINI_API_KEY}"
    )
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await retry_async(
                client.post,
                url,
                headers={"Content-Type": "application/json"},
                json={"contents": [{"parts": [{"text": prompt}]}]},
                max_retries=2,
                initial_backoff=1.0,
            )
            if response is None:
                return fallback_explanation(payload)
            response.raise_for_status()
            data = response.json()
        candidates = data.get("candidates", [])
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            for part in parts:
                if part.get("text"):
                    return part["text"]
    except Exception:
        logger.warning("Gemini explanation failed, falling back", exc_info=True)
    return fallback_explanation(payload)


async def openai_explain(payload: ExplainRequest) -> str:
    """Generate an explanation using OpenAI API with retry logic."""
    if not OPENAI_API_KEY:
        return fallback_explanation(payload)
    prompt = _build_explain_prompt(payload)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await retry_async(
                client.post,
                "https://api.openai.com/v1/responses",
                headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
                json={"model": OPENAI_MODEL, "input": prompt},
                max_retries=2,
                initial_backoff=1.0,
            )
            if response is None:
                return fallback_explanation(payload)
            response.raise_for_status()
            data = response.json()
        output_text = None
        for item in data.get("output", []):
            for content in item.get("content", []):
                if content.get("type") == "output_text":
                    output_text = content.get("text")
                    break
        return output_text or fallback_explanation(payload)
    except Exception:
        return fallback_explanation(payload)


async def explain_text(payload: ExplainRequest) -> str:
    """Generate an explanation — prefers Gemini, falls back to OpenAI, then heuristic."""
    if GEMINI_API_KEY:
        return await gemini_explain(payload)
    if OPENAI_API_KEY:
        return await openai_explain(payload)
    return fallback_explanation(payload)


async def score_text_model_api(text: str) -> dict[str, float] | None:
    """Score text using an external ML model API (e.g. HuggingFace) with retry."""
    global _model_debug_logged
    if not MODEL_API_URL or not MODEL_API_KEY:
        return None
    headers = {"Authorization": f"Bearer {MODEL_API_KEY}"}
    payload = {"inputs": text}
    try:
        # Latency-bounded: 1 retry max and timeout capped at 5s — the heuristic
        # fallback is instant, so a slow model must never stall a scan.
        async with httpx.AsyncClient(timeout=min(MODEL_TIMEOUT, 5.0)) as client:
            response = await retry_async(
                client.post,
                MODEL_API_URL,
                headers=headers,
                json=payload,
                max_retries=1,
                initial_backoff=0.5,
            )
            if response is None:
                return None
            response.raise_for_status()
            data = response.json()
    except Exception:
        return None

    if not _model_debug_logged:
        logger.debug("Model response sample: %s", data)
        _model_debug_logged = True

    predictions = []
    if isinstance(data, list) and data and isinstance(data[0], dict):
        predictions = data
    elif isinstance(data, list) and data and isinstance(data[0], list):
        predictions = data[0]
    else:
        return None

    buckets = {
        "safe": 0.0,
        "spam": 0.0,
        "phishing": 0.0,
        "financial_scam": 0.0,
        "crypto_scam": 0.0,
    }

    for item in predictions:
        label = str(item.get("label", "")).lower().strip()
        try:
            score = float(item.get("score", 0))
        except (TypeError, ValueError):
            continue
        if not math.isfinite(score) or score < 0:
            continue  # NaN/inf/negative scores must not poison downstream math

        if label in {"legit", "benign", "safe", "ham", "not_phishing", "non-phishing", "legitimate"}:
            buckets["safe"] += score
            continue
        if "phish" in label or label in {"phishing", "malicious"}:
            buckets["phishing"] += score
            continue
        if "spam" in label:
            buckets["spam"] += score
            continue
        if "fraud" in label or "financial" in label:
            buckets["financial_scam"] += score
            continue
        if "crypto" in label or "wallet" in label:
            buckets["crypto_scam"] += score
            continue
        buckets["phishing"] += score

    total = sum(buckets.values())
    if total == 0:
        return None
    return {k: v / total for k, v in buckets.items()}
