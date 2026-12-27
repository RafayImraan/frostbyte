"""Core analysis pipeline - connects scoring, AI, threat intel, and storage."""

from __future__ import annotations

import asyncio
import logging
import math
import uuid
from datetime import UTC, datetime

from ai import score_text_model_api
from campaign_intel import add_scan_to_campaign
from config import (
    MODEL_NAME,
    MODEL_PROVIDER,
    SYNC_ENRICHMENT_TIMEOUT,
    SYNC_THREAT_ENRICHMENT,
)
from db import get_db_connection, store_scan, update_scan
from models import AnalyzeResponse
from scoring import (
    apply_intel_update,
    base_threat_status,
    build_impact_forecast,
    build_manipulation_map,
    build_reasons,
    build_threat_casefile,
    compute_behavior_bonus,
    compute_phrase_hits,
    compute_risk_score,
    confidence_band,
    effective_risk_level,
    extract_highlights,
    extract_urls,
    inspect_domain,
    match_patterns,
    normalize_text,
    redact_response,
    score_text_ai,
    score_urls,
)
from threat_intel import enrich_with_threat_intel

logger = logging.getLogger("cybershield")


def _safe_signal_int(value: object, *, hi: int) -> int:
    """Coerce a client-supplied behaviour count to a bounded int.

    Client JSON is untrusted: strings, lists, NaN or absurd magnitudes
    must degrade to 0/cap instead of raising (previously a string
    ``behavior_score`` or list ``password_fields`` crashed the scan).
    """
    try:
        if isinstance(value, (bool, int, float)):
            n = int(value)
        elif isinstance(value, str):
            n = int(float(value))
        else:
            return 0
    except (TypeError, ValueError, OverflowError):
        return 0
    return max(0, min(hi, n))


def _classification_mode(model_succeeded: bool) -> str:
    """Return explicit analysis-mode label.

    The pipeline always blends pattern/url/behaviour heuristics into the
    final score, so a successful external model is reported honestly as
    ``ml-with-heuristic``; anything else is ``heuristic-fallback``.
    """
    return "ml-with-heuristic" if model_succeeded else "heuristic-fallback"


async def analyze_text_and_urls(
    text: str,
    background_tasks,
    url_override: list[str] | None = None,
    behavior_signals: dict[str, object] | None = None,
    consent: bool = False,
) -> AnalyzeResponse:
    # Start the external-model call NOW so it runs concurrently with the
    # local heuristic work below instead of blocking it (biggest latency win
    # when a model endpoint is configured; a no-op when it returns None fast).
    model_task = asyncio.create_task(score_text_model_api(text))

    normalized = normalize_text(text)
    phrase_hits = compute_phrase_hits(normalized)  # single pass, shared by all builders
    patterns, pattern_score = match_patterns(normalized, phrase_hits)
    urls = url_override if url_override is not None else extract_urls(text)
    url_findings = [inspect_domain(url) for url in urls]
    url_score, url_reasons = score_urls(url_findings)

    # Attempt external model scoring; fall back to heuristic safely
    model_succeeded = False
    try:
        categories = await model_task
        safe_score = categories.get("safe") if isinstance(categories, dict) else None
        if (
            categories is None
            or isinstance(safe_score, bool)
            or not isinstance(safe_score, (int, float))
            or not math.isfinite(safe_score)
        ):
            # Missing/non-numeric/NaN model output: heuristic fallback.
            categories = score_text_ai(normalized, phrase_hits)
        else:
            model_succeeded = True
    except Exception as e:
        logger.warning("Model inference failed: %s", e)
        categories = score_text_ai(normalized, phrase_hits)

    mode = _classification_mode(model_succeeded)
    ai_primary = 1 - categories["safe"]
    highlights = extract_highlights(normalized, phrase_hits)
    confidence = confidence_band(ai_primary)
    # Server-side sanitisation: client-supplied behaviour signals are
    # hints, not truth — whitelist known keys, coerce counts safely and
    # bound magnitudes so malformed/oversized values cannot crash or
    # poison the scan (a string behavior_reasons previously extended
    # the reasons list character-by-character).
    raw_signals = behavior_signals if isinstance(behavior_signals, dict) else {}
    behavior_signals = {
        "behavior_score": _safe_signal_int(raw_signals.get("behavior_score"), hi=60),
    }
    for _cnt in ("password_fields", "email_fields", "otp_fields", "hidden_inputs", "form_count", "popup_count"):
        behavior_signals[_cnt] = _safe_signal_int(raw_signals.get(_cnt), hi=10000)
    for _flag in ("meta_refresh", "wallet_detected"):
        if _flag in raw_signals:
            behavior_signals[_flag] = bool(raw_signals[_flag])
    _raw_reasons = raw_signals.get("behavior_reasons")
    behavior_reasons: list[str] = (
        [str(r)[:200] for r in _raw_reasons[:20]] if isinstance(_raw_reasons, list) else []
    )
    behavior_signals["behavior_reasons"] = behavior_reasons
    behavior_score = behavior_signals["behavior_score"]
    behavior_bonus, behavior_bonus_reasons = compute_behavior_bonus(normalized, behavior_signals, url_findings)
    combined_behavior_score = min(100, url_score + behavior_score)
    risk_score_value = min(100, compute_risk_score(ai_primary, pattern_score, combined_behavior_score) + behavior_bonus)
    scam_probability = round(max(ai_primary * 100, risk_score_value * 0.9))
    risk = effective_risk_level(risk_score_value, scam_probability)

    reasons = build_reasons(patterns, url_reasons)
    reasons.extend(behavior_reasons)
    reasons.extend(behavior_bonus_reasons)
    if not reasons and scam_probability > 60:
        reasons.append("Statistical anomaly detected by AI model")
    if not reasons:
        reasons.append("No strong scam indicators detected")

    threat_status = base_threat_status(urls)
    scan_status = "pending" if urls and any(value == "pending" for value in threat_status.values()) else "complete"
    threat_casefile = build_threat_casefile(normalized, patterns, url_findings, behavior_signals, reasons, highlights, phrase_hits=phrase_hits)
    manipulation_map = build_manipulation_map(normalized, patterns, url_findings, behavior_signals, highlights, phrase_hits=phrase_hits)
    impact_forecast = build_impact_forecast(threat_casefile, manipulation_map, behavior_signals, url_findings)

    response = AnalyzeResponse(
        id=str(uuid.uuid4()),
        input=text,
        scam_probability=scam_probability,
        risk_score=risk_score_value,
        risk_level=risk,
        categories=categories,
        reasons=reasons,
        patterns=patterns,
        url_findings=url_findings,
        threat_intel_status=threat_status,
        scan_status=scan_status,
        ai_provider=MODEL_PROVIDER if model_succeeded else "heuristic-intelligence",
        ai_model=MODEL_NAME if model_succeeded else "behavioral-risk-engine",
        analysis_mode=mode,
        highlights=highlights,
        confidence=confidence,
        behavior_signals=behavior_signals,
        threat_casefile=threat_casefile,
        manipulation_map=manipulation_map,
        impact_forecast=impact_forecast,
        created_at=datetime.now(UTC).isoformat(),
    )

    # One transaction for store+campaign (nested contexts don't commit):
    # a single WAL commit per scan instead of two-three.
    with get_db_connection() as _conn:
        store_scan(redact_response(response) if not consent else response)

        # Track scan in campaign intelligence — only scam-relevant (Medium/High)
        # scans form campaigns, so benign chatter does not pollute the index.
        if response.risk_level in ("Medium", "High"):
            try:
                # Without consent the raw text must not be persisted as
                # the campaign seed — store hashed features instead.
                add_scan_to_campaign(normalized, response.risk_level, response.reasons, store_seed_text=consent)
            except Exception as e:
                logger.warning("Failed to track scan in campaign: %s", e)

    if scan_status == "pending":
        if SYNC_THREAT_ENRICHMENT:
            try:
                response = await asyncio.wait_for(
                    asyncio.to_thread(run_threat_enrichment, response, consent),
                    timeout=SYNC_ENRICHMENT_TIMEOUT,
                )
            except TimeoutError:
                logger.warning("Sync threat enrichment timed out after %.1fs", SYNC_ENRICHMENT_TIMEOUT)
            except Exception as exc:
                logger.warning("Sync threat enrichment failed: %s", exc)
        else:
            background_tasks.add_task(run_threat_enrichment, response, consent)
    return response


def run_threat_enrichment(response: AnalyzeResponse, consent: bool) -> AnalyzeResponse:
    url_findings = [inspect_domain(url.url) for url in response.url_findings]
    intel_score, intel_reasons, intel_status = enrich_with_threat_intel(url_findings)
    updated = apply_intel_update(response, url_findings, intel_score, intel_reasons, intel_status)
    update_scan(response.id, redact_response(updated) if not consent else updated)
    return updated
