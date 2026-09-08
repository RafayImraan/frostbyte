"""Core analysis pipeline - connects scoring, AI, threat intel, and storage."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from ai import score_text_model_api
from config import MODEL_API_KEY, MODEL_API_URL, MODEL_NAME, MODEL_PROVIDER
from db import store_scan, update_scan
from models import AnalyzeResponse
from scoring import (
    apply_intel_update,
    base_threat_status,
    build_impact_forecast,
    build_manipulation_map,
    build_reasons,
    build_threat_casefile,
    compute_behavior_bonus,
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


async def analyze_text_and_urls(
    text: str,
    background_tasks,
    url_override: list[str] | None = None,
    behavior_signals: dict[str, object] | None = None,
    consent: bool = False,
) -> AnalyzeResponse:
    normalized = normalize_text(text)
    patterns, pattern_score = match_patterns(normalized)
    urls = url_override if url_override is not None else extract_urls(text)
    url_findings = [inspect_domain(url) for url in urls]
    url_score, url_reasons = score_urls(url_findings)

    categories = await score_text_model_api(text) or score_text_ai(normalized)
    ai_primary = 1 - categories["safe"]
    highlights = extract_highlights(normalized)
    confidence = confidence_band(ai_primary)
    behavior_signals = behavior_signals or {}
    behavior_score = int(behavior_signals.get("behavior_score", 0))
    behavior_reasons = behavior_signals.get("behavior_reasons", [])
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
    threat_casefile = build_threat_casefile(normalized, patterns, url_findings, behavior_signals, reasons, highlights)
    manipulation_map = build_manipulation_map(normalized, patterns, url_findings, behavior_signals, highlights)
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
        ai_provider=MODEL_PROVIDER if MODEL_API_URL and MODEL_API_KEY else "heuristic-intelligence",
        ai_model=MODEL_NAME if MODEL_API_URL and MODEL_API_KEY else "behavioral-risk-engine",
        highlights=highlights,
        confidence=confidence,
        behavior_signals=behavior_signals,
        threat_casefile=threat_casefile,
        manipulation_map=manipulation_map,
        impact_forecast=impact_forecast,
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    store_scan(redact_response(response) if not consent else response)

    if scan_status == "pending":
        background_tasks.add_task(run_threat_enrichment, response, consent)
    return response


def run_threat_enrichment(response: AnalyzeResponse, consent: bool) -> None:
    url_findings = [inspect_domain(url.url) for url in response.url_findings]
    intel_score, intel_reasons, intel_status = enrich_with_threat_intel(url_findings)
    updated = apply_intel_update(response, url_findings, intel_score, intel_reasons, intel_status)
    update_scan(response.id, redact_response(updated) if not consent else updated)
