"""FastAPI route handlers with export, pagination, and improved error handling."""

from __future__ import annotations

import csv
import io
import logging

from fastapi import (
    BackgroundTasks,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import PlainTextResponse, StreamingResponse

from ai import openai_explain
from campaign_intel import campaign_metrics, get_all_campaigns, init_campaigns
from config import WHATSAPP_VERIFY_TOKEN
from db import (
    DATABASE_AVAILABLE,
    load_history,
    load_metrics,
    load_scan_detail,
    store_report,
)
from image_scan import extract_text_from_image
from models import (
    AnalyzeRequest,
    AnalyzeResponse,
    ExplainRequest,
    ExplainResponse,
    ReportRequest,
    ScanPageRequest,
    ScanResponse,
    ScanUrlRequest,
)
from pipeline import analyze_text_and_urls
from scoring import (
    build_scan_response,
)
from whatsapp import (
    extract_incoming_messages,
    is_whatsapp_configured,
    process_whatsapp_message,
    send_whatsapp_text,
    verify_webhook_signature,
)

logger = logging.getLogger("cybershield")


def register_routes(app):
    """Register all route handlers on the FastAPI app."""

    @app.post("/analyze", response_model=AnalyzeResponse)
    async def analyze(payload: AnalyzeRequest, background_tasks: BackgroundTasks) -> AnalyzeResponse:
        response = await analyze_text_and_urls(
            payload.text,
            background_tasks,
            consent=bool(payload.consent),
        )
        return response

    @app.post("/scan-url", response_model=ScanResponse)
    async def scan_url(payload: ScanUrlRequest, background_tasks: BackgroundTasks) -> ScanResponse:
        response = await analyze_text_and_urls(
            payload.url,
            background_tasks,
            url_override=[payload.url],
            consent=bool(payload.consent),
        )
        return build_scan_response(response, payload.url)

    @app.post("/scan-page", response_model=ScanResponse)
    async def scan_page(payload: ScanPageRequest, background_tasks: BackgroundTasks) -> ScanResponse:
        combined = f"{payload.url}\n\n{payload.content}"
        response = await analyze_text_and_urls(
            combined,
            background_tasks,
            url_override=[payload.url],
            behavior_signals=payload.signals,
            consent=bool(payload.consent),
        )
        return build_scan_response(response, payload.url)

    @app.post("/scan-image", response_model=ScanResponse)
    async def scan_image(
        request: Request,
        background_tasks: BackgroundTasks,
        file: UploadFile = File(...),
        consent: str = Form("false"),
    ) -> ScanResponse:
        """Accept an uploaded image (screenshot / receipt / QR), OCR + decode,
        then run the extracted text through the scam detector."""
        consent_bool = str(consent).lower() in ("1", "true", "yes", "on")

        image_bytes = await file.read()
        extracted = extract_text_from_image(image_bytes)

        combined = extracted["combined"] or ""
        if not combined.strip():
            raise HTTPException(status_code=400, detail="No text found in image")

        response = await analyze_text_and_urls(
            combined,
            background_tasks,
            consent=consent_bool,
        )
        return build_scan_response(response, file.filename or "image-upload")

    @app.get("/history", response_model=list[AnalyzeResponse])
    async def history(
        limit: int = Query(default=50, ge=1, le=200, description="Number of results to return"),
        offset: int = Query(default=0, ge=0, description="Number of results to skip"),
    ) -> list[AnalyzeResponse]:
        return load_history(limit=limit, offset=offset)

    @app.get("/scan/{scan_id}", response_model=AnalyzeResponse)
    async def scan_detail(scan_id: str) -> AnalyzeResponse:
        if not DATABASE_AVAILABLE:
            raise HTTPException(status_code=404, detail="Scan history unavailable")
        result = load_scan_detail(scan_id)
        if not result:
            raise HTTPException(status_code=404, detail="Scan not found")
        return result

    @app.get("/feeds/status")
    async def feeds_status() -> dict[str, object]:
        """Return current threat feed status with provider availability."""
        from config import URLHAUS_API_KEY, VIRUSTOTAL_API_KEY
        from threat_intel import openphish_feed_status

        return {
            "feeds_disabled": False,
            "providers": {
                "urlhaus": "available" if URLHAUS_API_KEY else "misconfigured",
                "virustotal": "available" if VIRUSTOTAL_API_KEY else "misconfigured",
                "openphish": openphish_feed_status(),
                "phishtank": "disabled",
            },
            "last_refresh": None,
        }

    @app.post("/feeds/refresh")
    async def feeds_refresh() -> dict[str, object]:
        """Attempt threat feed refresh.

        Returns status per provider. Does not expose API keys or raw API responses.
        """
        from config import URLHAUS_API_KEY, VIRUSTOTAL_API_KEY
        from threat_intel import enrich_with_threat_intel  # noqa: F401  (kept for provider imports)

        # Perform lightweight status checks without full enrichment
        status: dict[str, str] = {}

        # URLhaus check
        if URLHAUS_API_KEY:
            try:
                from threat_intel import urlhaus_check  # noqa: F401
                # We can't easily call urlhaus_check here without URLs,
                # but we can note the key is configured
                status["urlhaus"] = "key_configured"
            except Exception:
                status["urlhaus"] = "error"
        else:
            status["urlhaus"] = "no_key"

        # VirusTotal check
        if VIRUSTOTAL_API_KEY:
            status["virustotal"] = "key_configured"
        else:
            status["virustotal"] = "no_key"

        # OpenPhish: real public feed refresh (cached server-side).
        try:
            from threat_intel import refresh_openphish_feed

            status["openphish"] = "refreshed" if refresh_openphish_feed() else "error"
        except Exception:
            status["openphish"] = "error"
        # PhishTank needs an API key + bulk download; still stubbed.
        status["phishtank"] = "stubbed"

        return {"status": "refreshed", "details": status}

    @app.get("/campaigns")
    async def list_campaigns() -> list[dict[str, object]]:
        """List campaign clusters built by campaign_intel (similarity-grouped)."""
        init_campaigns()
        return [c.to_dict() for c in get_all_campaigns()]

    @app.get("/campaigns/{campaign_id}")
    async def campaign_detail(campaign_id: str) -> dict[str, object]:
        from campaign_intel import get_campaign_by_id

        init_campaigns()
        record = get_campaign_by_id(campaign_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Campaign not found")
        return record.to_dict()

    @app.post("/report")
    async def report(payload: ReportRequest) -> dict[str, str]:
        store_report(payload)
        return {"status": "ok"}

    @app.post("/explain", response_model=ExplainResponse)
    async def explain(payload: ExplainRequest) -> ExplainResponse:
        explanation = await openai_explain(payload)
        return ExplainResponse(explanation=explanation)

    @app.get("/metrics")
    async def metrics() -> dict[str, object]:
        base = load_metrics()
        init_campaigns()
        base["campaign_metrics"] = campaign_metrics()
        base["total_campaigns"] = len(get_all_campaigns())
        return base

    @app.get("/export/{scan_id}")
    async def export_scan(scan_id: str, format: str = Query(default="json", pattern="^(json|csv)$")):
        """Export a single scan result as JSON or CSV."""
        if not DATABASE_AVAILABLE:
            raise HTTPException(status_code=404, detail="Scan history unavailable")
        result = load_scan_detail(scan_id)
        if not result:
            raise HTTPException(status_code=404, detail="Scan not found")

        if format == "csv":
            return _export_as_csv(result)
        return result.model_dump()

    @app.get("/export")
    async def export_all(format: str = Query(default="json", pattern="^(json|csv)$")):
        """Export all scans as JSON array or CSV."""
        if not DATABASE_AVAILABLE:
            raise HTTPException(status_code=404, detail="Scan history unavailable")
        results = load_history(limit=500, offset=0)

        if format == "csv":
            return _export_list_as_csv(results)
        return [r.model_dump() for r in results]

    @app.get("/webhooks/whatsapp")
    async def whatsapp_verify(
        hub_mode: str | None = Query(default=None, alias="hub.mode"),
        hub_verify_token: str | None = Query(default=None, alias="hub.verify_token"),
        hub_challenge: str | None = Query(default=None, alias="hub.challenge"),
    ):
        """Meta WhatsApp Cloud API webhook verification handshake."""
        if not WHATSAPP_VERIFY_TOKEN:
            raise HTTPException(status_code=503, detail="WhatsApp webhook is not configured")
        if hub_mode == "subscribe" and hub_verify_token == WHATSAPP_VERIFY_TOKEN and hub_challenge is not None:
            return PlainTextResponse(content=hub_challenge)
        raise HTTPException(status_code=403, detail="Verification token mismatch")

    @app.post("/webhooks/whatsapp")
    async def whatsapp_incoming(request: Request, background_tasks: BackgroundTasks) -> dict[str, object]:
        """Receive forwarded messages from WhatsApp, inspect them (incl. images), and reply."""
        if not is_whatsapp_configured():
            raise HTTPException(status_code=503, detail="WhatsApp webhook is not configured")
        raw_body = await request.body()
        signature = request.headers.get("X-Hub-Signature-256")
        if not verify_webhook_signature(raw_body, signature):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")
        try:
            payload = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from None

        incoming = extract_incoming_messages(payload)
        processed = 0
        for msg in incoming[:10]:
            reply = await process_whatsapp_message(msg, background_tasks)
            await send_whatsapp_text(msg["from"], reply)
            processed += 1
        return {"status": "ok", "processed": processed}


def _csv_safe(value: object) -> str:
    """Neutralise spreadsheet formula injection in exported cells.

    A cell beginning with =, +, -, @ (or after leading whitespace) is
    executed as a formula by Excel/Sheets; scan inputs are attacker
    controlled, so prefix such values with a single quote.
    """
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t")
    if stripped[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _csv_row(writer: csv.writer, values: list[object]) -> None:
    writer.writerow([_csv_safe(v) for v in values])


def _export_as_csv(result: AnalyzeResponse) -> StreamingResponse:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "created_at", "input", "scam_probability", "risk_score", "risk_level",
        "archetype", "attack_stage", "next_move", "intervention", "reasons",
    ])
    _csv_row(writer, [
        result.id,
        result.created_at,
        result.input,
        result.scam_probability,
        result.risk_score,
        result.risk_level,
        result.threat_casefile.archetype,
        result.threat_casefile.attack_stage,
        result.threat_casefile.next_move_prediction,
        result.impact_forecast.intervention_message,
        "; ".join(result.reasons),
    ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=scan-{result.id}.csv"},
    )


def _export_list_as_csv(results: list[AnalyzeResponse]) -> StreamingResponse:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "created_at", "input", "scam_probability", "risk_score", "risk_level",
        "archetype", "attack_stage", "next_move", "intervention", "reasons",
    ])
    for r in results:
        _csv_row(writer, [
            r.id,
            r.created_at,
            r.input,
            r.scam_probability,
            r.risk_score,
            r.risk_level,
            r.threat_casefile.archetype,
            r.threat_casefile.attack_stage,
            r.threat_casefile.next_move_prediction,
            r.impact_forecast.intervention_message,
            "; ".join(r.reasons),
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield-scans.csv"},
    )
