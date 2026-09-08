"""FastAPI route handlers with export, pagination, and improved error handling."""

from __future__ import annotations

import csv
import io
import logging

from fastapi import BackgroundTasks, HTTPException, Query
from fastapi.responses import StreamingResponse

from ai import openai_explain
from db import (
    DATABASE_AVAILABLE,
    load_history,
    load_metrics,
    load_scan_detail,
    store_report,
)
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
        return {"feeds_disabled": True}

    @app.post("/feeds/refresh")
    async def feeds_refresh() -> dict[str, str]:
        return {"status": "disabled"}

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
        return load_metrics()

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


def _export_as_csv(result: AnalyzeResponse) -> StreamingResponse:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "created_at", "input", "scam_probability", "risk_score", "risk_level",
        "archetype", "attack_stage", "next_move", "intervention", "reasons",
    ])
    writer.writerow([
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
        writer.writerow([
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
