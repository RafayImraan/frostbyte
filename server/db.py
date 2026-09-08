"""Database connection management with proper context managers."""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone

from config import DATA_DIR, DATABASE_PATH
from models import (
    AnalyzeResponse,
    ImpactForecast,
    ManipulationVector,
    ReportRequest,
    ThreatCasefile,
    UrlFinding,
)

logger = logging.getLogger("cybershield")

DATABASE_AVAILABLE = True


@contextmanager
def get_db_connection() -> Generator[sqlite3.Connection, None, None]:
    conn = sqlite3.connect(DATABASE_PATH)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    global DATABASE_AVAILABLE
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    input TEXT,
                    scam_probability INTEGER,
                    risk_score INTEGER,
                    risk_level TEXT,
                    categories TEXT,
                    reasons TEXT,
                    patterns TEXT,
                    url_findings TEXT,
                    threat_intel_status TEXT,
                    scan_status TEXT,
                    ai_provider TEXT,
                    ai_model TEXT,
                    highlights TEXT,
                    confidence TEXT,
                    behavior_signals TEXT,
                    threat_casefile TEXT,
                    manipulation_map TEXT,
                    impact_forecast TEXT,
                    created_at TEXT
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    url TEXT,
                    source TEXT,
                    notes TEXT,
                    created_at TEXT
                )
                """
            )
            existing = {row[1] for row in cursor.execute("PRAGMA table_info(scans)").fetchall()}
            SCHEMA_MIGRATIONS = {
                "threat_intel_status": "TEXT",
                "scan_status": "TEXT",
                "ai_provider": "TEXT",
                "ai_model": "TEXT",
                "highlights": "TEXT",
                "confidence": "TEXT",
                "behavior_signals": "TEXT",
                "threat_casefile": "TEXT",
                "manipulation_map": "TEXT",
                "impact_forecast": "TEXT",
            }
            allowed_columns = {"threat_intel_status", "scan_status", "ai_provider", "ai_model", "highlights", "confidence", "behavior_signals", "threat_casefile", "manipulation_map", "impact_forecast"}
            allowed_types = {"TEXT", "INTEGER", "REAL", "BLOB"}
            for column, col_type in SCHEMA_MIGRATIONS.items():
                if column not in existing:
                    if column not in allowed_columns or col_type not in allowed_types:
                        logger.warning("Skipping unsafe schema migration: %s %s", column, col_type)
                        continue
                    cursor.execute(f"ALTER TABLE scans ADD COLUMN {column} {col_type}")
        DATABASE_AVAILABLE = True
        logger.info("Database initialized at %s", DATABASE_PATH)
    except Exception:
        DATABASE_AVAILABLE = False
        logger.exception("Database initialization failed; running without persistent history")


def store_scan(payload: AnalyzeResponse) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO scans (id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.id,
                    payload.input,
                    payload.scam_probability,
                    payload.risk_score,
                    payload.risk_level,
                    json.dumps(payload.categories),
                    json.dumps(payload.reasons),
                    json.dumps(payload.patterns),
                    json.dumps([finding.model_dump() for finding in payload.url_findings]),
                    json.dumps(payload.threat_intel_status),
                    payload.scan_status,
                    payload.ai_provider,
                    payload.ai_model,
                    json.dumps(payload.highlights),
                    json.dumps(payload.confidence),
                    json.dumps(payload.behavior_signals),
                    json.dumps(payload.threat_casefile.model_dump()),
                    json.dumps(payload.manipulation_map.model_dump()),
                    json.dumps(payload.impact_forecast.model_dump()),
                    payload.created_at,
                ),
            )
    except Exception:
        logger.exception("Failed to store scan")


def update_scan(scan_id: str, payload: AnalyzeResponse) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE scans
                SET scam_probability = ?, risk_score = ?, risk_level = ?, categories = ?, reasons = ?, patterns = ?, url_findings = ?, threat_intel_status = ?, scan_status = ?, ai_provider = ?, ai_model = ?, highlights = ?, confidence = ?, behavior_signals = ?, threat_casefile = ?, manipulation_map = ?, impact_forecast = ?, created_at = ?
                WHERE id = ?
                """,
                (
                    payload.scam_probability,
                    payload.risk_score,
                    payload.risk_level,
                    json.dumps(payload.categories),
                    json.dumps(payload.reasons),
                    json.dumps(payload.patterns),
                    json.dumps([finding.model_dump() for finding in payload.url_findings]),
                    json.dumps(payload.threat_intel_status),
                    payload.scan_status,
                    payload.ai_provider,
                    payload.ai_model,
                    json.dumps(payload.highlights),
                    json.dumps(payload.confidence),
                    json.dumps(payload.behavior_signals),
                    json.dumps(payload.threat_casefile.model_dump()),
                    json.dumps(payload.manipulation_map.model_dump()),
                    json.dumps(payload.impact_forecast.model_dump()),
                    payload.created_at,
                    scan_id,
                ),
            )
    except Exception:
        logger.exception("Failed to update scan %s", scan_id)


def store_report(payload: ReportRequest) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO reports (id, url, source, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    payload.url,
                    payload.source or "web",
                    payload.notes or "",
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
    except Exception:
        logger.exception("Failed to store report")


def load_history(limit: int = 50, offset: int = 0) -> list[AnalyzeResponse]:
    if not DATABASE_AVAILABLE:
        return []
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            )
            rows = cursor.fetchall()
    except Exception:
        logger.exception("Failed to load history")
        return []

    return [_row_to_response(row) for row in rows]


def load_scan_detail(scan_id: str) -> AnalyzeResponse | None:
    if not DATABASE_AVAILABLE:
        return None
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at FROM scans WHERE id = ?",
                (scan_id,),
            )
            row = cursor.fetchone()
    except Exception:
        logger.exception("Failed to load scan %s", scan_id)
        return None
    if not row:
        return None
    return _row_to_response(row)


def load_metrics() -> dict:
    if not DATABASE_AVAILABLE:
        return {"blocked_week": 0, "total_risk_saved": 0, "top_reports": []}
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            week_ago = datetime.now(timezone.utc).timestamp() - 7 * 24 * 60 * 60
            cursor.execute(
                "SELECT COUNT(*) FROM scans WHERE risk_level = 'High' AND strftime('%s', created_at) >= ?",
                (int(week_ago),),
            )
            blocked_week = cursor.fetchone()[0]
            cursor.execute("SELECT SUM(risk_score) FROM scans WHERE risk_level = 'High'")
            total_risk_saved = cursor.fetchone()[0] or 0
            cursor.execute(
                "SELECT url, COUNT(*) AS c FROM reports GROUP BY url ORDER BY c DESC LIMIT 5"
            )
            top_reports = [{"url": row[0], "count": row[1]} for row in cursor.fetchall()]
    except Exception:
        logger.exception("Failed to load metrics")
        return {"blocked_week": 0, "total_risk_saved": 0, "top_reports": []}

    return {
        "blocked_week": blocked_week,
        "total_risk_saved": int(total_risk_saved),
        "top_reports": top_reports,
    }


def _row_to_response(row: tuple) -> AnalyzeResponse:
    from scoring import (
        base_threat_status,
        build_threat_casefile,
        default_impact_forecast,
        default_manipulation_map,
    )
    return AnalyzeResponse(
        id=row[0],
        input=row[1],
        scam_probability=row[2],
        risk_score=row[3],
        risk_level=row[4],
        categories=json.loads(row[5]),
        reasons=json.loads(row[6]),
        patterns=json.loads(row[7]),
        url_findings=[UrlFinding(**finding) for finding in json.loads(row[8])],
        threat_intel_status=json.loads(row[9]) if row[9] else base_threat_status([]),
        scan_status=row[10] or "complete",
        ai_provider=row[11] or "heuristic-intelligence",
        ai_model=row[12] or "behavioral-risk-engine",
        highlights=json.loads(row[13]) if row[13] else [],
        confidence=json.loads(row[14]) if row[14] else {"low": 0.0, "mid": 0.0, "high": 0.0, "confidence": 0.0},
        behavior_signals=json.loads(row[15]) if row[15] else {},
        threat_casefile=ThreatCasefile(**json.loads(row[16])) if row[16] else build_threat_casefile("", [], [], {}, [], []),
        manipulation_map=ManipulationVector(**json.loads(row[17])) if row[17] else default_manipulation_map(),
        impact_forecast=ImpactForecast(**json.loads(row[18])) if row[18] else default_impact_forecast(),
        created_at=row[19],
    )
