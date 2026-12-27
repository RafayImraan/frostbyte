"""Database connection management — PostgreSQL primary, SQLite fallback.

When DATABASE_URL is set, all persistence goes to PostgreSQL (Survival across
Vercel serverless cold starts, multi-tenant ready, production-grade).
Otherwise falls back to local SQLite for development.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime

from config import DATA_DIR, DATABASE_PATH

logger = logging.getLogger("cybershield")

DATABASE_AVAILABLE = True

_POSTGRES_POOL = None
_POSTGRES_LOCK = threading.Lock()
_USE_POSTGRES = bool(os.getenv("DATABASE_URL"))


# ---------------------------------------------------------------------------
# SQLite (development fallback) — kept from original, unchanged interface.
# ---------------------------------------------------------------------------

_shared_conn: sqlite3.Connection | None = None
_shared_conn_stat: tuple[int, int] | None = None
_conn_lock = threading.RLock()
_conn_local = threading.local()


@contextmanager
def _sqlite_connection() -> Generator[sqlite3.Connection, None, None]:
    global _shared_conn, _shared_conn_stat
    _conn_lock.acquire()
    depth = getattr(_conn_local, "depth", 0)
    try:
        if _shared_conn is not None:
            try:
                st = os.stat(DATABASE_PATH)
                if (st.st_dev, st.st_ino) != _shared_conn_stat:
                    _shared_conn.close()
                    _shared_conn = None
            except FileNotFoundError:
                _shared_conn.close()
                _shared_conn = None
        if _shared_conn is None:
            DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
            _shared_conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
            _shared_conn.execute("PRAGMA journal_mode=WAL")
            _shared_conn.execute("PRAGMA synchronous=NORMAL")
            st = os.stat(DATABASE_PATH)
            _shared_conn_stat = (st.st_dev, st.st_ino)
        _conn_local.depth = depth + 1
        try:
            yield _shared_conn
            if depth == 0:
                _shared_conn.commit()
        except Exception:
            if depth == 0:
                _shared_conn.rollback()
            raise
        finally:
            _conn_local.depth = depth
    finally:
        _conn_lock.release()


def _sqlite_init() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _sqlite_connection() as conn:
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
                created_at TEXT,
                analysis_mode TEXT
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
            "analysis_mode": "TEXT",
        }
        allowed_columns = set(SCHEMA_MIGRATIONS.keys())
        allowed_types = {"TEXT", "INTEGER", "REAL", "BLOB"}
        for column, col_type in SCHEMA_MIGRATIONS.items():
            if column not in existing:
                if column not in allowed_columns or col_type not in allowed_types:
                    continue
                cursor.execute(f"ALTER TABLE scans ADD COLUMN {column} {col_type}")


def _sqlite_store(payload) -> None:
    with _sqlite_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO scans (id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                json.dumps([f.model_dump() for f in payload.url_findings]),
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
                payload.analysis_mode,
            ),
        )


def _sqlite_update(scan_id: str, payload) -> None:
    with _sqlite_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE scans
            SET scam_probability = ?, risk_score = ?, risk_level = ?, categories = ?, reasons = ?, patterns = ?, url_findings = ?, threat_intel_status = ?, scan_status = ?, ai_provider = ?, ai_model = ?, highlights = ?, confidence = ?, behavior_signals = ?, threat_casefile = ?, manipulation_map = ?, impact_forecast = ?, created_at = ?, analysis_mode = ?
            WHERE id = ?
            """,
            (
                payload.scam_probability,
                payload.risk_score,
                payload.risk_level,
                json.dumps(payload.categories),
                json.dumps(payload.reasons),
                json.dumps(payload.patterns),
                json.dumps([f.model_dump() for f in payload.url_findings]),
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
                payload.analysis_mode,
                scan_id,
            ),
        )


def _sqlite_store_report(payload) -> None:
    with _sqlite_connection() as conn:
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
                datetime.now(UTC).isoformat(),
            ),
        )


def _sqlite_load_history(limit: int = 50, offset: int = 0):
    with _sqlite_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return cursor.fetchall()


def _sqlite_load_scan(scan_id: str):
    with _sqlite_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode FROM scans WHERE id = ?",
            (scan_id,),
        )
        return cursor.fetchone()


def _sqlite_load_metrics() -> dict:
    with _sqlite_connection() as conn:
        cursor = conn.cursor()
        week_ago = datetime.now(UTC).timestamp() - 7 * 24 * 60 * 60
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
    return {
        "blocked_week": blocked_week,
        "total_risk_saved": int(total_risk_saved),
        "top_reports": top_reports,
    }


# ---------------------------------------------------------------------------
# PostgreSQL (production) — async-capable via psycopg2 sync pool.
# ---------------------------------------------------------------------------

def _pg_pool():
    global _POSTGRES_POOL
    if _POSTGRES_POOL is not None:
        return _POSTGRES_POOL
    with _POSTGRES_LOCK:
        if _POSTGRES_POOL is None:
            from psycopg2 import pool
            _POSTGRES_POOL = pool.ThreadedConnectionPool(
                minconn=1,
                maxconn=10,
                dsn=os.getenv("DATABASE_URL"),
            )
    return _POSTGRES_POOL


@contextmanager
def _pg_connection() -> Generator:
    pool = _pg_pool()
    conn = pool.getconn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        pool.putconn(conn)


def _pg_init() -> None:
    with _pg_connection() as conn:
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
                created_at TEXT,
                analysis_mode TEXT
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
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS campaigns (
                campaign_id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                scan_count INTEGER NOT NULL DEFAULT 1,
                shared_indicators TEXT NOT NULL DEFAULT '[]',
                common_tactics TEXT NOT NULL DEFAULT '[]',
                similarity_evidence TEXT NOT NULL DEFAULT '[]',
                confidence REAL NOT NULL DEFAULT 0.5,
                associated_threats TEXT NOT NULL DEFAULT '[]',
                seed_text TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans (risk_level)"
        )
        conn.commit()


def _pg_store(payload) -> None:
    with _pg_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO scans (id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                json.dumps([f.model_dump() for f in payload.url_findings]),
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
                payload.analysis_mode,
            ),
        )


def _pg_update(scan_id: str, payload) -> None:
    with _pg_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE scans
            SET scam_probability = %s, risk_score = %s, risk_level = %s, categories = %s, reasons = %s, patterns = %s, url_findings = %s, threat_intel_status = %s, scan_status = %s, ai_provider = %s, ai_model = %s, highlights = %s, confidence = %s, behavior_signals = %s, threat_casefile = %s, manipulation_map = %s, impact_forecast = %s, created_at = %s, analysis_mode = %s
            WHERE id = %s
            """,
            (
                payload.scam_probability,
                payload.risk_score,
                payload.risk_level,
                json.dumps(payload.categories),
                json.dumps(payload.reasons),
                json.dumps(payload.patterns),
                json.dumps([f.model_dump() for f in payload.url_findings]),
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
                payload.analysis_mode,
                scan_id,
            ),
        )


def _pg_store_report(payload) -> None:
    with _pg_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO reports (id, url, source, notes, created_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                str(uuid.uuid4()),
                payload.url,
                payload.source or "web",
                payload.notes or "",
                datetime.now(UTC).isoformat(),
            ),
        )


def _pg_load_history(limit: int = 50, offset: int = 0):
    with _pg_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode FROM scans ORDER BY created_at DESC LIMIT %s OFFSET %s",
            (limit, offset),
        )
        return cursor.fetchall()


def _pg_load_scan(scan_id: str):
    with _pg_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, input, scam_probability, risk_score, risk_level, categories, reasons, patterns, url_findings, threat_intel_status, scan_status, ai_provider, ai_model, highlights, confidence, behavior_signals, threat_casefile, manipulation_map, impact_forecast, created_at, analysis_mode FROM scans WHERE id = %s",
            (scan_id,),
        )
        return cursor.fetchone()


def _pg_load_metrics() -> dict:
    with _pg_connection() as conn:
        cursor = conn.cursor()
        week_ago = datetime.now(UTC).timestamp() - 7 * 24 * 60 * 60
        cursor.execute(
            "SELECT COUNT(*) FROM scans WHERE risk_level = 'High' AND EXTRACT(EPOCH FROM created_at::timestamptz) >= %s",
            (week_ago,),
        )
        blocked_week = cursor.fetchone()[0]
        cursor.execute("SELECT SUM(risk_score) FROM scans WHERE risk_level = 'High'")
        total_risk_saved = cursor.fetchone()[0] or 0
        cursor.execute(
            "SELECT url, COUNT(*) AS c FROM reports GROUP BY url ORDER BY c DESC LIMIT 5"
        )
        top_reports = [{"url": row[0], "count": row[1]} for row in cursor.fetchall()]
    return {
        "blocked_week": blocked_week,
        "total_risk_saved": int(total_risk_saved),
        "top_reports": top_reports,
    }


# ---------------------------------------------------------------------------
# Unified interface (same signatures as original db.py).
# ---------------------------------------------------------------------------

def init_db() -> None:
    global DATABASE_AVAILABLE
    try:
        if _USE_POSTGRES:
            _pg_init()
        else:
            _sqlite_init()
        DATABASE_AVAILABLE = True
        backend = "postgres" if _USE_POSTGRES else "sqlite"
        logger.info("Database initialized (%s)", backend)
    except Exception:
        DATABASE_AVAILABLE = False
        logger.exception("Database initialization failed")


def get_db_connection():
    """Return a context manager (Postgres or SQLite) — same interface as before."""
    if _USE_POSTGRES:
        return _pg_connection()
    return _sqlite_connection()


def store_scan(payload) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        if _USE_POSTGRES:
            _pg_store(payload)
        else:
            _sqlite_store(payload)
    except Exception:
        logger.exception("Failed to store scan")


def update_scan(scan_id: str, payload) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        if _USE_POSTGRES:
            _pg_update(scan_id, payload)
        else:
            _sqlite_update(scan_id, payload)
    except Exception:
        logger.exception("Failed to update scan %s", scan_id)


def store_report(payload) -> None:
    if not DATABASE_AVAILABLE:
        return
    try:
        if _USE_POSTGRES:
            _pg_store_report(payload)
        else:
            _sqlite_store_report(payload)
    except Exception:
        logger.exception("Failed to store report")


def load_history(limit: int = 50, offset: int = 0):
    if not DATABASE_AVAILABLE:
        return []
    try:
        if _USE_POSTGRES:
            rows = _pg_load_history(limit, offset)
        else:
            rows = _sqlite_load_history(limit, offset)
    except Exception:
        logger.exception("Failed to load history")
        return []

    responses = []
    from models import UrlFinding
    from scoring import (
        base_threat_status,
        build_threat_casefile,
        default_impact_forecast,
        default_manipulation_map,
    )

    def _loads(value, default):
        if value is None:
            return default
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default

    for row in rows:
        try:
            categories = _loads(row[5], {})
            if not isinstance(categories, dict):
                categories = {}
            url_findings = []
            raw_findings = _loads(row[8], [])
            if isinstance(raw_findings, list):
                for finding in raw_findings:
                    if isinstance(finding, dict):
                        try:
                            url_findings.append(UrlFinding(**finding))
                        except Exception:
                            continue
            confidence = _loads(row[14], {})
            if not isinstance(confidence, dict):
                confidence = {}
            confidence = {"low": 0.0, "mid": 0.0, "high": 0.0, "confidence": 0.0, **confidence}
            behavior_signals = _loads(row[15], {})
            if not isinstance(behavior_signals, dict):
                behavior_signals = {}
            threat_status = _loads(row[9], None)
            if not isinstance(threat_status, dict) or not threat_status:
                threat_status = base_threat_status([])

            try:
                from models import ImpactForecast, ManipulationVector, ThreatCasefile
                threat_casefile = ThreatCasefile(**_loads(row[16], {}))
            except Exception:
                threat_casefile = build_threat_casefile("", [], [], {}, [], [])
            try:
                manipulation_map = ManipulationVector(**_loads(row[17], {}))
            except Exception:
                manipulation_map = default_manipulation_map()
            try:
                impact_forecast = ImpactForecast(**_loads(row[18], {}))
            except Exception:
                impact_forecast = default_impact_forecast()

            reasons = _loads(row[6], [])
            patterns = _loads(row[7], [])
            highlights = _loads(row[13], [])
            from models import AnalyzeResponse
            responses.append(AnalyzeResponse(
                id=row[0] or "",
                input=row[1] or "",
                scam_probability=row[2] or 0,
                risk_score=row[3] or 0,
                risk_level=row[4] or "Low",
                categories=categories,
                reasons=reasons if isinstance(reasons, list) else [],
                patterns=patterns if isinstance(patterns, list) else [],
                url_findings=url_findings,
                threat_intel_status=threat_status,
                scan_status=row[10] or "complete",
                ai_provider=row[11] or "heuristic-intelligence",
                ai_model=row[12] or "behavioral-risk-engine",
                analysis_mode=row[20] or "heuristic-fallback",
                highlights=highlights if isinstance(highlights, list) else [],
                confidence=confidence,
                behavior_signals=behavior_signals,
                threat_casefile=threat_casefile,
                manipulation_map=manipulation_map,
                impact_forecast=impact_forecast,
                created_at=row[19] or "",
            ))
        except Exception:
            logger.warning("Skipping corrupt scan row %s", row[0] if row else "?")
    return responses


def load_scan_detail(scan_id: str):
    if not DATABASE_AVAILABLE:
        return None
    try:
        if _USE_POSTGRES:
            row = _pg_load_scan(scan_id)
        else:
            row = _sqlite_load_scan(scan_id)
    except Exception:
        logger.exception("Failed to load scan %s", scan_id)
        return None
    if not row:
        return None

    from models import (
        AnalyzeResponse,
        ImpactForecast,
        ManipulationVector,
        ThreatCasefile,
        UrlFinding,
    )
    from scoring import (
        base_threat_status,
        build_threat_casefile,
        default_impact_forecast,
        default_manipulation_map,
    )

    def _loads(value, default):
        if value is None:
            return default
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default

    categories = _loads(row[5], {})
    if not isinstance(categories, dict):
        categories = {}
    url_findings = []
    raw_findings = _loads(row[8], [])
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if isinstance(finding, dict):
                try:
                    url_findings.append(UrlFinding(**finding))
                except Exception:
                    continue
    confidence = _loads(row[14], {})
    if not isinstance(confidence, dict):
        confidence = {}
    confidence = {"low": 0.0, "mid": 0.0, "high": 0.0, "confidence": 0.0, **confidence}
    behavior_signals = _loads(row[15], {})
    if not isinstance(behavior_signals, dict):
        behavior_signals = {}
    threat_status = _loads(row[9], None)
    if not isinstance(threat_status, dict) or not threat_status:
        threat_status = base_threat_status([])

    try:
        threat_casefile = ThreatCasefile(**_loads(row[16], {}))
    except Exception:
        threat_casefile = build_threat_casefile("", [], [], {}, [], [])
    try:
        manipulation_map = ManipulationVector(**_loads(row[17], {}))
    except Exception:
        manipulation_map = default_manipulation_map()
    try:
        impact_forecast = ImpactForecast(**_loads(row[18], {}))
    except Exception:
        impact_forecast = default_impact_forecast()

    reasons = _loads(row[6], [])
    patterns = _loads(row[7], [])
    highlights = _loads(row[13], [])
    return AnalyzeResponse(
        id=row[0] or "",
        input=row[1] or "",
        scam_probability=row[2] or 0,
        risk_score=row[3] or 0,
        risk_level=row[4] or "Low",
        categories=categories,
        reasons=reasons if isinstance(reasons, list) else [],
        patterns=patterns if isinstance(patterns, list) else [],
        url_findings=url_findings,
        threat_intel_status=threat_status,
        scan_status=row[10] or "complete",
        ai_provider=row[11] or "heuristic-intelligence",
        ai_model=row[12] or "behavioral-risk-engine",
        analysis_mode=row[20] or "heuristic-fallback",
        highlights=highlights if isinstance(highlights, list) else [],
        confidence=confidence,
        behavior_signals=behavior_signals,
        threat_casefile=threat_casefile,
        manipulation_map=manipulation_map,
        impact_forecast=impact_forecast,
        created_at=row[19] or "",
    )


def load_metrics() -> dict:
    if not DATABASE_AVAILABLE:
        return {"blocked_week": 0, "total_risk_saved": 0, "top_reports": []}
    try:
        if _USE_POSTGRES:
            return _pg_load_metrics()
        return _sqlite_load_metrics()
    except Exception:
        logger.exception("Failed to load metrics")
        return {"blocked_week": 0, "total_risk_saved": 0, "top_reports": []}
