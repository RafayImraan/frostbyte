"""Real scam campaign intelligence - clustering and persistence."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from collections import defaultdict
from datetime import UTC, datetime

from config import DATABASE_PATH
from db import DATABASE_AVAILABLE, get_db_connection

logger = logging.getLogger("cybershield.campaign")

_campaigns: dict | None = None  # in-memory campaign index
# campaign_id -> (feature_keys, domains, seed_text_lower), built lazily once
# per process so add_scan_to_campaign no longer re-extracts features for every
# stored campaign on every scan (was O(campaigns x text) per scan).
_campaign_index: dict[str, tuple[frozenset, frozenset, str]] | None = None

# ──────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────

def _campaign_id_from_text(normalized: str) -> str:
    """Generate a deterministic campaign ID from normalized text."""
    h = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return f"camp-{h[:12]}"


def _extract_campaign_features(normalized: str) -> dict:
    """Token uni/bi/trigram feature counts from normalized text."""
    tokens = re.findall(r"[^\W_]+", normalized.lower())
    features: dict[str, int] = defaultdict(int)
    for tok in tokens:
        features[tok] += 1
    for n in (2, 3):
        for i in range(len(tokens) - n + 1):
            features[" ".join(tokens[i:i + n])] += 1
    return dict(features)


def _compute_similarity(features_a: dict, features_b: dict) -> float:
    """Jaccard similarity over feature keys (words + short phrases).

    Returns a value in [0, 1]: 1.0 = identical feature sets. This compares
    two *different* texts — never a text against itself.
    """
    if not features_a or not features_b:
        return 0.0
    keys_a, keys_b = set(features_a), set(features_b)
    union = keys_a | keys_b
    if not union:
        return 0.0
    return len(keys_a & keys_b) / len(union)


def _extract_domains(normalized: str) -> set[str]:
    """Extract hostnames from URLs / bare domains for domain-overlap boosts."""
    domains = set(re.findall(r"https?://([^/\s]+)", normalized))
    domains |= set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:xyz|top|click|live|icu|com|net|org|io|info|site|online)\b", normalized))
    return {d.split("@")[-1].split(":")[0] for d in domains if d}


_SEED_PAYLOAD_MARKER = "__cs_features_v1__"


def _hash_token(value: str) -> str:
    """Short stable hash of a feature/domain token (seed privacy)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _hashed_seed_payload(features: dict, domains: set[str]) -> str:
    """Persisted seed that supports similarity without storing raw text.

    Jaccard over hashed feature keys is equivalent to Jaccard over the
    raw keys, so no-consent scans still cluster across restarts while
    their text never touches the campaigns table.
    """
    return json.dumps(
        {
            _SEED_PAYLOAD_MARKER: sorted(_hash_token(f) for f in features),
            "domains": sorted(_hash_token(d) for d in domains),
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _campaign_index_entry(seed_text: str) -> tuple[frozenset, frozenset, str] | None:
    if not seed_text:
        return None
    if seed_text.startswith("{"):
        try:
            payload = json.loads(seed_text)
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, dict) and _SEED_PAYLOAD_MARKER in payload:
            feats = payload.get(_SEED_PAYLOAD_MARKER) or []
            doms = payload.get("domains") or []
            return (frozenset(feats), frozenset(doms), "")
    lowered = seed_text.lower()
    return (
        frozenset(_hash_token(f) for f in _extract_campaign_features(lowered)),
        frozenset(_hash_token(d) for d in _extract_domains(lowered)),
        lowered,
    )


CAMPAIGN_SIMILARITY_THRESHOLD = 0.35


# ──────────────────────────────────────────────────────────
# Campaign data
# ──────────────────────────────────────────────────────────

class CampaignRecord:
    """Persistent campaign record stored in SQLite."""

    def __init__(
        self,
        campaign_id: str,
        category: str,
        first_seen: str,
        last_seen: str,
        scan_count: int = 1,
        shared_indicators: list | None = None,
        common_tactics: list | None = None,
        similarity_evidence: list | None = None,
        confidence: float = 0.5,
        associated_threats: list | None = None,
    ):
        self.campaign_id = campaign_id
        self.category = category
        self.first_seen = first_seen
        self.last_seen = last_seen
        self.scan_count = scan_count
        self.shared_indicators = shared_indicators or []
        self.common_tactics = common_tactics or []
        self.similarity_evidence = similarity_evidence or []
        self.confidence = confidence
        self.associated_threats = associated_threats or []

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.campaign_id,
            "category": self.category,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "scan_count": self.scan_count,
            "shared_indicators": self.shared_indicators,
            "common_tactics": self.common_tactics,
            "similarity_evidence": self.similarity_evidence,
            "confidence": self.confidence,
            "associated_threats": self.associated_threats,
        }

    @classmethod
    def from_dict(cls, d: dict) -> CampaignRecord:
        return cls(
            campaign_id=d["campaign_id"],
            category=d["category"],
            first_seen=d["first_seen"],
            last_seen=d["last_seen"],
            scan_count=d.get("scan_count", 1),
            shared_indicators=d.get("shared_indicators", []),
            common_tactics=d.get("common_tactics", []),
            similarity_evidence=d.get("similarity_evidence", []),
            confidence=d.get("confidence", 0.5),
            associated_threats=d.get("associated_threats", []),
        )


# ──────────────────────────────────────────────────────────
# Campaign store (SQLite)
# ──────────────────────────────────────────────────────────

CAMPAIGN_TABLE_SQL = """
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

# ──────────────────────────────────────────────────────────
# Initialization
# ──────────────────────────────────────────────────────────

_campaign_table_stat: tuple[int, int] | None = None


def init_campaigns_table() -> None:
    """Create the campaigns table if needed — once per DB file per process.

    Fast path: a single stat() confirms the DB file identity is unchanged
    since initialization, skipping CREATE/PRAGMA/commit on every scan. If
    the file was deleted/replaced, the identity changes and we re-init.
    """
    global _campaign_table_stat
    if not DATABASE_AVAILABLE:
        return
    try:
        st = os.stat(DATABASE_PATH)
        if _campaign_table_stat == (st.st_dev, st.st_ino):
            return
    except FileNotFoundError:
        pass
    try:
        DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(CAMPAIGN_TABLE_SQL)
            cols = {row[1] for row in cursor.execute("PRAGMA table_info(campaigns)").fetchall()}
            if "seed_text" not in cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN seed_text TEXT NOT NULL DEFAULT ''")
            conn.commit()
        st = os.stat(DATABASE_PATH)
        _campaign_table_stat = (st.st_dev, st.st_ino)
    except Exception:
        logger.warning("Failed to initialize campaigns table")


# ──────────────────────────────────────────────────────────
# Campaign management
# ──────────────────────────────────────────────────────────

def add_scan_to_campaign(
    normalized: str,
    threat_category: str,
    threat_indicators: list | None = None,
    *,
    store_seed_text: bool = True,
) -> CampaignRecord:
    """Assign a scan to the most similar existing campaign, or create one.

    Similarity is Jaccard over word/phrase features against each campaign's
    seed text, with a boost when both texts reference the same domain.
    Matches at/above ``CAMPAIGN_SIMILARITY_THRESHOLD`` join that campaign
    (similarity recorded as evidence — a possible connection, not proof of
    common origin); below threshold a new campaign is created.
    """
    init_campaigns_table()
    normalized = normalized.lower()
    features = _extract_campaign_features(normalized)
    domains = _extract_domains(normalized)
    now = datetime.now(UTC).isoformat()

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            global _campaign_index
            if _campaign_index is None:
                _campaign_index = {}
                for cid, seed_text in conn.execute("SELECT campaign_id, seed_text FROM campaigns").fetchall():
                    entry = _campaign_index_entry(seed_text or "")
                    if entry is not None:
                        _campaign_index[cid] = entry
            feature_keys = frozenset(_hash_token(f) for f in features)
            hashed_domains = {_hash_token(d) for d in domains}
            best_id, best_sim = None, 0.0
            for cid, (seed_keys, seed_domains, seed_lower) in _campaign_index.items():
                if seed_lower == normalized:
                    sim = 1.0
                else:
                    union = feature_keys | seed_keys
                    sim = (len(feature_keys & seed_keys) / len(union)) if union else 0.0
                    if hashed_domains and (hashed_domains & seed_domains):
                        sim = max(sim, 0.7)
                if sim > best_sim:
                    best_id, best_sim = cid, sim
            best_row = None
            if best_id is not None:
                best_row = conn.execute(
                    "SELECT campaign_id, category, first_seen, last_seen, scan_count, "
                    "shared_indicators, common_tactics, similarity_evidence, confidence, "
                    "associated_threats, seed_text FROM campaigns WHERE campaign_id = ?",
                    (best_id,),
                ).fetchone()
                if best_row is None:
                    _campaign_index.pop(best_id, None)
                    best_id = None

            if best_row is not None and best_sim >= CAMPAIGN_SIMILARITY_THRESHOLD:
                existing = CampaignRecord.from_dict({
                    "campaign_id": best_row[0],
                    "category": best_row[1],
                    "first_seen": best_row[2],
                    "last_seen": best_row[3],
                    "scan_count": best_row[4] or 1,
                    "shared_indicators": json.loads(best_row[5] or "[]"),
                    "common_tactics": json.loads(best_row[6] or "[]"),
                    "similarity_evidence": json.loads(best_row[7] or "[]"),
                    "confidence": best_row[8] or 0.5,
                    "associated_threats": json.loads(best_row[9] or "[]"),
                })
                existing.scan_count += 1
                existing.last_seen = now
                existing.shared_indicators = sorted(set(existing.shared_indicators) | set(threat_indicators or []) | set(common_keywords(normalized)))
                existing.common_tactics = sorted(set(existing.common_tactics) | set(common_tactics_from_normalized(normalized)))
                evidence = list(existing.similarity_evidence or [])
                evidence.append({
                    "scan_id": str(hashlib.sha256(normalized.encode()).hexdigest()[:8]),
                    "similarity": round(best_sim, 3),
                    "timestamp": now,
                    "category": threat_category,
                })
                evidence = sorted(evidence, key=lambda x: x["similarity"], reverse=True)[:20]
                existing.similarity_evidence = evidence
                if evidence:
                    avg_sim = sum(e["similarity"] for e in evidence) / len(evidence)
                    existing.confidence = min(1.0, 0.5 + 0.5 * avg_sim)
                cursor.execute(
                    """UPDATE campaigns SET last_seen = ?, scan_count = ?,
                        shared_indicators = ?, common_tactics = ?, similarity_evidence = ?,
                        confidence = ?, associated_threats = ?
                        WHERE campaign_id = ?""",
                    (existing.last_seen, existing.scan_count,
                     json.dumps(existing.shared_indicators), json.dumps(existing.common_tactics),
                     json.dumps(existing.similarity_evidence), existing.confidence,
                     json.dumps(existing.associated_threats), existing.campaign_id),
                )
                conn.commit()
                return existing

            campaign_id = _campaign_id_from_text(normalized)
            new_campaign = CampaignRecord(
                campaign_id=campaign_id,
                category=threat_category,
                first_seen=now,
                last_seen=now,
                scan_count=1,
                shared_indicators=common_keywords(normalized),
                common_tactics=common_tactics_from_normalized(normalized),
                similarity_evidence=[{
                    "scan_id": str(hashlib.sha256(normalized.encode()).hexdigest()[:8]),
                    "similarity": 1.0,
                    "timestamp": now,
                    "category": threat_category,
                }],
                confidence=0.5,
                associated_threats=threat_indicators or [],
            )
            cursor.execute(
                """INSERT INTO campaigns (
                    campaign_id, category, first_seen, last_seen,
                    scan_count, shared_indicators, common_tactics,
                    similarity_evidence, confidence, associated_threats, seed_text, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (new_campaign.campaign_id, new_campaign.category,
                 new_campaign.first_seen, new_campaign.last_seen, new_campaign.scan_count,
                 json.dumps(new_campaign.shared_indicators), json.dumps(new_campaign.common_tactics),
                 json.dumps(new_campaign.similarity_evidence), new_campaign.confidence,
                 json.dumps(new_campaign.associated_threats), normalized if store_seed_text else _hashed_seed_payload(features, domains), now),
            )
            conn.commit()
            if _campaign_index is not None:
                _campaign_index[new_campaign.campaign_id] = (
                    feature_keys, frozenset(hashed_domains), normalized if store_seed_text else "",
                )
            return new_campaign
    except Exception as e:
        logger.warning("Failed to add scan to campaign: %s", e)
        return CampaignRecord(
            campaign_id=_campaign_id_from_text(normalized),
            category=threat_category,
            first_seen=now,
            last_seen=now,
            scan_count=0,
            shared_indicators=common_keywords(normalized),
            common_tactics=common_tactics_from_normalized(normalized),
            similarity_evidence=[],
            confidence=0.0,
            associated_threats=threat_indicators or [],
        )


# ──────────────────────────────────────────────────────────
# Utility functions for campaign features
# ──────────────────────────────────────────────────────────

def common_keywords(normalized: str) -> list[str]:
    """Extract shared keyword indicators from normalized text."""
    keywords: set[str] = set()
    # Urgency
    for w in ["urgent", "immediately", "verify", "account", "suspended", "expire",
              "limited", "expires", "prize", "free", "crypto", "wallet", "bitcoin",
              "airdrop", "seed", "phrase", "payment", "wire", "gift", "card"]:
        if w in normalized:
            keywords.add(w)
    # Brands (subset)
    for brand in ["paypal", "amazon", "netflix", "apple", "microsoft", "coinbase",
                  "binance", "google", "facebook", "meta", "instagram", "whatsapp",
                  "telegram", "twitter", "linkedin"]:
        if brand in normalized:
            keywords.add(brand)
    return sorted(keywords)


def common_tactics_from_normalized(normalized: str) -> list[str]:
    """Extract common tactical patterns from normalized text."""
    tactics: set[str] = set()
    # Urgency tactics
    for w in ["act now", "verify immediately", "limited time", "expires today",
              "last chance", "final warning"]:
        if w in normalized:
            tactics.add(w)
    # Authority tactics
    for w in ["your bank", "government notice", "irs", "security team",
              "support desk", "legal department"]:
        if w in normalized:
            tactics.add(w)
    # Financial tactics
    for w in ["send payment", "wire transfer", "gift card", "bitcoin payment",
              "processing fee", "handling charge", "advance payment"]:
        if w in normalized:
            tactics.add(w)
    # Romance tactics
    for w in ["i love you", "send money", "stranded", "hospital", "medical emergency"]:
        if w in normalized:
            tactics.add(w)
    # Job fraud tactics
    for w in ["job offer", "work from home", "registration fee", "training fee"]:
        if w in normalized:
            tactics.add(w)
    return sorted(tactics)


# ──────────────────────────────────────────────────────────
# Campaign lookup
# ──────────────────────────────────────────────────────────

def get_all_campaigns() -> list[CampaignRecord]:
    """Retrieve all campaign records from the database."""
    init_campaigns_table()
    if not DATABASE_AVAILABLE:
        return []
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT campaign_id, category, first_seen, last_seen, "
                "scan_count, shared_indicators, common_tactics, "
                "similarity_evidence, confidence, associated_threats FROM campaigns"
            )
            rows = cursor.fetchall()
            return [
                CampaignRecord.from_dict(
                    {
                        "campaign_id": row[0],
                        "category": row[1],
                        "first_seen": row[2],
                        "last_seen": row[3],
                        "scan_count": row[4] or 1,
                        "shared_indicators": json.loads(row[5] or "[]"),
                        "common_tactics": json.loads(row[6] or "[]"),
                        "similarity_evidence": json.loads(row[7] or "[]"),
                        "confidence": row[8] or 0.5,
                        "associated_threats": json.loads(row[9] or "[]"),
                    }
                )
                for row in rows
            ]
    except Exception:
        logger.warning("Failed to load campaigns")
        return []


def get_campaign_by_id(campaign_id: str) -> CampaignRecord | None:
    """Retrieve a specific campaign by ID."""
    init_campaigns_table()
    if not DATABASE_AVAILABLE:
        return None
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT campaign_id, category, first_seen, last_seen, "
                "scan_count, shared_indicators, common_tactics, "
                "similarity_evidence, confidence, associated_threats FROM campaigns WHERE campaign_id = ?",
                (campaign_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return CampaignRecord.from_dict(
                {
                    "campaign_id": row[0],
                    "category": row[1],
                    "first_seen": row[2],
                    "last_seen": row[3],
                    "scan_count": row[4] or 1,
                    "shared_indicators": json.loads(row[5] or "[]"),
                    "common_tactics": json.loads(row[6] or "[]"),
                    "similarity_evidence": json.loads(row[7] or "[]"),
                    "confidence": row[8] or 0.5,
                    "associated_threats": json.loads(row[9] or "[]"),
                }
            )
    except Exception:
        logger.warning("Failed to load campaign %s", campaign_id)
        return None


# ──────────────────────────────────────────────────────────
# Metrics from campaigns
# ──────────────────────────────────────────────────────────

def campaign_metrics() -> dict:
    """Compute dashboard metrics from actual campaign records."""
    init_campaigns_table()
    if not DATABASE_AVAILABLE:
        return {
            "total_campaigns": 0,
            "active_campaigns": 0,
            "total_scans_in_campaigns": 0,
            "high_risk_campaigns": 0,
            "top_categories": {},
        }

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT campaign_id, scan_count, category, confidence FROM campaigns")
            rows = cursor.fetchall()

            total_campaigns = len(rows)
            total_scans = sum(row[1] or 1 for row in rows)
            active_campaigns = sum(1 for row in rows if (row[1] or 1) > 1)  # more than 1 scan
            high_risk = sum(1 for row in rows if (row[3] or 0.5) > 0.7)  # row[3]=confidence (4-col SELECT)

            # Top categories
            category_counts: dict[str, int] = defaultdict(int)
            for row in rows:
                cat = row[2] or "unknown"
                category_counts[cat] += 1
            top_categories = dict(sorted(category_counts.items(), key=lambda x: x[1], reverse=True)[:5])

            return {
                "total_campaigns": total_campaigns,
                "active_campaigns": active_campaigns,
                "total_scans_in_campaigns": total_scans,
                "high_risk_campaigns": high_risk,
                "top_categories": top_categories,
            }
    except Exception:
        logger.warning("Failed to compute campaign metrics")
        return {
            "total_campaigns": 0,
            "active_campaigns": 0,
            "total_scans_in_campaigns": 0,
            "high_risk_campaigns": 0,
            "top_categories": {},
        }


# ──────────────────────────────────────────────────────────
# Module initialization
# ──────────────────────────────────────────────────────────

def init_campaigns() -> None:
    """Initialize the campaigns table and in-memory index."""
    init_campaigns_table()
    # Rebuild in-memory index from DB
    global _campaigns, _campaign_index
    _campaign_index = None
    _campaigns = get_all_campaigns()


# Attach to db module namespace so imports work
if DATABASE_AVAILABLE:
    init_campaigns()
