"""Regression tests for the deep bug-audit fixes (2026-12-26).

Each test pins a bug that was confirmed with a failing probe before the
fix: official multi-part-suffix domains flagged as impersonation,
substring phrase collisions ("eth" in "together"), URLhaus first-hit
loss, malformed behaviour-signal crashes, legacy DB rows breaking
/history, consent=false campaign seeds storing raw text, CSV formula
injection, CSRF blocking the extension in dev, XFF rate-limit spoofing,
and NaN model scores crashing the pipeline.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

import campaign_intel
import pipeline
import threat_intel
from campaign_intel import (
    _campaign_id_from_text,
    _compute_similarity,
    _extract_campaign_features,
)
from config import RATE_LIMIT_PER_MINUTE
from db import get_db_connection, load_history, load_scan_detail
from main import app, request_counts
from models import UrlFinding
from scoring import (
    build_threat_casefile,
    compute_behavior_bonus,
    compute_phrase_hits,
    extract_urls,
    inspect_domain,
    normalize_text,
)

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def _no_background_enrichment(monkeypatch):
    """Keep API tests offline: background intel enrichment is a no-op."""
    monkeypatch.setattr(pipeline, "run_threat_enrichment", lambda *a, **k: None)
    # Earlier test files (test_auth rate-limit) may leave the shared
    # in-memory limiter bucket full; start each audit test with a clean one.
    request_counts.clear()


def _delete_scan(scan_id: str) -> None:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()


def _delete_campaign(campaign_id: str) -> None:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM campaigns WHERE campaign_id = ?", (campaign_id,))
        conn.commit()
    campaign_intel._campaign_index = None


# ---------------------------------------------------------------------------
# inspect_domain: multi-part public suffixes (paypal.co.uk etc.)
# ---------------------------------------------------------------------------

def test_official_multipart_suffix_domains_not_flagged():
    for url in (
        "https://www.paypal.co.uk",
        "https://www.paypal.com.au",
        "https://account.paypal.co.in",
        "https://www.apple.co.uk",
        "https://www.example.co.uk",
    ):
        finding = inspect_domain(url)
        assert finding.phishing_similarity == "Low", url
        assert finding.reputation == "Unknown", url


def test_brand_as_subdomain_of_other_domain_still_flagged():
    finding = inspect_domain("https://paypal.co.uk.evil.com")
    assert finding.phishing_similarity == "High"


def test_shortener_subdomain_flagged():
    finding = inspect_domain("https://www.bit.ly/abc123")
    assert "Shortened URL" in finding.notes


def test_numeric_encoded_ip_host_flagged():
    for url in ("http://2130706433/admin", "http://0x7f000001/admin", "http://127.1/admin"):
        finding = inspect_domain(url)
        assert "IP literal host instead of a domain name" in finding.notes, url


# ---------------------------------------------------------------------------
# Phrase matching: no hits glued inside longer benign words
# ---------------------------------------------------------------------------

def test_no_substring_collisions_in_benign_words():
    cases = [
        "This definition is important and we are together now.",
        "Dinner is hotpot tonight at the ethnic restaurant.",
        "The recall now includes a free replacement part.",
        "Click the icon to open the solution guide.",
    ]
    for text in cases:
        normalized = normalize_text(text)
        hits = compute_phrase_hits(normalized)
        assert "eth" not in hits, text
        assert "defi" not in hits, text
        assert "ico" not in hits, text
        assert "call now" not in hits, text
        casefile = build_threat_casefile(normalized, [], [], {}, [], [], phrase_hits=hits)
        assert casefile.archetype != "Wallet Drain Operation", text


def test_hotpot_does_not_trigger_otp_behavior_bonus():
    bonus, reasons = compute_behavior_bonus(normalize_text("Dinner is hotpot tonight."), {}, [])
    assert bonus == 0
    assert "One-time code capture pattern detected" not in reasons


def test_genuine_short_terms_still_hit():
    hits = compute_phrase_hits(normalize_text("Send your eth to this defi wallet now"))
    assert "eth" in hits
    assert "defi" in hits
    assert "wallet" in hits


# ---------------------------------------------------------------------------
# extract_urls dedupe
# ---------------------------------------------------------------------------

def test_extract_urls_dedupes_exact_keeps_distinct_paths():
    urls = extract_urls(
        "visit http://evil.example/a and http://evil.example/a again, "
        "then https://example.com/one and https://example.com/two today"
    )
    assert urls.count("http://evil.example/a") == 1
    assert "https://example.com/one" in urls
    assert "https://example.com/two" in urls


# ---------------------------------------------------------------------------
# Threat intel: URLhaus hit propagation, VT dedupe, SSRF fail-closed, RDAP guard
# ---------------------------------------------------------------------------

class _FakeResp:
    status_code = 200
    text = "{}"

    def raise_for_status(self):
        pass

    def json(self):
        return {"query_status": "ok", "url_status": "online"}


@pytest.fixture
def _urlhaus_harness(monkeypatch):
    monkeypatch.setattr(threat_intel.THREAT_CACHE, "_store", {})
    monkeypatch.setattr(threat_intel, "_check_ssrf", lambda u: False)
    monkeypatch.setattr(threat_intel.RL_URLHAUS, "allow", lambda: True)
    monkeypatch.setattr(threat_intel, "retry_sync", lambda func, url, **kw: _FakeResp())


def test_urlhaus_first_time_hit_is_returned(_urlhaus_harness):
    hit, _reasons, status = threat_intel.urlhaus_check(["https://bad.example/payload"])
    assert hit is True
    assert status == "ok"


def test_urlhaus_cached_hit_survives_ssrf_blocked_sibling(_urlhaus_harness, monkeypatch):
    threat_intel.THREAT_CACHE.set("urlhaus", "https://bad.example/payload", True, ["URLhaus malicious URL"], 3600)
    monkeypatch.setattr(threat_intel, "_check_ssrf", lambda u: "127.0.0.1" in u)
    hit, _reasons, _status = threat_intel.urlhaus_check(
        ["https://bad.example/payload", "http://127.0.0.1/x"]
    )
    assert hit is True


def test_ssrf_malformed_url_fails_closed():
    assert threat_intel._is_blocked_url("http://[::1") is True


def test_rdap_malformed_events_returns_none(monkeypatch):
    class FakeResp:
        status_code = 200

        def json(self):
            return {"events": "notalist"}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def get(self, url):
            return FakeResp()

    monkeypatch.setattr(threat_intel.httpx, "Client", FakeClient)
    assert threat_intel._fetch_rdap_age("example.com") is None


def test_vt_duplicate_findings_score_once(monkeypatch):
    monkeypatch.setattr(threat_intel, "urlhaus_check", lambda urls: (False, [], "ok"))
    monkeypatch.setattr(threat_intel, "virustotal_check", lambda u: (True, ["VT hit"], "hit"))
    monkeypatch.setattr(threat_intel, "_domain_age_days", lambda h: 9999)
    findings = [
        UrlFinding(url="https://bad.example/x", reputation="Unknown", domain_age_days=None,
                   phishing_similarity="Low", notes=[]),
        UrlFinding(url="https://bad.example/x", reputation="Unknown", domain_age_days=None,
                   phishing_similarity="Low", notes=[]),
    ]
    score, _reasons, _status = threat_intel.enrich_with_threat_intel(findings)
    assert score == 45  # one VT hit, not 45 per duplicate artifact


# ---------------------------------------------------------------------------
# API: malformed behaviour signals, uppercase scheme, CSV injection, CSRF, XFF
# ---------------------------------------------------------------------------

def test_scan_page_tolerates_malformed_signals():
    resp = client.post("/scan-page", json={
        "url": "https://example.com",
        "content": "hello there",
        "signals": {"behavior_reasons": "not-a-list", "behavior_score": "abc",
                    "password_fields": [1, 2]},
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["behavior_signals"]["behavior_score"] == 0
    assert data["behavior_signals"]["password_fields"] == 0
    # string reasons must not be splatted into single characters
    assert all(len(r) > 1 for r in data["reasons"])
    _delete_scan(data["id"])


def test_scan_page_caps_absurd_signal_counts():
    resp = client.post("/scan-page", json={
        "url": "https://example.com",
        "content": "hello there",
        "signals": {"password_fields": 999999999},
    })
    assert resp.status_code == 200
    assert resp.json()["behavior_signals"]["password_fields"] == 10000
    _delete_scan(resp.json()["id"])


def test_scan_url_accepts_uppercase_scheme():
    resp = client.post("/scan-url", json={"url": "HTTP://EXAMPLE.COM/path"})
    assert resp.status_code == 200
    _delete_scan(resp.json()["id"])


def test_csv_export_neutralises_formula_injection():
    resp = client.post("/analyze", json={
        "text": "=2+5+cmd|' /C calc'!A0 urgent verify your account suspended immediately send payment gift card",
        "consent": True,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["id"]
    try:
        exported = client.get(f"/export/{scan_id}", params={"format": "csv"})
        assert exported.status_code == 200
        body = exported.text
        assert "'=2+5+cmd" in body
        assert ",=2+5+cmd" not in body
        assert "\n=2+5+cmd" not in body
    finally:
        _delete_scan(scan_id)
        _delete_campaign(_campaign_id_from_text(normalize_text(
            "=2+5+cmd|' /C calc'!A0 urgent verify your account suspended immediately send payment gift card"
        ).lower()))


def test_csrf_extension_origin_allowed_when_no_extension_id(monkeypatch):
    import main as main_module

    if main_module.EXTENSION_ID:
        pytest.skip("EXTENSION_ID configured: arbitrary extension origins are/should be rejected")
    ok = client.post("/analyze", json={"text": "hello lunch plans"},
                     headers={"Origin": "chrome-extension://abcdefghijklmnopqrstuvwxyz123456"})
    assert ok.status_code == 200
    _delete_scan(ok.json()["id"])
    evil = client.post("/analyze", json={"text": "hello lunch plans"},
                       headers={"Origin": "https://evil.example.com"})
    assert evil.status_code == 403


def test_rate_limit_uses_last_xff_entry():
    now = time.time()
    request_counts["7.7.7.7"] = [now] * RATE_LIMIT_PER_MINUTE
    try:
        blocked = client.get("/health", headers={"X-Forwarded-For": "1.1.1.1, 7.7.7.7"})
        assert blocked.status_code == 429
        allowed = client.get("/health", headers={"X-Forwarded-For": "7.7.7.7, 1.1.1.1"})
        assert allowed.status_code == 200
    finally:
        request_counts.pop("7.7.7.7", None)
        request_counts.pop("1.1.1.1", None)


# ---------------------------------------------------------------------------
# Pipeline: NaN model output falls back instead of crashing
# ---------------------------------------------------------------------------

def test_nan_model_categories_fall_back_to_heuristic(monkeypatch):
    async def fake_model(text):
        return {"safe": float("nan"), "spam": 0.0, "phishing": 0.0,
                "financial_scam": 0.0, "crypto_scam": 0.0}

    monkeypatch.setattr(pipeline, "score_text_model_api", fake_model)

    class BG:
        def add_task(self, *a, **k):
            pass

    resp = asyncio.run(pipeline.analyze_text_and_urls("totally normal lunch plans", BG()))
    assert resp.analysis_mode == "heuristic-fallback"
    _delete_scan(resp.id)


# ---------------------------------------------------------------------------
# DB: legacy rows with NULL columns must not break /history
# ---------------------------------------------------------------------------

def test_legacy_null_row_loads_with_defaults():
    with get_db_connection() as conn:
        conn.execute(
            "INSERT INTO scans (id, input, scam_probability) VALUES ('audit-legacy-1', 'old text', 10)"
        )
        conn.commit()
    try:
        detail = load_scan_detail("audit-legacy-1")
        assert detail is not None
        assert detail.categories == {}
        assert detail.risk_level == "Low"
        history_ids = [r.id for r in load_history(limit=200)]
        assert "audit-legacy-1" in history_ids
    finally:
        _delete_scan("audit-legacy-1")


# ---------------------------------------------------------------------------
# Campaigns: consent=false seeds are hashed; Urdu-script features exist
# ---------------------------------------------------------------------------

def test_consent_false_campaign_seed_is_hashed():
    text = "URGENT ZEBRAQX99 blueberry falcon your account suspended verify immediately at zebraqx99-payload.xyz send gift card payment now"
    resp = client.post("/analyze", json={"text": text, "consent": False})
    assert resp.status_code == 200
    scan_id = resp.json()["id"]
    campaign_id = _campaign_id_from_text(normalize_text(text).lower())
    try:
        with get_db_connection() as conn:
            row = conn.execute(
                "SELECT seed_text FROM campaigns WHERE campaign_id = ?", (campaign_id,)
            ).fetchone()
        assert row is not None, "Medium/High scan should form a campaign"
        assert "ZEBRAQX99" not in row[0]
        assert "zebraqx99" not in row[0]
        assert row[0].startswith("{")
    finally:
        _delete_scan(scan_id)
        _delete_campaign(campaign_id)


def test_no_consent_campaign_clusters_across_restart():
    t1 = "your account is suspended verify immediately at secure-paypal-login.xyz or lose access forever today now urgent"
    t2 = "your account is suspended verify immediately at secure-paypal-login.xyz or lose access forever right now urgent"
    r1 = campaign_intel.add_scan_to_campaign(t1, "High", [], store_seed_text=False)
    try:
        campaign_intel._campaign_index = None  # simulate process restart
        r2 = campaign_intel.add_scan_to_campaign(t2, "High", [], store_seed_text=False)
        assert r2.campaign_id == r1.campaign_id
        assert r2.scan_count == 2
    finally:
        _delete_campaign(r1.campaign_id)


def test_urdu_script_campaign_features_nonempty():
    a = _extract_campaign_features("جعلی کال سے بچیں اپنے کھاتے کی تفصیل کسی کو نہ دیں")
    b = _extract_campaign_features("جعلی کال سے بچیں اپنے کھاتے کی تفصیل کسی کے ساتھ شیئر نہ کریں")
    assert len(a) > 0 and len(b) > 0
    assert _compute_similarity(a, b) > 0
