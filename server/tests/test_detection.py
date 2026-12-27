"""Detection + regression tests for bugs found in the 2026-12-26 autopsy.

Covers: benign score floor, legitimate-brand false positives, fabricated
domain age, IP-literal/@-userinfo/typosquat URL checks, honest feed status,
/feeds/refresh (import + response-schema bugs), /campaigns endpoint, and
the Vercel-only config import crash.
"""
import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from main import app, request_counts
from scoring import inspect_domain, normalize_text


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    # In-memory limiter is shared across the whole suite; reset per test so
    # cumulative suite traffic does not trip 429s in unrelated tests.
    request_counts.clear()
    yield
    request_counts.clear()

client = TestClient(app)

SCAM_TEXT = (
    "Urgent: your bank noticed suspicious activity. Verify immediately at "
    "http://paypal-secure-login.xyz or your account will be suspended."
)


def test_benign_text_scores_low():
    r = client.post("/analyze", json={"text": "Hello, lunch tomorrow at 12?"})
    assert r.status_code == 200
    body = r.json()
    assert body["risk_level"] == "Low"
    assert body["risk_score"] < 45
    # Regression: benign floor was 16% "scam probability" before the fix.
    assert body["scam_probability"] < 10
    assert body["analysis_mode"] == "heuristic-fallback"


def test_scam_text_scores_high_with_evidence():
    r = client.post("/analyze", json={"text": SCAM_TEXT})
    assert r.status_code == 200
    body = r.json()
    assert body["risk_level"] == "High"
    assert body["reasons"]
    assert body["patterns"]
    assert body["url_findings"][0]["reputation"] == "Known scam domain"
    # No fabricated WHOIS data.
    assert body["url_findings"][0]["domain_age_days"] is None


def test_legitimate_brand_domain_not_flagged():
    f = inspect_domain("https://www.google.com/")
    assert f.phishing_similarity == "Low"
    assert f.reputation == "Unknown"
    assert f.domain_age_days is None


def test_ip_literal_host_flagged():
    f = inspect_domain("http://185.220.101.5/login")
    assert f.reputation == "Suspicious"
    assert any("IP literal" in n for n in f.notes)


def test_userinfo_at_trick_flagged():
    f = inspect_domain("http://paypal.com@evil.xyz/login")
    assert any("@example" in n or "Userinfo" in n for n in f.notes)


def test_typosquat_flagged():
    f = inspect_domain("http://paypa1-secure.xyz/")
    assert f.phishing_similarity == "High"


def test_normalize_folds_obfuscation():
    assert normalize_text("VER1FY your accouńt") == "verify your account"
    assert normalize_text("Hello123 WORLD") == "hello123 world"


def test_feeds_refresh_ok():
    r = client.post("/feeds/refresh")
    assert r.status_code == 200
    assert r.json()["status"] == "refreshed"


def test_feeds_status_honest():
    r = client.get("/feeds/status")
    assert r.status_code == 200
    providers = r.json()["providers"]
    # Stubbed feeds must not be reported as available. OpenPhish is now
    # wired to the real public feed, so any of its honest live states is OK.
    assert providers["openphish"] in (
        "available", "not_loaded", "download_failed",
    ), providers["openphish"]
    assert providers["phishtank"] == "disabled"


def test_campaigns_endpoint_exists():
    r = client.get("/campaigns")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_vercel_config_import():
    """Regression: config.py used an undefined `logger` under VERCEL=1."""
    server_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {**os.environ, "VERCEL": "1", "PYTHONPATH": server_dir}
    proc = subprocess.run(
        [sys.executable, "-c", "import config; print(config.DATA_DIR)"],
        cwd=server_dir, env=env, capture_output=True, text=True, timeout=30, check=False,
    )
    assert proc.returncode == 0, proc.stderr
