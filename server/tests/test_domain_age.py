"""RDAP domain-age enrichment: real registration age, never fabricated."""
import pytest

import threat_intel
from models import UrlFinding


@pytest.fixture(autouse=True)
def _clear_caches():
    threat_intel._RDAP_CACHE.clear()
    yield
    threat_intel._RDAP_CACHE.clear()


def _finding(url="https://clone-shop.xyz/login"):
    return UrlFinding(
        url=url, reputation="Unknown", domain_age_days=None,
        phishing_similarity="Low", notes=[],
    )


def _neutral_feeds(monkeypatch):
    monkeypatch.setattr(threat_intel, "urlhaus_check", lambda urls: (False, [], "no_key"))
    monkeypatch.setattr(threat_intel, "virustotal_check", lambda url: (False, [], "no_key"))
    monkeypatch.setattr(threat_intel, "openphish_check", lambda url: (False, [], "ok"))
    monkeypatch.setattr(threat_intel, "phishtank_feed_check", lambda url: (False, [], "ok"))


def test_registrable_domain():
    assert threat_intel._registrable_domain("www.login.example.co.uk") == "example.co.uk"
    assert threat_intel._registrable_domain("a.b.example.com") == "example.com"
    assert threat_intel._registrable_domain("example.com") == "example.com"


def test_domain_age_uses_registrable_and_caches(monkeypatch):
    calls = []
    monkeypatch.setattr(
        threat_intel, "_fetch_rdap_age", lambda r: calls.append(r) or 4000
    )
    assert threat_intel._domain_age_days("login.example.com") == 4000
    assert threat_intel._domain_age_days("www.example.com") == 4000
    assert calls == ["example.com"]  # fetched once per registrable domain


def test_domain_age_ip_and_single_label_are_none(monkeypatch):
    def boom(_registrable):
        raise AssertionError("must not fetch for IP/single-label hosts")

    monkeypatch.setattr(threat_intel, "_fetch_rdap_age", boom)
    assert threat_intel._domain_age_days("8.8.8.8") is None
    assert threat_intel._domain_age_days("localhost") is None


def test_enrich_sets_real_age_and_flags_new_domain(monkeypatch):
    _neutral_feeds(monkeypatch)
    monkeypatch.setattr(threat_intel, "_fetch_rdap_age", lambda r: 9)
    f = _finding()
    score, reasons, status = threat_intel.enrich_with_threat_intel([f])
    assert f.domain_age_days == 9
    assert score >= 15
    assert any("Recently registered" in r for r in reasons)
    assert f.reputation == "Suspicious"
    assert status["rdap"] == "ok"


def test_enrich_unknown_age_stays_none(monkeypatch):
    _neutral_feeds(monkeypatch)
    monkeypatch.setattr(threat_intel, "_fetch_rdap_age", lambda r: None)
    f = _finding("https://example.com/")
    _score, _reasons, status = threat_intel.enrich_with_threat_intel([f])
    assert f.domain_age_days is None  # unknown, never fabricated
    assert status["rdap"] == "unknown"
