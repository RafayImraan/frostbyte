"""Threat intelligence enrichment from external feeds (URLhaus, VirusTotal, etc.)."""

from __future__ import annotations

import logging
import time

import httpx

from config import (
    HTTP_TIMEOUT,
    URLHAUS_API_KEY,
    URLHAUS_RPS,
    URLHAUS_TTL,
    VIRUSTOTAL_API_KEY,
    VT_RPS,
    VT_TTL,
)
from models import UrlFinding
from retry import retry_sync
from scoring import merge_status

logger = logging.getLogger("cybershield")


class RateLimiter:
    """Token-bucket rate limiter for API calls."""

    def __init__(self, rate_per_sec: float, capacity: float = 1.0) -> None:
        self.rate_per_sec = max(rate_per_sec, 0.0)
        self.capacity = max(capacity, 1.0)
        self.tokens = self.capacity
        self.last_check = time.monotonic()

    def allow(self) -> bool:
        if self.rate_per_sec <= 0:
            return False
        now = time.monotonic()
        elapsed = now - self.last_check
        self.last_check = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate_per_sec)
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class ThreatCache:
    """In-memory TTL cache for threat intelligence results."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], tuple[float, bool, list[str]]] = {}

    def get(self, provider: str, url: str) -> tuple[bool | None, list[str], bool]:
        key = (provider, url)
        entry = self._store.get(key)
        if not entry:
            return None, [], False
        expires_at, hit, reasons = entry
        if time.time() > expires_at:
            self._store.pop(key, None)
            return None, [], False
        return hit, reasons, True

    def set(self, provider: str, url: str, hit: bool, reasons: list[str], ttl: int) -> None:
        self._store[(provider, url)] = (time.time() + ttl, hit, reasons)


THREAT_CACHE = ThreatCache()
RL_URLHAUS = RateLimiter(URLHAUS_RPS, capacity=2)
RL_VT = RateLimiter(VT_RPS, capacity=2)


def openphish_check(url: str) -> tuple[bool, list[str], str]:
    """OpenPhish feed check (currently disabled - stub)."""
    return False, [], "disabled"


def phishtank_feed_check(url: str) -> tuple[bool, list[str], str]:
    """PhishTank feed check (currently disabled - stub)."""
    return False, [], "disabled"


def urlhaus_check(urls: list[str]) -> tuple[bool, list[str], str]:
    """Check URLs against the URLhaus community feed with caching and rate limiting."""
    if not urls:
        return False, [], "not_applicable"

    cached_hits: list[tuple[str, list[str]]] = []
    uncached_urls: list[str] = []
    for url in urls:
        cached_hit, cached_reasons, cached = THREAT_CACHE.get("urlhaus", url)
        if cached:
            if cached_hit:
                cached_hits.append((url, cached_reasons))
        else:
            uncached_urls.append(url)

    if not uncached_urls:
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "cached"

    if not RL_URLHAUS.allow():
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "rate_limited"

    try:
        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            for url in uncached_urls:
                try:
                    response = retry_sync(
                        client.post,
                        "https://urlhaus-api.abuse.ch/v1/url/",
                        data={"url": url, "token": URLHAUS_API_KEY} if URLHAUS_API_KEY else {"url": url},
                        max_retries=2,
                        initial_backoff=0.5,
                    )
                    if response is None:
                        THREAT_CACHE.set("urlhaus", url, False, [], URLHAUS_TTL)
                        continue
                    if response.status_code >= 400:
                        logger.warning("URLhaus HTTP %s for %s: %s", response.status_code, url, response.text)
                    response.raise_for_status()
                    data = response.json()
                    if data.get("query_status") == "ok" and data.get("url_status") in {"online", "offline"}:
                        THREAT_CACHE.set("urlhaus", url, True, ["URLhaus malicious URL"], URLHAUS_TTL)
                    else:
                        THREAT_CACHE.set("urlhaus", url, False, [], URLHAUS_TTL)
                except Exception:
                    logger.exception("URLhaus request failed for %s", url)
    except Exception:
        logger.exception("URLhaus batch failure")
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "error"

    return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "ok"


def virustotal_check(url: str) -> tuple[bool, list[str], str]:
    """Check URL against VirusTotal API with caching and rate limiting."""
    if not VIRUSTOTAL_API_KEY:
        return False, [], "no_key"

    cached_hit, cached_reasons, cached = THREAT_CACHE.get("virustotal", url)
    if cached:
        return bool(cached_hit), cached_reasons, "cached"

    if not RL_VT.allow():
        return False, [], "rate_limited"
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            response = retry_sync(
                client.post,
                "https://www.virustotal.com/api/v3/urls",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                data={"url": url},
                max_retries=2,
                initial_backoff=0.5,
            )
            if response is None:
                return False, [], "error"
            response.raise_for_status()
            data = response.json()
            analysis_id = data.get("data", {}).get("id")
            if not analysis_id:
                return False, [], "error"

            analysis = retry_sync(
                client.get,
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                max_retries=2,
                initial_backoff=0.5,
            )
            if analysis is None:
                return False, [], "error"
            analysis.raise_for_status()
            stats = analysis.json().get("data", {}).get("attributes", {}).get("stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious > 0 or suspicious > 0:
                reasons = [f"VirusTotal detections: malicious={malicious}, suspicious={suspicious}"]
                THREAT_CACHE.set("virustotal", url, True, reasons, VT_TTL)
                return True, reasons, "hit"
            THREAT_CACHE.set("virustotal", url, False, [], VT_TTL)
    except Exception:  # noqa: BLE001
        return False, [], "error"
    return False, [], "ok"


def enrich_with_threat_intel(findings: list[UrlFinding]) -> tuple[int, list[str], dict[str, str]]:
    """Enrich URL findings with threat intelligence from multiple feeds."""
    score = 0
    reasons: list[str] = []
    status: dict[str, str] = {}
    urls = [finding.url for finding in findings]
    urlhaus_hit, urlhaus_reasons, urlhaus_status = urlhaus_check(urls)
    status["urlhaus"] = urlhaus_status
    if urlhaus_hit:
        score += 35
        reasons.extend(urlhaus_reasons)
        for finding in findings:
            if finding.reputation == "Unknown":
                finding.reputation = "Known scam domain"
                finding.notes.append("Flagged by URLhaus")

    for finding in findings:
        openphish_hit, openphish_reasons, openphish_status = openphish_check(finding.url)
        status["openphish"] = merge_status(status.get("openphish"), openphish_status)
        if openphish_hit:
            score += 30
            reasons.extend(openphish_reasons)
            finding.reputation = "Known scam domain"
            finding.notes.append("Flagged by OpenPhish feed")

        phishtank_hit, phishtank_reasons, phishtank_status = phishtank_feed_check(finding.url)
        status["phishtank_feed"] = merge_status(status.get("phishtank_feed"), phishtank_status)
        if phishtank_hit:
            score += 25
            reasons.extend(phishtank_reasons)
            finding.reputation = "Known scam domain"
            finding.notes.append("Flagged by PhishTank feed")

        vt_hit, vt_reasons, vt_status = virustotal_check(finding.url)
        status["virustotal"] = merge_status(status.get("virustotal"), vt_status)
        if vt_hit:
            score += 45
            reasons.extend(vt_reasons)
            finding.reputation = "Known scam domain"
            finding.notes.append("Flagged by VirusTotal")

    return min(score, 100), list(dict.fromkeys(reasons)), status
