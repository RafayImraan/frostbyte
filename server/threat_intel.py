"""Threat intelligence enrichment from external feeds (URLhaus, VirusTotal, etc.)."""

from __future__ import annotations

import base64
import ipaddress
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import quote, urlparse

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

# SSRF protection: blocked IP ranges and special addresses.
# Architecture note: this server never fetches user-supplied URLs itself
# (structural inspection is offline; outbound calls go only to fixed
# threat-intel API hosts with the user URL as a parameter). These checks are
# defense-in-depth so internal/transformed addresses are never even
# submitted to third-party feeds, and they close the classic parser bypasses:
# userinfo ("example.com@127.0.0.1"), integer/hex/octal IP encodings
# ("2130706433", "0x7f000001", "0177.0.0.1"), IPv4-mapped IPv6
# ("::ffff:127.0.0.1"), trailing-dot and single-label hostnames, and DNS
# names that resolve to internal addresses. Redirect-based SSRF does not
# apply: no user-controlled URL is ever requested by this server.
_BLOCKED_NETWORKS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",        # "this network" / unspecified source
        "10.0.0.0/8",
        "100.64.0.0/10",    # CGNAT shared address space
        "127.0.0.0/8",
        "169.254.0.0/16",   # link-local (incl. cloud metadata 169.254.169.254)
        "172.16.0.0/12",
        "192.0.0.0/24",     # IETF special registry
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",    # benchmarking
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",      # multicast
        "240.0.0.0/4",      # reserved
        "::/128",           # unspecified
        "::1/128",
        "64:ff9b::/96",     # NAT64 well-known prefix (embeds an IPv4)
        "100::/64",         # discard-only
        "2001:db8::/32",    # documentation
        "fc00::/7",         # unique local
        "fe80::/10",        # link-local
        "ff00::/8",         # multicast
    )
]
# Backwards-compatible alias (string CIDRs, as before).
BLOCKED_IP_RANGES = [str(net) for net in _BLOCKED_NETWORKS]

_NUMERIC_HOST_RE = re.compile(r"(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+))*")
_DNS_CACHE: dict[str, tuple[float, list]] = {}


def _ip_is_blocked(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified):
        return True
    return any(ip.version == net.version and ip in net for net in _BLOCKED_NETWORKS)


def _decode_numeric_host(host: str):
    """Decode inet_aton-style IPv4 forms (``2130706433``, ``0x7f000001``,
    ``0177.0.0.1``, ``127.1``) that ``ipaddress`` rejects but resolvers and
    HTTP clients happily interpret as 127.0.0.1."""
    if not _NUMERIC_HOST_RE.fullmatch(host):
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def _resolve_host_ips(host: str, timeout: float = 1.5):
    """Resolve *host* to IPs with a bounded wait (daemon thread, since
    ``getaddrinfo`` has no timeout parameter). Returns [] when unresolvable,
    or None on timeout (callers fail closed). Cached for 60 seconds."""
    now = time.monotonic()
    cached = _DNS_CACHE.get(host)
    if cached is not None and now - cached[0] < 60:
        return cached[1]
    box: dict[str, list] = {}

    def work() -> None:
        ips = []
        try:
            for info in socket.getaddrinfo(host, None):
                raw = info[4][0].split("%", 1)[0]
                try:
                    ips.append(ipaddress.ip_address(raw))
                except ValueError:
                    pass
        except Exception:
            ips = []
        box["ips"] = ips

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return None
    ips = box.get("ips", [])
    if len(_DNS_CACHE) > 5000:
        _DNS_CACHE.clear()
    _DNS_CACHE[host] = (now, ips)
    return ips


def _extract_host(url: str) -> str:
    """Hostname via urlparse (correctly handles userinfo, ports, IPv6
    brackets), lower-cased with trailing root dot stripped."""
    candidate = url if "://" in url else f"http://{url}"
    return (urlparse(candidate).hostname or "").lower().rstrip(".")


def _is_blocked_url(url: str) -> bool:
    """Check if a URL targets a blocked internal/loopback/private address.

    Returns True if the URL should be blocked for SSRF protection.
    """
    try:
        host = _extract_host(url)
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = _decode_numeric_host(host)
        if ip is not None:
            return _ip_is_blocked(ip)
        if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
            return True
        if "." not in host:
            # Single-label names are intranet hosts, never public intel targets.
            return True
        ips = _resolve_host_ips(host)
        if ips is None:
            logger.warning("SSRF DNS resolution timed out for %s — blocking intel submission", host)
            return True
        return any(_ip_is_blocked(ip) for ip in ips)
    except Exception as e:
        # Fail closed: an unparseable URL is never submitted to intel feeds.
        logger.warning("SSRF check error for %s: %s", url, e)
        return True


def _check_ssrf(url: str) -> bool:
    """Determine if a URL violates SSRF policy.

    Returns True if the URL should be blocked.
    """
    if _is_blocked_url(url):
        logger.warning("SSRF blocked: %s", url)
        return True
    return False


# --- RDAP domain registration age (public, keyless) ---
# inspect_domain deliberately reports domain_age_days=None (no fabricated
# WHOIS). Background enrichment fills in the *real* registration age via the
# public RDAP bootstrap service; on any failure the value stays None.
_RDAP_CACHE: dict[str, int | None] = {}
_RDAP_THREE_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.pk", "org.pk", "net.pk",
    "edu.pk", "gov.pk", "co.in", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "co.jp",
}


def _registrable_domain(host: str) -> str:
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _RDAP_THREE_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _fetch_rdap_age(registrable: str) -> int | None:
    """HTTP layer (kept separate for testability): registration age in days
    for *registrable* via https://rdap.org, or None when unavailable."""
    try:
        with httpx.Client(timeout=3.0, follow_redirects=True) as client:
            resp = client.get(f"https://rdap.org/domain/{quote(registrable, safe='')}")
        if resp.status_code != 200:
            return None
        payload = resp.json()
        events = payload.get("events") if isinstance(payload, dict) else None
    except Exception:
        return None
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            try:
                # Python 3.11+ fromisoformat parses the trailing "Z" directly.
                registered = datetime.fromisoformat(str(event["eventDate"]))
            except ValueError:
                return None
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=UTC)
            days = (datetime.now(UTC) - registered).days
            return days if days >= 0 else None
    return None


def _domain_age_days(host: str) -> int | None:
    """Real registration age (days) for the registrable domain behind *host*,
    cached per registrable domain. None for IPs/single labels/unknown."""
    host = (host or "").lower().rstrip(".")
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    registrable = _registrable_domain(host)
    if registrable in _RDAP_CACHE:
        return _RDAP_CACHE[registrable]
    age = _fetch_rdap_age(registrable)
    if len(_RDAP_CACHE) > 5000:
        _RDAP_CACHE.clear()
    _RDAP_CACHE[registrable] = age
    return age


class RateLimiter:
    """Token-bucket rate limiter for API calls."""

    def __init__(self, rate_per_sec: float, capacity: float = 1.0) -> None:
        self.rate_per_sec = max(rate_per_sec, 0.0)
        self.capacity = max(capacity, 1.0)
        self.tokens = self.capacity
        self.last_check = time.monotonic()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        if self.rate_per_sec <= 0:
            return False
        with self._lock:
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
        if len(self._store) > 10000:  # bound memory: drop entries wholesale
            self._store.clear()
        self._store[(provider, url)] = (time.time() + ttl, hit, reasons)


THREAT_CACHE = ThreatCache()
RL_URLHAUS = RateLimiter(URLHAUS_RPS, capacity=2)
RL_VT = RateLimiter(VT_RPS, capacity=2)


_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
_OPENPHISH_TTL_SECONDS = 3600
_OPENPHISH_RETRY_SECONDS = 60
_OPENPHISH_CACHE: dict = {"urls": set(), "hosts": set(), "loaded_at": 0.0, "attempted_at": 0.0}
_OPENPHISH_LOCK = threading.Lock()


def _load_openphish_feed(force: bool = False) -> bool:
    """Load/refresh the public OpenPhish feed (one URL per line, ~16 KB).

    Cached in-process with a one-hour TTL; failures are negatively cached
    for a minute so enrichment never stampedes the feed host. Returns
    True when a usable feed is available (stale data beats none).
    """
    now = time.monotonic()
    cache = _OPENPHISH_CACHE
    if not force:
        if cache["urls"] and now - cache["loaded_at"] < _OPENPHISH_TTL_SECONDS:
            return True
        if not cache["urls"] and now - cache["attempted_at"] < _OPENPHISH_RETRY_SECONDS:
            return False
    with _OPENPHISH_LOCK:
        now = time.monotonic()
        if not force:
            if cache["urls"] and now - cache["loaded_at"] < _OPENPHISH_TTL_SECONDS:
                return True
            if not cache["urls"] and now - cache["attempted_at"] < _OPENPHISH_RETRY_SECONDS:
                return False
        cache["attempted_at"] = now
        try:
            with httpx.Client(timeout=6.0, follow_redirects=True) as client:
                response = client.get(_OPENPHISH_FEED_URL)
            if response.status_code != 200:
                logger.warning("OpenPhish feed HTTP %s", response.status_code)
                return bool(cache["urls"])
            text = response.text
            if len(text) > 5_000_000:
                logger.warning("OpenPhish feed unexpectedly large; ignoring")
                return bool(cache["urls"])
            urls: set[str] = set()
            hosts: set[str] = set()
            for line in text.splitlines():
                entry = line.strip()
                if not entry or entry.startswith("#"):
                    continue
                urls.add(entry)
                host = _extract_host(entry)
                if host:
                    hosts.add(host)
            if urls:
                cache["urls"] = urls
                cache["hosts"] = hosts
                cache["loaded_at"] = time.monotonic()
                return True
            return bool(cache["urls"])
        except Exception:
            logger.warning("OpenPhish feed download failed; using cached data if any")
            return bool(cache["urls"])


def refresh_openphish_feed() -> bool:
    """Force-refresh the OpenPhish feed (used by /feeds/refresh)."""
    return _load_openphish_feed(force=True)


def openphish_feed_status() -> str:
    """Honest feed state for /feeds/status without forcing a download."""
    cache = _OPENPHISH_CACHE
    if cache["urls"] and time.monotonic() - cache["loaded_at"] < _OPENPHISH_TTL_SECONDS:
        return "available"
    if cache["urls"]:
        return "stale"
    return "not_loaded"


def openphish_check(url: str) -> tuple[bool, list[str], str]:
    """Check a URL/host against the live OpenPhish feed (cached locally)."""
    if not _load_openphish_feed():
        return False, [], "unavailable"
    if url in _OPENPHISH_CACHE["urls"]:
        return True, ["OpenPhish feed match"], "hit"
    host = _extract_host(url)
    if host and host in _OPENPHISH_CACHE["hosts"]:
        return True, ["OpenPhish feed host match"], "hit"
    return False, [], "ok"


def phishtank_feed_check(url: str) -> tuple[bool, list[str], str]:
    """PhishTank feed check (currently disabled - stub)."""
    return False, [], "disabled"


def urlhaus_check(urls: list[str]) -> tuple[bool, list[str], str]:
    """Check URLs against the URLhaus community feed with caching and rate limiting.

    SSRF protection: URLs targeting localhost/private/reserved ranges are
    blocked before any outbound request.
    """
    if not urls:
        return False, [], "not_applicable"

    # SSRF protection: filter out blocked URLs before any network call
    safe_urls = [u for u in urls if not _check_ssrf(u)]
    blocked_count = len(urls) - len(safe_urls)

    cached_hits: list[tuple[str, list[str]]] = []
    uncached_urls: list[str] = []
    for url in safe_urls:
        cached_hit, cached_reasons, cached = THREAT_CACHE.get("urlhaus", url)
        if cached:
            if cached_hit:
                cached_hits.append((url, cached_reasons))
        else:
            uncached_urls.append(url)

    if not uncached_urls and not blocked_count:
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "cached"
    if blocked_count and not uncached_urls:
        # A cached hit on a safe URL must not be discarded just because a
        # *different* URL in the same text was SSRF-blocked.
        if cached_hits:
            return True, ["URLhaus match"], "cached"
        return False, [f"SSRF blocked {blocked_count} URL(s)"], "ssrf_blocked"

    if not uncached_urls:
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "cached"

    if not RL_URLHAUS.allow():
        return bool(cached_hits), ["URLhaus match"] if cached_hits else [], "rate_limited"

    fetch_failed = False
    new_hits: list[tuple[str, list[str]]] = []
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
                        new_hits.append((url, ["URLhaus malicious URL"]))
                    else:
                        THREAT_CACHE.set("urlhaus", url, False, [], URLHAUS_TTL)
                except Exception:
                    fetch_failed = True
                    logger.warning("URLhaus request failed for %s (check URLHAUS_API_KEY)", url)
    except Exception:
        logger.exception("URLhaus batch failure")
        all_hits = cached_hits + new_hits
        return bool(all_hits), ["URLhaus match"] if all_hits else [], "error"

    # Hits found by *this* fetch count immediately — previously only cached
    # hits were returned, so a first-time URLhaus match was reported clean
    # and only surfaced on the next scan of the same URL.
    all_hits = cached_hits + new_hits
    return bool(all_hits), ["URLhaus match"] if all_hits else [], ("error" if fetch_failed else "ok")


def _virustotal_url_id(url: str) -> str:
    """VirusTotal URL identifier: URL-safe base64 of the URL, padding stripped."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def virustotal_check(url: str) -> tuple[bool, list[str], str]:
    """Check URL against VirusTotal API with caching and rate limiting.

    SSRF protection: URLs targeting localhost/private/reserved ranges are
    blocked before any outbound request.
    """
    if not VIRUSTOTAL_API_KEY:
        return False, [], "no_key"

    # SSRF protection
    if _check_ssrf(url):
        return False, [], "ssrf_blocked"

    cached_hit, cached_reasons, cached = THREAT_CACHE.get("virustotal", url)
    if cached:
        return bool(cached_hit), cached_reasons, "cached"

    if not RL_VT.allow():
        return False, [], "rate_limited"
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            headers = {"x-apikey": VIRUSTOTAL_API_KEY}
            # 1) Search for an existing report FIRST (instant verdict if known).
            existing = retry_sync(
                client.get,
                f"https://www.virustotal.com/api/v3/urls/{_virustotal_url_id(url)}",
                headers=headers,
                max_retries=2,
                initial_backoff=0.5,
            )
            if existing is not None and existing.status_code == 200:
                stats = existing.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            elif existing is not None and existing.status_code == 404:
                # 2) Unknown URL: submit for analysis, then read that analysis.
                response = retry_sync(
                    client.post,
                    "https://www.virustotal.com/api/v3/urls",
                    headers=headers,
                    data={"url": url},
                    max_retries=2,
                    initial_backoff=0.5,
                )
                if response is None:
                    return False, [], "error"
                response.raise_for_status()
                analysis_id = response.json().get("data", {}).get("id")
                if not analysis_id:
                    return False, [], "error"
                analysis = retry_sync(
                    client.get,
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                    headers=headers,
                    max_retries=2,
                    initial_backoff=0.5,
                )
                if analysis is None:
                    return False, [], "error"
                analysis.raise_for_status()
                stats = analysis.json().get("data", {}).get("attributes", {}).get("stats", {})
            else:
                return False, [], "error"
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious > 0 or suspicious > 0:
                reasons = [f"VirusTotal detections: malicious={malicious}, suspicious={suspicious}"]
                THREAT_CACHE.set("virustotal", url, True, reasons, VT_TTL)
                return True, reasons, "hit"
            THREAT_CACHE.set("virustotal", url, False, [], VT_TTL)
    except Exception:
        return False, [], "error"
    return False, [], "ok"


def enrich_with_threat_intel(findings: list[UrlFinding]) -> tuple[int, list[str], dict[str, str]]:
    """Enrich URL findings with threat intelligence from multiple feeds.

    SSRF-blocked URLs are recorded and do not trigger outbound requests.
    """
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

    # VirusTotal lookups are independent network calls — run in parallel
    # (bounded pool) instead of paying each round-trip sequentially.
    vt_results: dict[str, tuple[bool, list[str], str]] = {}
    if findings:
        with ThreadPoolExecutor(max_workers=min(4, len(findings))) as pool:
            for url, res in zip(urls, pool.map(virustotal_check, urls), strict=True):
                vt_results[url] = res

    vt_scored_urls: set[str] = set()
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

        vt_hit, vt_reasons, vt_status = vt_results.get(finding.url, (False, [], "error"))
        status["virustotal"] = merge_status(status.get("virustotal"), vt_status)
        if vt_hit:
            if finding.url not in vt_scored_urls:
                vt_scored_urls.add(finding.url)
                score += 45
                reasons.extend(vt_reasons)
            finding.reputation = "Known scam domain"
            finding.notes.append("Flagged by VirusTotal")

    # RDAP registration age (keyless): brand-new domains are a strong
    # phishing signal. Fail-open — unknown stays None, never fabricated.
    rdap_status = "unknown"
    for finding in findings:
        if finding.domain_age_days is not None:
            continue
        age = _domain_age_days(_extract_host(finding.url))
        if age is None:
            continue
        rdap_status = "ok"
        finding.domain_age_days = age
        if age < 30:
            score += 15
            reasons.append(f"Recently registered domain ({age} days old)")
            finding.notes.append("Recently registered domain")
            if finding.reputation == "Unknown":
                finding.reputation = "Suspicious"
    status["rdap"] = rdap_status

    return min(score, 100), list(dict.fromkeys(reasons)), status
