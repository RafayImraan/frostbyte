"""Benchmark CyberShield detection efficiency (core scoring + e2e analyze).

Core: normalize + single-pass phrase hits + patterns/highlights/heuristic
categories + URL inspection + casefile/manipulation/impact builders.
E2E: full POST /analyze via TestClient with a temp SQLite DB (no external
model/intel keys set -> heuristic path, no network calls).
Usage: python scripts/benchmark_pipeline.py
"""
import os, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
os.environ.setdefault("DATABASE_PATH", tempfile.mktemp(suffix=".db"))

from scoring import (  # noqa: E402
    build_impact_forecast, build_manipulation_map, build_threat_casefile,
    compute_phrase_hits, extract_highlights, inspect_domain, match_patterns,
    normalize_text, score_text_ai,
)

SCAM = ("Urgent: your bank noticed suspicious activity. Verify immediately at "
        "http://paypal-secure-login.xyz or your account will be suspended. "
        "Wire transfer gift card payment now, claim your prize lottery reward "
        "immediately! Connect your crypto wallet, seed phrase airdrop bitcoin eth token. ")
LONG = SCAM * 8 + ("The quick brown fox jumps over the lazy dog. Meeting at noon "
                   "tomorrow about the quarterly budget report. " * 40)
BENIGN = "Hello, lunch tomorrow at 12 with the team? Please bring the report."
URLS = ("http://paypal-secure-login.xyz", "https://www.google.com/x")

def core_scan(text: str) -> None:
    normalized = normalize_text(text)
    hits = compute_phrase_hits(normalized)
    patterns, _ = match_patterns(normalized, hits)
    highlights = extract_highlights(normalized, hits)
    score_text_ai(normalized, hits)
    findings = [inspect_domain(u) for u in URLS]
    mm = build_manipulation_map(normalized, patterns, findings, {}, highlights, phrase_hits=hits)
    cf = build_threat_casefile(normalized, patterns, findings, {}, [], highlights, phrase_hits=hits)
    build_impact_forecast(cf, mm, {}, findings)

def bench(label: str, fn, n: int) -> None:
    fn()  # warm-up (regex/cache priming)
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    ms = (time.perf_counter() - t0) / n * 1000
    print(f"{label}: {ms:.3f} ms/scan  ({n} iters)")

def main() -> None:
    print("== core scoring (shared single-pass phrase hits) ==")
    bench("short scam (284 chars) [warm cache]", lambda: core_scan(SCAM), 300)
    bench("long text (~7.6k chars) [warm cache]", lambda: core_scan(LONG), 150)
    bench("benign short (67 chars) [warm cache]", lambda: core_scan(BENIGN), 300)
    # Cold-cache: every text unique (memoization cannot help) — honest worst case.
    uniq = [SCAM + f" reference number {i} segment {i*i}." for i in range(150)]
    state = {"i": 0}
    def _cold():
        state["i"] = (state["i"] + 1) % len(uniq)
        core_scan(uniq[state["i"]])
    bench("short scam x150 unique [cold cache]", _cold, 150)
    print("== end-to-end POST /analyze (temp DB, heuristic path) ==")
    from fastapi.testclient import TestClient
    from main import app
    prize = ("Congratulations! You won $5000. Claim your reward now and send a "
             "small processing fee by gift card to release the payout.")
    from main import request_counts
    with TestClient(app) as client:
        # Reset the in-memory rate limiter periodically so 100 rapid local
        # calls are not throttled into fast 429s (which would skew timing).
        calls = {"n": 0}
        def _call():
            if calls["n"] % 50 == 49:
                request_counts.clear()
            calls["n"] += 1
            return client.post("/analyze", json={"text": prize})
        bench("e2e analyze scam text", _call, 100)

if __name__ == "__main__":
    main()
