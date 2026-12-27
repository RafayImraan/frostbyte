# CyberShield / frostbyte — Implementation Baseline

**Repository:** `RafayImraan/frostbyte`
**Live frontend:** `https://frostbyte-xfvz.vercel.app/`
**Generated:** 2026-12-10 (Phase Zero Audit)

---

## 1. Executive Summary

CyberShield is a final-year project comprising three runtime surfaces:

- **`server/`** — FastAPI Python backend (content analysis, threat scoring, manipulation mapping, impact forecasting, history storage, explanation generation)
- **`client/`** — Next.js + React frontend (analyzer UI, results console, campaign command center, landing experience)
- **`extension/`** — Chrome Extension (Manifest V3) (page scanning, suspicious signal highlighting, form submission guarding, intervention panel)

The project implements real-time scam detection combining AI-assisted text analysis, URL/domain intelligence, behavioral page inspection, psychological manipulation mapping, attacker intent reconstruction, and in-browser intervention.

---

## 2. Existing Features Inventory

### 2.1 Backend (`server/`)

| Feature | Status | Notes |
|---------|--------|-------|
| FastAPI app with CORS, rate limiting, auth middleware | Working | `main.py`; auth bypass if `API_KEY` not set |
| Pydantic request/response models | Working | `models.py` |
| Scoring: pattern matching, risk scoring, casefile generation | Working | `scoring.py`; heuristic-based |
| AI model integration (HuggingFace/OpenAI) | Heuristic fallback | `ai.py`; model integration conditional on API keys |
| Threat intelligence (URLhaus, VirusTotal, OpenPhish, PhishTank) | Partially disabled | `threat_intel.py`; URLhaus/VT require API keys; OpenPhish/PhishTank stubbed as "disabled" |
| SQLite history storage | Working (ephemeral) | `db.py`; data lost on Vercel redeploy |
| Analysis pipeline (`pipeline.py`) | Working | Connects scoring, AI, threat intel, storage |
| API routes (`routes.py`) | Working | `/analyze`, `/scan-url`, `/scan-page`, `/history`, `/metrics`, `/export`, `/report`, `/explain` |
| Database schema migrations | Working (naive) | `db.py:init_db`; column-existence checks |
| Rate limiting | In-memory, per-IP | `main.py:rate_limit_middleware`; not distributed-aware |
| Health check | Working | `/health` endpoint |
| Authentication | Conditional | `main.py:auth_middleware`; only active if `API_KEY` set |
| CSRF protection | Conditional | `main.py:csrf_middleware`; broken if `EXTENSION_ID` not set |
| CSV/JSON export | Working | `/export` and `/export/{scan_id}` |
| Metrics endpoint | Working | `/metrics`; counts High-risk scans |
| Report submission | Working | `/report` endpoint |
| Explain endpoint | Working | `/explain`; OpenAI fallback available |

### 2.2 Frontend (`client/`)

| Feature | Status | Notes |
|---------|--------|-------|
| Next.js app with React 18 | Working | `next.config.mjs`; `npm run dev` |
| Tailwind CSS styling | Working | `tailwind.config.ts` |
| Vitest test suite | Working | `client/__tests__/`; 2 test files |
| API client (`lib/api.ts`) | Working | `getApiBaseUrl`, `analyzeMessage`, `fetchHistory`, `fetchScan`, `saveLatest`, `getLatest`, `getHistory` |
| RiskMeter component logic | Working | `components.test.ts`; gradient class selection |
| ThreatFeedStatus badge logic | Working | `components.test.ts`; status style mapping |
| API base URL configuration | Working | `NEXT_PUBLIC_API_BASE_URL` env var |
| LocalStorage redaction | Working | `saveLatest` redacts `input` to `[redacted]` |
| History normalization | Working | `getHistory` fills missing defaults |
| Campaign command center | Partially implemented | UI exists; backend campaign clustering not persisted |

### 2.3 Browser Extension (`extension/`)

| Feature | Status | Notes |
|---------|--------|-------|
| Manifest V3 | Working | `manifest.json`; permissions: `storage`, `activeTab`, `tabs`, `alarms`, `contextMenus` |
| Content script (`content.js`) | Working | DOM inspection, form monitoring, behavior signal collection |
| Background service worker (`background.js`) | Working | API calls, alarm scheduling, storage management |
| Page scanning (heuristic + backend) | Working | `SCAN_PAGE` message flow; local heuristic fallback |
| Intervention panel | Working | `showInterventionPanel`; shows archetype, risk, manipulation, impact forecast, safe alternative |
| Form submission guard | Working | `attachSubmitGuard`; blocks on High risk only |
| Suspicious TLD/URL highlighting | Working | `highlightPage`; marks phrases, adds cyber-links |
| Bank impersonation language detection | Working | `collectBehaviorSignals`; detects pressure phrases |
| Crypto wallet detection | Working | Regex-based detection in page text |
| Context menu integration | Working | `chrome.contextMenus.create` |
| Feed refresh alarm | Working | `chrome.alarms.create` on install |
| API base override | Working | `getApiBase()` reads from `chrome.storage.sync` |
| Accessibility (aria, focus) | Not implemented | No `role="dialog"`, no focus trapping, no escape handler |

### 2.4 Tests

| Test Suite | Status | Coverage |
|------------|--------|----------|
| Backend `test_api.py` | Passing (11 tests) | `/analyze`, `/scan-url`, `/history`, `/metrics`, `/report`, `/explain` |
| Backend `test_scoring.py` | Passing (142 tests total) | Pattern matching, URL inspection, risk scoring, behavior bonus, casefiles, manipulation maps, impact forecasts, AI scoring |
| Client Vitest | Passing | API base URL, analyze message, fetch history, fetch scan, save/latest, history, risk meter, threat feed badges |
| Extension `test.js` | Passing (unit functions extracted) | `localHeuristicScan`, `riskRank`, `collectBehaviorSignals` |

### 2.5 Environment Configuration

| Variable | Required? | Default/Notes |
|----------|-----------|---------------|
| `API_KEY` | Conditional | If unset, all endpoints unauthenticated (production: fatal) |
| `EXTENSION_ID` | Recommended | Affects CSRF origin regex |
| `VIRUSTOTAL_API_KEY` | Optional | Threat intel integration |
| `URLHAUS_API_KEY` | Optional | Threat intel integration |
| `MODEL_API_URL` | Optional | External ML model |
| `MODEL_API_KEY` | Optional | External ML model |
| `OPENAI_API_KEY` | Optional | Explain endpoint fallback |
| `NEXT_PUBLIC_API_BASE_URL` | Recommended | Frontend API target |
| `CORS_ALLOW_ORIGINS` | Recommended | Merges defaults + configured |
| `VERCEL` | Detected | Affects DATA_DIR path |
| `CYBERSHIELD_DATA_DIR` | Recommended | For persistent storage on Vercel |
| `RATE_LIMIT_PER_MINUTE` | Recommended | 60/minute (in-memory) |

### 2.6 Deployment

| Target | Status | Notes |
|--------|--------|-------|
| Local (Docker Compose) | Configurable | `docker-compose.yml`; server on 8000, client on 3000 |
| Vercel (frontend) | Working | Root dir `client/`; env vars must be set |
| Vercel (backend) | Working | Root dir `server/`; `app.py` as entrypoint |
| SQLite on Vercel | Ephemeral | Data lost on redeploy; warned in docs |
| Docker images | Built | `server/Dockerfile`, `client/Dockerfile` |

### 2.7 Known Defects & Risks (from earlier audit)

1. **API_KEY authentication optional in production** — all endpoints unauthenticated if key not set
2. **CORS/origin mismatch** — `manifest.json` host_permissions (`frostbyte-two.vercel.app`) vs `config.py` defaults (`frostbyte-xfvz.vercel.app`)
3. **SQLite ephemeral on Vercel** — scan history vanishes on redeploy
4. **Rate limiting in-memory** — not distributed-aware
5. **Form guard only blocks High risk** — Medium risk credential harvesting forms not intercepted
6. **Threat feeds disabled** — `/feeds/status` and `/feeds/refresh` return `{"feeds_disabled": true}` / `{"status": "disabled"}`
7. **Brand matching substring false positives** — `brand in domain_lower` matches "pay" inside "payment"
8. **Fuzzy pattern matching `\b` bug** — word boundaries don't work with `\s+` between phrase tokens
9. **Score normalization inconsistency** — `score_text_ai` clamps `safe` separately then normalizes, producing unreliable category sums
10. **No SSRF protection** — submitted URLs not validated against localhost/private-IP/metadata endpoints
11. **No user-level authorization** — global API key; no user accounts, ownership checks, or role-based access
12. **`total_risk_saved` misleading** — sums `risk_score` across all scans without meaningful interpretation
13. **Hardcoded attacker archetypes** — casefile archetypes are rule-assigned, not trained predictive intelligence
14. **No campaign persistence** — no stored campaign clustering across restarts
15. **Extension accessibility gaps** — no aria labels, focus trapping, or escape-key handling in intervention panel
16. **Domain inspection blind spots** — URLs without scheme, IP addresses not handled; substring brand matches
17. **Explain endpoint fragile** — if `reasons` missing, fallback may throw TypeError
18. **No backup/restore for SQLite** — if DB corrupt, user must delete and restart
19. **No monitoring/alerting** — beyond `/health` endpoint
20. **Duplicate env vars** — `VERCEL_CLIENT_URL` in config.py not aligned with extension permissions

### 2.8 Architecture Diagram (High-Level)

```
+----------------+     HTTPS     +------------------+     HTTPS     +-------------------+
|  Browser       |  <---------->  |  Chrome Extension|  <----->     |  FastAPI Server   |
|  (Next.js UI)  |               |  (content.js)    |  POST/GET    |  (main.py)        |
+----------------+               +------------------+               +-------------------+
        ^                           ^                           ^
        |                           |                           |
        |  POST /analyze            |  POST /scan-page          |  SQLite at data/
        |                           |                           scan_history.db
        |                           v                           v
        |                    +----------------+        +---------------------+
        |                    |  Next.js       |        |  Threat Intelligence|
        |                    |  Client        |        |  (URLhaus, VirusTotal,|
        |                    |  (localhost:3000)|       |   OpenPhish, PhishTank)|
        +-------------------->|                +--------+---------------------+