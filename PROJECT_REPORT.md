# CyberShield / frostbyte Project Report

**Report date:** 2026-12-11  
**Repository:** `C:\Users\HomePC\frostbyte`  
**Branch:** `main`  
**Latest commit:** `3c17233 fix: restore deployed API connectivity`  
**Project name:** CyberShield (repository name: frostbyte)  
**Primary stack:** FastAPI / Python, Next.js 14 / React / TypeScript / Tailwind, Chrome Manifest V3

---

## 1. Executive Summary

CyberShield is a scam detection and intervention platform aimed at phishing, impersonation, payment fraud, and wallet-drain attacks. It combines text and URL risk analysis, behavioral page signals, psychological manipulation mapping, threat-feed enrichment, campaign tracking, and browser-side intervention.

The system is organized around three runtime surfaces:

1. `server/` - FastAPI analysis API and persistence layer.
2. `client/` - Next.js analyzer, casefile console, campaign/history view, and landing experience.
3. `extension/` - Chrome MV3 extension intended to scan pages, highlight suspicious content, guard form submissions, and show an intervention panel.

The backend is functional and currently testable. A fresh run of the backend suite collected and passed 178 tests. The extension's extracted pure-function tests pass 17/17. The frontend previously passed TypeScript checking and a production build, although the local Vitest and ESLint toolchain is currently broken by dependency-installation issues.

The most important findings are:

- The current source tree contains a confirmed Vercel startup defect: `server/config.py` references an undefined `logger` when `VERCEL=1` and `CYBERSHIELD_DATA_DIR` is not set.
- The extension manifest does not declare a content script, even though the background worker and documentation assume one exists.
- The extension form guard references an undefined `result` variable and will fail when a dynamically added form is submitted.
- The popup contains a duplicate `report-admin` click handler that references undefined `data`.
- The `/feeds/refresh` endpoint can raise `ModuleNotFoundError: No module named 'server'` when the app is run from `server/`.
- Production authentication requirements and client/extension authentication support are inconsistent: the server requires `API_KEY` in production, the web client has no UI for supplying one, and the extension sends no `Authorization` header.
- Documentation claims about test counts and extension verification do not fully match the current repository state.

This report documents the current implementation, verified behavior, deployment model, security posture, and known issues. It does not commit, push, or deploy anything.

---

## 2. Scope and Method

This report is based on:

- Static review of the repository structure and source files.
- Review of existing project documentation under `docs/`.
- Direct test execution in the current workspace.
- A limited API smoke test using FastAPI's `TestClient`.
- Review of deployment configuration for Docker and Vercel.

This report is not a penetration test, a production load test, or an independent model evaluation. No live user data was used. Browser-level visual validation and live Chrome extension validation were not performed.

---

## 3. Product Overview

### 3.1 Problem Space

CyberShield targets scams that depend on persuasion and trust rather than purely technical exploits, including:

- Phishing and credential harvesting.
- Bank, brand, and authority impersonation.
- Payment fraud and gift-card scams.
- Crypto wallet-drain and seed-phrase attacks.
- Fake prizes, rewards, and investment lures.
- Tech-support, romance, job, and invoice fraud patterns.

### 3.2 Product Goals

- Detect suspicious language and URLs in real time.
- Explain what the attacker is trying to obtain.
- Identify the psychological pressure tactics in use.
- Forecast the likely next move and potential damage.
- Provide a safer immediate response.
- Intervene in the browser before a risky form submission.
- Preserve scan history and support campaign-level intelligence.

### 3.3 Intended Users

- Individual users checking suspicious messages or links.
- Security-conscious users who want an in-browser warning layer.
- Analysts or administrators reviewing scan history and campaign clusters.
- Student/final-year-project evaluators reviewing the implementation and verification evidence.

---

## 4. System Architecture

### 4.1 High-Level Diagram

```text
Browser extension  ───────────────┐
                                  ▼
Next.js client  ───────────> FastAPI server ───────────> External model API
                                  │
                                  ├──────────> URLhaus / VirusTotal
                                  │
                                  └──────────> SQLite
                                               ├── scans
                                               ├── reports
                                               └── campaigns
```

### 4.2 Runtime Surfaces

| Surface | Stack | Responsibility |
|---|---|---|
| `server/` | Python, FastAPI, Pydantic, SQLite | Analysis pipeline, scoring, casefile generation, enrichment, persistence, auth, rate limiting |
| `client/` | Next.js 14, React 18, TypeScript, Tailwind | Landing page, analyzer, results console, history/campaign view, client-side normalization and local storage |
| `extension/` | Chrome Manifest V3, JavaScript | Page inspection, local heuristic fallback, highlighting, intervention UI, form guard, API calls, polling |

### 4.3 Trust Boundaries

- The browser client and extension are untrusted clients.
- The FastAPI server is the trust boundary for validation, scoring, persistence, and outbound threat-intelligence requests.
- External model and threat-intelligence providers are third-party data processors.
- SQLite is local to the server process and does not provide multi-user isolation or durable serverless storage by itself.

---

## 5. Frontend

### 5.1 Routes and Pages

| Route | File | Purpose |
|---|---|---|
| `/` | `client/app/page.tsx` | Platform landing page with product positioning, feature categories, workflow, and calls to action |
| `/analyze` | `client/app/analyze/page.tsx` | Suspicious-content intake, sample phishing templates, consent control, and analysis submission |
| `/results` | `client/app/results/page.tsx` | Threat casefile, risk metrics, reasoning signals, manipulation map, impact forecast, feed status, and explanation generation |
| `/history` | `client/app/history/page.tsx` | Campaign command-center style view of scan history, metrics, and client-side clusters |
| `/error.tsx` | `client/app/error.tsx` | Application error boundary |
| `/not-found.tsx` | `client/app/not-found.tsx` | 404 page |
| `/robots.txt` | `client/app/robots.ts` | Robots metadata |
| `/sitemap.xml` | `client/app/sitemap.ts` | Sitemap metadata |

### 5.2 Landing Page

The landing page presents:

- A dark cyber-defense visual identity.
- Brand mark and primary navigation.
- Hero messaging around real-time detection and intervention.
- Feature categories for detection, intervention, and intelligence.
- Product workflow and console preview.
- Calls to action for the analyzer.
- Footer content and legal/product links, where present.

The design uses a dark base with lime, cyan, emerald, and rose accents. The page uses `Space Grotesk` for display text and `Inter` for body text, with a skip-to-content link for accessibility.

### 5.3 Analyzer Flow

`/analyze` is a client component with:

- A 10,000-character limit matching the backend's `AnalyzeRequest` validator.
- Three built-in samples: authority fraud, prize funnel, and wallet drain.
- A consent checkbox enabled by default.
- Client-side validation for empty and over-limit input.
- `analyzeMessage(message.trim(), consent)` call.
- `saveLatest(result, consent)` before routing to `/results`.
- An error alert and loading state.

The consent control states that disabling consent prevents the original content from being preserved in scan history. The backend still stores the scan result with the input redacted when consent is false.

### 5.4 Results Console

`/results` is a client component that:

- Loads the latest result from local storage or in-memory state.
- Shows an empty state when no result is available.
- Polls `GET /scan/{id}` every 3,500 ms while `scan_status === "pending"`.
- Saves updated results back to local storage.
- Displays scan status, risk level, probability, risk score, confidence, category signals, patterns, highlighted phrases, URL findings, feed statuses, and AI provider/model.
- Displays the threat casefile: archetype, victim persona, operator tactic, attack stage, next move, possible outcome, narrative, immediate actions, campaign signature, and mutation risk.
- Displays manipulation-map scores for fear, urgency, authority, greed, trust, and confusion.
- Displays impact forecast: primary target, likely damage, loss window, intervention message, safe alternative, and escalation path.
- Supports generating a reporting-ready explanation through `/explain`.
- Normalizes missing fields to safe defaults.

### 5.5 History and Campaign View

`/history` is called the Campaign Command Center. It:

- Fetches `GET /history` and falls back to local storage on failure.
- Fetches `GET /metrics` for blocked-this-week, cumulative-risk-saved, and top-report metrics.
- Builds client-side clusters by grouping scans by `threat_casefile.archetype`.
- Shows cluster counts, average risk, campaign signatures, and recent scans.
- Does not currently render the backend's `campaigns` table or campaign IDs directly.

### 5.6 API Client and Local State

`client/lib/api.ts` provides:

- `analyzeMessage`, `fetchHistory`, `fetchScan`.
- Base URL resolution through `NEXT_PUBLIC_API_BASE_URL`.
- Development fallback to `http://localhost:8000`.
- Production fallback to `https://frostbyte-two.vercel.app`.
- Authorization header loading from `localStorage` key `cybershield-api-key`.
- `saveLatest`, `getLatest`, `getHistory`.
- 24-hour TTL for latest-result local storage.
- Input redaction before local storage.
- Normalization of missing response fields, including `analysis_mode` defaulting to `"unknown"`.

Important limitations:

- There is no visible UI for setting the API key, despite `setApiKey` existing in `lib/api.ts`.
- `client/.env.example` mentions `NEXT_PUBLIC_API_KEY`, but `lib/api.ts` does not read it.
- The history page fetches `/metrics` without the configured authorization headers.
- Results depend on local storage, so `/results` shows the empty state in a fresh browser session unless a scan is run first.

---

## 6. Backend

### 6.1 Application Entry Points

| File | Purpose |
|---|---|
| `server/main.py` | FastAPI application, lifespan, middleware, health route, route registration |
| `server/app.py` | Vercel serverless entrypoint, importing `main.app` |
| `server/vercel.json` | Vercel build and catch-all route configuration |
| `server/Dockerfile` | Container entrypoint using `uvicorn app:app` |

The API identifies itself as `AI CyberShield API`, version `0.2.0`.

### 6.2 Startup and Lifespan

On startup, `main.py`:

- Checks whether `API_KEY` is configured.
- In production, refuses to start without an API key by raising `RuntimeError`.
- In development, logs a warning and allows unauthenticated access.
- Calls `init_db()` to create or migrate SQLite tables.

Production is detected when `VERCEL == "1"` or `ENVIRONMENT=production`.

### 6.3 Middleware Stack

The application applies the following HTTP middleware:

1. **Rate limiting**
   - Per-client-IP sliding window.
   - Default 60 requests per minute.
   - In-memory only.
   - Returns HTTP 429 when exceeded.
   - Periodically removes stale IP records.

2. **Security headers**
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `X-XSS-Protection: 1; mode=block`
   - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
   - `Referrer-Policy: strict-origin-when-cross-origin`

3. **CSRF/origin checking**
   - Applies to `POST`, `PUT`, `DELETE`, and `PATCH`.
   - Checks `Origin`, then falls back to `Referer`.
   - Exempts documentation and health routes.
   - Rejects disallowed origins with HTTP 403.

4. **Bearer authentication**
   - Active only when `API_KEY` is configured.
   - Skips docs and `/health`.
   - Requires `Authorization: Bearer <key>`.
   - Uses `secrets.compare_digest` for timing-safe comparison.
   - Returns HTTP 401 on missing or invalid credentials.

### 6.4 Analysis Pipeline

The primary pipeline is `pipeline.analyze_text_and_urls()`.

```text
Input text / URL / page content
        │
        ▼
normalize_text()
match_patterns()
extract_urls()
inspect_domain() for each URL
score_urls()
external model scoring or heuristic fallback
compute_risk_score()
compute_behavior_bonus()
build threat casefile
build manipulation map
build impact forecast
store scan
track campaign
queue background threat-intelligence enrichment
        │
        ▼
Immediate API response
```

#### Pattern Detection

`scoring.match_patterns()` checks categories with weighted keyword groups:

| Category | Weight |
|---|---:|
| Urgency | 18 |
| Reward bait | 16 |
| Authority impersonation | 14 |
| Financial request | 20 |
| Crypto scam | 20 |
| Tech support scam | 16 |
| Romance scam | 14 |
| Job fraud | 14 |
| Invoice fraud | 16 |
| Impersonation | 12 |
| Confirmation seeking | 14 |

The pattern score is capped at 100. Multi-word phrases support a flexible whitespace pattern, so word insertion between phrase tokens can still match.

#### URL Inspection

`scoring.inspect_domain()` performs lightweight local checks:

- Suspicious TLDs such as `.xyz`, `.top`, `.click`, `.live`, `.icu`.
- Known URL shorteners.
- Credential-harvesting keywords in the domain (`login`, `verify`, `secure`).
- Brand impersonation using boundary-aware brand matching.
- Known bad domains from the local constants list.
- Heuristic domain-age values for display only.

`scoring.score_urls()` adds:

- 35 points for a known scam domain.
- 20 points for a suspicious domain.
- 20 points for high phishing similarity.
- 10 points for a shortened URL.
- Capped at 100.

#### AI and Heuristic Scoring

The server attempts external model inference when both `MODEL_API_URL` and `MODEL_API_KEY` are set. `ai.score_text_model_api()` sends the text to a HuggingFace-compatible endpoint and maps labels into:

- `safe`
- `spam`
- `phishing`
- `financial_scam`
- `crypto_scam`

If the model is unavailable, returns an invalid response, times out, or errors, the pipeline falls back to `scoring.score_text_ai()`.

`analysis_mode` records one of:

| Mode | Meaning |
|---|---|
| `ml-model` | External model used without heuristic fallback |
| `heuristic-fallback` | Heuristic scoring used |
| `ml-with-heuristic` | Model was available but heuristic fallback was used |
| `unknown` | No mode could be determined |

#### Risk Aggregation

`compute_risk_score()` uses:

```text
weighted = AI primary score * 100 * 0.4
         + pattern score * 0.2
         + URL/behavior score * 0.4
```

The result is clamped to 0-100. A behavior bonus of up to 55 points is then added, with the final risk score clamped to 100.

`scam_probability` is:

```text
max(AI primary score * 100, risk score * 0.9)
```

`effective_risk_level()` returns `Low` below 45, `Medium` from 45 to 74, and `High` at 75 or above, with the probability-derived level able to override a lower score-derived level.

#### Explainability Outputs

The pipeline generates:

- **Reasons** from matched patterns, URL findings, and behavior signals.
- **Threat casefile**: archetype, target persona, tactic, stage, next move, outcome, narrative, actions, signature, mutation risk.
- **Manipulation map**: fear, urgency, authority, greed, trust, confusion, pressure points, summary.
- **Impact forecast**: target, damage, loss window, intervention message, safer alternative, escalation path.
- **Confidence band**: heuristic range and confidence value, explicitly not a calibrated probability interval.

### 6.5 Threat Intelligence

`server/threat_intel.py` supports:

- URLhaus URL lookups.
- VirusTotal URL analysis.
- OpenPhish and PhishTank stubs that currently return disabled/empty results.
- In-memory TTL caching.
- Per-provider token-bucket rate limiting.
- Retry logic through `server/retry.py`.
- SSRF filtering before outbound requests.

Current provider behavior:

| Provider | Current State |
|---|---|
| URLhaus | Implemented, with optional API key |
| VirusTotal | Implemented, requires API key |
| OpenPhish | Stub returning `disabled` |
| PhishTank | Stub returning `disabled` |

`/feeds/status` reports `openphish` and `phishtank` as `"available"` even though the underlying functions are stubs. This is inconsistent with the actual enrichment behavior.

### 6.6 Persistence

SQLite is used through `server/db.py`.

Tables:

| Table | Purpose |
|---|---|
| `scans` | Analysis results and enrichment state |
| `reports` | User-submitted URL reports |
| `campaigns` | Campaign records and similarity evidence |

`scans` columns include:

- Identity: `id`, `created_at`
- Input and scoring: `input`, `scam_probability`, `risk_score`, `risk_level`
- Evidence: `categories`, `reasons`, `patterns`, `url_findings`, `highlights`
- Enrichment: `threat_intel_status`, `scan_status`, `ai_provider`, `ai_model`
- Outputs: `confidence`, `behavior_signals`, `threat_casefile`, `manipulation_map`, `impact_forecast`

JSON-like values are stored as text and decoded on read. Schema migrations add missing known-safe columns. If database initialization fails, `DATABASE_AVAILABLE` becomes false and the service continues without persistent history.

Data location:

- Explicit `DATABASE_PATH` if set.
- Explicit `CYBERSHIELD_DATA_DIR` if set.
- Vercel fallback: `/tmp/cybershield-data`, which is ephemeral.
- Local fallback: `server/data/`.

### 6.7 Campaign Intelligence

`server/campaign_intel.py` provides:

- Deterministic campaign IDs derived from a SHA-256 hash of normalized text.
- Feature extraction from words and 2-3 word phrases.
- Overlap-based similarity capped at 1.0.
- Campaign persistence in SQLite.
- Campaign metrics.

Important limitations:

- Campaign IDs are based on the full normalized text, so slightly modified scam messages become separate campaigns.
- Similarity is computed but not used to merge similar campaigns.
- sklearn TF-IDF imports were previously present but not used for actual clustering.
- The campaign system is therefore closer to exact-text fingerprinting than true similarity clustering.

### 6.8 Explanation Generation

`server/ai.py` supports `POST /explain`:

- If `OPENAI_API_KEY` is configured, calls the OpenAI Responses API through `retry_async`.
- If no key or any request failure occurs, returns a deterministic fallback explanation based on risk level, probability, and reasons.
- `reasons` is optional in `ExplainRequest`, so clients may omit it.

---

## 7. API Reference

### 7.1 Endpoint Summary

| Method | Path | Auth | Request | Response | Notes |
|---|---|---|---|---|---|
| `POST` | `/analyze` | Bearer if configured | `{ text, consent? }` | `AnalyzeResponse` | Main text analysis endpoint; 10,000-character limit |
| `POST` | `/scan-url` | Bearer if configured | `{ url, consent? }` | `ScanResponse` | URL must be `http://` or `https://`; 2,000-character limit |
| `POST` | `/scan-page` | Bearer if configured | `{ url, content, signals?, consent? }` | `ScanResponse` | 50,000-character content limit; behavior signals merged into analysis |
| `GET` | `/history` | Bearer if configured | `limit`, `offset` | `AnalyzeResponse[]` | Default 50, max 200 |
| `GET` | `/scan/{scan_id}` | Bearer if configured | Path ID | `AnalyzeResponse` | 404 if unavailable or not found |
| `GET` | `/feeds/status` | Bearer if configured | None | Provider status object | Reports stubs as available |
| `POST` | `/feeds/refresh` | Bearer if configured | None | Status object | Currently broken when run from `server/` due to `server.threat_intel` import |
| `POST` | `/report` | Bearer if configured | `{ url, source?, notes? }` | `{ status: "ok" }` | Stores URL report |
| `POST` | `/explain` | Bearer if configured | `{ text, reasons?, risk_level, scam_probability }` | `{ explanation }` | OpenAI or deterministic fallback |
| `GET` | `/metrics` | Bearer if configured | None | Metrics object | Base metrics plus campaign metrics |
| `GET` | `/export` | Bearer if configured | `format=json|csv` | JSON array or CSV | Up to 500 scans |
| `GET` | `/export/{scan_id}` | Bearer if configured | `format=json|csv` | JSON object or CSV | Single scan |
| `GET` | `/health` | Exempt | None | `{ status, version }` | Always available |

### 7.2 Error Semantics

| Status | Cause |
|---|---|
| 401 | Missing or invalid bearer token when `API_KEY` is configured |
| 403 | Disallowed origin/referer on a mutating request |
| 404 | Missing scan or unavailable database |
| 422 | Pydantic validation failure |
| 429 | Per-IP rate limit exceeded |
| 500 | Unhandled server error; response body is generic |

### 7.3 Request Validation

- Analyze text: maximum 10,000 characters.
- Scan URL: maximum 2,000 characters and must use `http://` or `https://`.
- Scan page content: maximum 50,000 characters.
- Scan page URL: maximum 2,000 characters; scheme is not validated in `ScanPageRequest`.
- History pagination: `limit` 1-200, `offset` 0 or greater.
- Export format: JSON or CSV.

### 7.4 Response Model Notes

`AnalyzeResponse` includes `analysis_mode`.

`ScanResponse`, returned by `/scan-url` and `/scan-page`, does not include `analysis_mode`. The web client normalizes missing values to `"unknown"`; the extension receives scan responses without an explicit analysis mode.

---

## 8. Data Flows

### 8.1 Web Text Analysis

```text
User enters text on /analyze
        │
        ▼
POST /analyze { text, consent }
        │
        ▼
Pipeline normalizes, scores patterns, extracts URLs, checks domains,
attempts model inference, falls back to heuristic if needed,
computes risk, builds casefile/manipulation/impact,
stores scan, tracks campaign.
        │
        ▼
Response returned; background enrichment may run if URLs are pending.
        │
        ▼
Client saves latest result to local storage and routes to /results.
        │
        ▼
Results page loads casefile and polls /scan/{id} while pending.
```

### 8.2 URL Scan

```text
POST /scan-url { url, consent }
        │
        ▼
Pipeline analyzes the URL string as input and forces URL inspection.
        │
        ▼
ScanResponse returned with URL-specific findings and enrichment state.
```

### 8.3 Page Scan

```text
Extension collects page URL, visible text, and behavior signals.
        │
        ▼
POST /scan-page { url, content, signals, consent? }
        │
        ▼
Pipeline combines URL and page text, adds behavior signals,
scores content, builds casefile, stores result.
        │
        ▼
ScanResponse returned to extension.
```

### 8.4 Background Enrichment and Polling

```text
Response with URLs and pending feed state
        │
        ▼
Background task calls enrich_with_threat_intel()
        │
        ├── URLhaus
        └── VirusTotal
        │
        ▼
update_scan() persists updated status and risk adjustments
        │
        ▼
Client/extension polls /scan/{id} until scan_status is no longer pending.
```

### 8.5 Consent and Redaction

- Consent true: input is stored in scan history.
- Consent false: `redact_response()` replaces `input` with `[redacted]` before storage.
- The client also redacts input before writing the latest result and history to local storage.
- Consent does not prevent the analysis request from reaching the backend or external providers when those integrations are configured.

---

## 9. Browser Extension

### 9.1 Declared Manifest

`extension/manifest.json` declares:

- Manifest version 3.
- Name: AI CyberShield.
- Version: `0.2.0`.
- Background service worker: `background.js`.
- Popup: `popup.html`.
- Permissions: `storage`, `activeTab`, `tabs`, `alarms`, `contextMenus`.
- Host permission: `https://frostbyte-two.vercel.app/*`.

It does **not** declare:

- `content_scripts`.
- `scripting` permission.
- Local API host permission for `http://localhost:8000/*`.

### 9.2 Background Worker

`extension/background.js` implements:

- API base default: `https://frostbyte-two.vercel.app`.
- Optional API base override via `chrome.storage.sync` key `apiBase`.
- Retry with exponential backoff for failed requests.
- `POST /scan-page`, `POST /scan-url`, `GET /scan/{id}`, `POST /feeds/refresh`, `GET /feeds/status`.
- Per-tab latest result storage.
- Risk ranking so higher-risk or pending results replace lower-risk results.
- Scan throttling with a 12-second minimum interval per tab.
- Alarm-based polling for pending scans.
- Context-menu scan entry.
- Periodic feed refresh every 5 minutes.
- Message handling for `LOCAL_SCAN_RESULT`, `REQUEST_SCAN`, `FORCE_SCAN`, and `SCAN_PAGE`.

When `scanTab()` is invoked, it sends `{ type: "REQUEST_SCAN" }` to the tab. If no receiver exists, it falls back to `scanUrl({ url })`.

### 9.3 Content Script

`extension/content.js` implements, if it is loaded:

- Behavior-signal collection:
  - Form count.
  - Password, email, OTP, and hidden-input counts.
  - Popup/overlay count.
  - Meta-refresh detection.
  - Wallet-address detection.
  - Bank-impersonation language.
- Local heuristic scoring when the backend is unavailable.
- Page text extraction capped at 2,200 characters.
- Suspicious-phrase highlighting.
- Suspicious-link styling.
- High-risk banner.
- Intervention panel with accessible dialog markup and focus trap.
- Dynamic form monitoring through `MutationObserver`.
- Form-submit interception for credential, OTP, hidden-field, or high-risk flows.
- Message listeners for `SCAN_UPDATED` and `REQUEST_SCAN`.

### 9.4 Popup

`extension/popup.js` implements:

- Current-tab lookup.
- Automatic scan request on popup open.
- Risk level derivation from probability.
- Probability, feed status, confidence, casefile, next move, intervention, and reasons display.
- Copy-report and report-to-admin actions.
- Auto-block and theme controls.
- Scan-update and scan-error message handling.
- Feed status display.

### 9.5 Actual Loading Behavior

Because `manifest.json` declares no `content_scripts` and no `scripting` permission, Chrome does not automatically inject `content.js` into pages.

Consequences:

- `background.js` still calls `chrome.tabs.sendMessage(tabId, { type: "REQUEST_SCAN" })`, but there is normally no content-script listener.
- The background falls back to `POST /scan-url`, which scans only the URL and does not collect page text or behavior signals.
- The documented page-scanning, highlighting, form-guard, and intervention-panel behavior is not reachable on normal page loads without manually injecting the content script.
- The architecture and security documents claim content scripts are initialized, but the manifest does not support that claim.

### 9.6 Extension Defects

1. **Undefined `result` in dynamic form guard**

   `extension/content.js` line 217 references `result.behavior_signals` inside `attachSubmitGuardForNode()`. There is no `result` parameter or lexical binding in that function. Submitting a dynamically added form can raise a `ReferenceError`, and the guard may not block the submission.

2. **Duplicate popup handler**

   `extension/popup.js` registers two separate click handlers for `report-admin`. The second handler references an undefined `data` variable and attempts to initialize auto-block/theme controls. Clicking the report-admin button can throw a `TypeError`.

3. **No extension authentication header**

   Background requests send only `Content-Type: application/json`. If the backend has `API_KEY` configured, extension requests receive HTTP 401.

4. **Local development host permission**

   The manifest only allows the deployed API host. Scanning a local backend requires editing the host permission, as noted in the README.

5. **Extension test coverage is not runtime coverage**

   The 17 extension tests exercise extracted pure functions such as local heuristics, risk ranking, and behavior-signal collection. They do not load the extension in Chrome or exercise manifest loading, service-worker lifecycle, content-script injection, form interception, or popup event handlers.

---

## 10. Security and Privacy

### 10.1 Strengths

- SSRF filtering is applied before URLhaus and VirusTotal requests.
- Blocked address checks cover IPv4 loopback, private, link-local, reserved ranges, and IPv6 loopback, link-local, and unique-local ranges.
- Text and content length limits are enforced with Pydantic validators.
- URL scheme validation is enforced for `/scan-url`.
- API key enforcement prevents a production deployment from starting without authentication.
- Bearer token comparison is timing-safe.
- CORS and CSRF origin checks are present.
- Security headers are set on backend responses.
- Frontend sets its own security headers, including a CSP.
- Per-IP rate limiting is present.
- Input is redacted before storage when consent is false.
- Threat-intelligence API keys are read from environment variables, not committed by the application code.
- The LLM explanation path has a deterministic fallback and does not require an OpenAI key.

### 10.2 Weaknesses and Gaps

| Area | Issue |
|---|---|
| API authentication | Single global API key, no users, roles, sessions, scan ownership, or per-user permissions |
| Client auth integration | Web client has no UI for setting the API key; `/metrics` fetch omits auth headers |
| Extension auth integration | Extension sends no bearer token, so it cannot use a production API that requires `API_KEY` |
| CORS | With `EXTENSION_ID` unset, the regex `^chrome-extension://` is used as a full-match pattern and does not actually match a real extension origin; the warning calls it a wildcard |
| Rate limiting | In-memory only; ineffective across multiple Vercel instances or restarts |
| CSRF | Origin/referer checks only; no token binding |
| CSP | Frontend CSP allows `'unsafe-inline'` and `'unsafe-eval'` for scripts; this weakens XSS protection |
| API key storage | Client reads a bearer key from `localStorage`, which is accessible to injected scripts |
| SSRF | DNS resolution to private IPs, DNS rebinding, and redirect-to-private-IP scenarios are not handled |
| SSRF parsing | Malformed URLs and non-HTTP schemes are conservatively not blocked by the SSRF helper |
| Threat feeds | OpenPhish and PhishTank are stubs; status reporting overstates availability |
| Persistence | Vercel `/tmp` is ephemeral; SQLite is not suitable for multi-instance production |
| Scan history | `/history` and export endpoints expose all scans to any authenticated caller |
| Consent scope | Consent controls storage, not transmission to backend, model API, or threat feeds |
| Extension permissions | `tabs` is broad; host permissions are production-only |
| Extension verification | Manifest/content-script wiring and browser runtime behavior are not validated |

### 10.3 Privacy Notes

- Scan text may contain personal or sensitive information.
- If a scan contains URLs and enrichment is pending, URLs may be sent to URLhaus and VirusTotal when configured.
- If an external model is configured, text may be sent to that model provider.
- If OpenAI explanation is configured, the text and reasons are sent to OpenAI.
- The client redacts input before local storage, but other result fields may still contain content-derived evidence.
- Stored scans are server-global, not scoped to an individual user.

---

## 11. Deployment and Operations

### 11.1 Local Development

Backend:

```powershell
cd server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Frontend:

```powershell
cd client
npm install
copy .env.example .env.local
npm run dev
```

Extension:

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Load unpacked.
4. Select the `extension/` directory.

### 11.2 Docker Compose

`docker-compose.yml` defines:

- `server` on port 8000, with a named volume mounted at `/app/data`.
- `client` on port 3000, depending on server health.
- `NEXT_PUBLIC_API_BASE_URL=http://server:8000` on the client service.

Issues:

- `http://server:8000` is a Docker-internal hostname. It is not reachable from the user's browser, which is where `NEXT_PUBLIC_*` values are used.
- `NEXT_PUBLIC_API_BASE_URL` is inlined into the browser bundle at build time. The client Dockerfile does not pass it as a build argument.
- The built client therefore falls back to the production API URL unless the image is built with the desired value.
- The server container runs `app:app`; the `/feeds/refresh` import path issue applies there as well.

### 11.3 Vercel

Intended deployment is two projects from the same repository:

1. Frontend: root directory `client/`.
2. Backend: root directory `server/`, with `app.py` as the entrypoint.

Backend `vercel.json` builds `app.py` and routes all paths to it.

Important deployment risks:

- `VERCEL=1` with no `CYBERSHIELD_DATA_DIR` currently triggers the undefined `logger` error in `config.py`; a fresh deployment of the current source would fail to import.
- SQLite under `/tmp` is ephemeral and not shared across instances.
- Vercel's serverless model may run multiple instances; in-memory rate limits and threat caches are per instance.
- The frontend must have `NEXT_PUBLIC_API_BASE_URL` set at build time.
- The frontend CSP only allows `https://frostbyte-two.vercel.app` and `http://localhost:8000` in `connect-src`.
- The extension manifest only permits the `https://frostbyte-two.vercel.app` host.

### 11.4 URL and Domain Inconsistency

Different parts of the project reference different deployed hosts:

| Location | Host |
|---|---|
| `README.md` live demo | `https://frostbyte-xfvz.vercel.app/` |
| `server/config.py` default origin | `https://frostbyte-two.vercel.app` |
| `client/lib/api.ts` production fallback | `https://frostbyte-two.vercel.app` |
| `client/next.config.mjs` CSP | `https://frostbyte-two.vercel.app` |
| `extension/manifest.json` host permission | `https://frostbyte-two.vercel.app` |
| `extension/background.js` API default | `https://frostbyte-two.vercel.app` |

This should be reconciled before any deployment or public documentation update.

### 11.5 Environment Variables

| Variable | Purpose | Notes |
|---|---|---|
| `API_KEY` | Backend bearer token | Required in production |
| `EXTENSION_ID` | Chrome extension CORS origin | Without it, extension CORS handling is effectively misconfigured |
| `CORS_ALLOW_ORIGINS` | Extra allowed frontend origins | Comma-separated |
| `VERCEL_CLIENT_URL` | Additional allowed frontend origin | Optional |
| `CYBERSHIELD_DATA_DIR` | Persistent data directory | Recommended on Vercel |
| `DATABASE_PATH` | Explicit SQLite file path | Overrides data-dir default |
| `RATE_LIMIT_PER_MINUTE` | Per-IP request limit | Default 60 |
| `VIRUSTOTAL_API_KEY` | VirusTotal enrichment | Optional |
| `URLHAUS_API_KEY` | URLhaus enrichment | Optional |
| `MODEL_API_URL` | External model endpoint | Optional |
| `MODEL_API_KEY` | External model key | Optional |
| `MODEL_NAME` | Model identifier | Default placeholder |
| `MODEL_PROVIDER` | Provider label | Default `huggingface` |
| `MODEL_TIMEOUT` | Model timeout | Default 8 seconds |
| `OPENAI_API_KEY` | Explanation generation | Optional |
| `OPENAI_MODEL` | Explanation model | Default `gpt-4.1-mini` |
| `THREAT_HTTP_TIMEOUT` | Threat-feed HTTP timeout | Default 6 seconds |
| `URLHAUS_TTL` | URLhaus cache TTL | Default 3600 |
| `VT_TTL` | VirusTotal cache TTL | Default 3600 |
| `URLHAUS_RPS` | URLhaus request rate | Default 1 |
| `VT_RPS` | VirusTotal request rate | Default 0.5 |
| `NEXT_PUBLIC_API_BASE_URL` | Browser API base URL | Build-time value |

---

## 12. Verification

### 12.1 Current Backend Test Run

Command:

```powershell
cd server
python -m pytest tests/test_api.py tests/test_auth.py tests/test_campaign.py tests/test_detection.py tests/test_scoring.py tests/test_ssrf.py -q -p no:cacheprovider
```

Result:

```text
178 passed in 15.48s
```

Breakdown by collected tests:

| Test file | Collected tests |
|---|---:|
| `test_api.py` | 10 |
| `test_auth.py` | 12 |
| `test_campaign.py` | 10 |
| `test_detection.py` | 0 |
| `test_scoring.py` | 132 |
| `test_ssrf.py` | 14 |
| **Total** | **178** |

Notable discrepancy: `docs/PHASE7_VERIFICATION_REPORT.md` claims 192 total tests and 14 tests in `test_detection.py`, but the current `test_detection.py` file contains no test functions and only an unused test-client setup and payload constant. The current suite count is therefore 178, not 192. The documentation also reports 64 scoring tests while the current file collects 132.

### 12.2 Extension Tests

Command:

```powershell
node extension/__tests__/test.js
```

Result:

```text
17 passed, 0 failed
```

These tests cover extracted pure functions:

- Local heuristic scan.
- Risk ranking.
- Behavior-signal collection.

They do not validate the extension runtime, manifest loading, content-script injection, service-worker behavior, popup event handlers, or actual form interception.

### 12.3 Python Syntax Check

Command:

```powershell
python -m py_compile server\main.py server\app.py server\config.py server\models.py server\routes.py server\pipeline.py server\scoring.py server\db.py server\ai.py server\threat_intel.py server\campaign_intel.py
```

Result:

```text
py_compile ok
```

### 12.4 Confirmed Vercel Import Failure

Command shape:

```powershell
$env:VERCEL='1'
Remove-Item Env:CYBERSHIELD_DATA_DIR -ErrorAction SilentlyContinue
python -c "import config; print(config.DATA_DIR)"
```

Result:

```text
NameError: name 'logger' is not defined
```

This confirms the Vercel startup defect.

### 12.5 Confirmed `/feeds/refresh` Failure

Using FastAPI `TestClient` from `server/`:

```text
POST /feeds/refresh
RuntimeError:
  File "server/routes.py", line 110, in feeds_refresh
    from server.threat_intel import enrich_with_threat_intel, base_threat_status
ModuleNotFoundError: No module named 'server'
```

`GET /feeds/status` returns 200, but `POST /feeds/refresh` is broken in the normal `server/` working directory.

### 12.6 Frontend Verification

Previously recorded in this workspace, before the report inventory pass:

- `node ./node_modules/typescript/bin/tsc --noEmit` passed.
- `npm run build` passed after clearing `.next`; 9 routes generated.
- `/analyze` and `/results` returned 200 locally.
- `/analyze` contained the expected analyzer heading.
- `/results` contained the expected empty state.

Current blockers:

```text
npm test
```

fails during Vitest startup with:

```text
Cannot find native binding
rolldown-binding.win32-x64-msvc.node is not a valid Win32 application
```

```text
npm run lint
```

fails with:

```text
Cannot find module 'tsconfig-paths/lib/tsconfig-loader'
```

These are local dependency/toolchain failures, not evidence that the application source is invalid. They do prevent a clean client test and lint verification in the current workspace.

### 12.7 Verification Gaps

- No live Chrome extension run was performed.
- No browser-based visual regression or accessibility audit was performed.
- No end-to-end test covers client -> backend -> enrichment -> polling.
- No production deployment of the current source was performed.
- No external model evaluation or dataset-based precision/recall/F1 measurement exists.
- No load test, multi-instance Vercel test, or database concurrency test was performed.

---

## 13. Known Issues and Risks

### 13.1 Confirmed Defects

| ID | Severity | Area | Evidence | Impact | Recommended Fix |
|---|---|---|---|---|---|
| K1 | Critical | Vercel backend startup | `server/config.py:40` references undefined `logger`; `VERCEL=1` import fails | Fresh Vercel backend deployment cannot import configuration | Define/import `logging.getLogger(...)` or remove the warning |
| K2 | High | Extension loading | `manifest.json` has no `content_scripts` or `scripting` permission | Page scanning, highlighting, and form guard are not automatically available | Declare content script or inject via `chrome.scripting` |
| K3 | High | Extension form guard | `content.js:217` uses undefined `result` | Dynamic form submission throws and may bypass intervention | Pass the result into `attachSubmitGuardForNode` and use it |
| K4 | High | Extension auth | Background fetch sends no `Authorization` | Extension cannot use a production API requiring `API_KEY` | Add secure key configuration and auth header |
| K5 | High | Web auth | Production requires `API_KEY`, but no UI sets the key and `/metrics` omits auth | Production web users cannot authenticate through the product UI | Add auth configuration flow and consistent header usage |
| K6 | Medium | Feed refresh | `routes.py:110` imports `server.threat_intel` | `POST /feeds/refresh` returns 500 when run from `server/` | Use local imports such as `from threat_intel import ...` |
| K7 | Medium | Extension popup | `popup.js` registers duplicate `report-admin` handlers; second uses undefined `data` | Report action may throw; auto-block/theme initialization is broken | Remove the duplicate handler and load settings correctly |
| K8 | Medium | Scan response contract | `ScanResponse` omits `analysis_mode` | Extension/page scans lose the mode label; client defaults to `unknown` | Add `analysis_mode` to `ScanResponse` and `build_scan_response` |
| K9 | Medium | Vercel persistence | `/tmp` SQLite fallback is ephemeral | Scan history and campaigns are lost and not shared across instances | Use a hosted database or persistent volume |
| K10 | Medium | Docker client API URL | `NEXT_PUBLIC_API_BASE_URL=http://server:8000` is browser-unreachable and build-time inlined | Docker client may call the production API instead of local backend | Pass a browser-reachable build arg and rebuild with it |
| K11 | Medium | URL configuration | Docs, config, CSP, extension, and client use different hosts | CORS, CSP, host permissions, and documentation can disagree | Standardize on one frontend/backend URL set |
| K12 | Medium | Extension CORS | With `EXTENSION_ID` unset, `^chrome-extension://` is used with full matching | The advertised wildcard extension CORS behavior is not actually implemented | Use a valid regex or explicit extension ID |
| K13 | Medium | Campaign clustering | Hash-based campaign IDs; similarity not used for merging | Modified scam variants fragment into separate campaigns | Implement similarity thresholding and merge logic |
| K14 | Medium | Threat-feed status | OpenPhish/PhishTank are stubs but reported as available | Operators may believe feeds are active when they are not | Report accurate stub/disabled status |
| K15 | Medium | SSRF coverage | No DNS resolution, rebinding, or redirect destination checks | Remaining SSRF paths for determined attackers | Resolve and validate destination IPs; revalidate redirects |
| K16 | Low | Test documentation | `test_detection.py` has no tests; docs claim 192/14 detection tests | Verification evidence is overstated | Restore tests or correct documentation |
| K17 | Low | Client test/lint | Vitest native binding and ESLint path failures | Local frontend test/lint cannot run | Reinstall dependencies and lockfile cleanly |
| K18 | Low | History clustering | History clusters by archetype client-side | Does not reflect backend campaign records | Fetch and render backend campaign data |
| K19 | Low | Repository hygiene | Generated logs and helper files exist as untracked artifacts | Confusing working tree and evidence trail | Remove or ignore generated artifacts |
| K20 | Low | API key storage | Web key is in `localStorage`; CSP allows inline/eval scripts | XSS could expose the key | Use a safer auth flow and harden CSP |

### 13.2 Documentation Inconsistencies

The following documents need reconciliation with the current source:

- `docs/PHASE7_VERIFICATION_REPORT.md`
  - Claims 192 tests and 14 detection tests.
  - Current collection is 178 tests, with no tests in `test_detection.py`.
  - Claims modules fail only due to rate-limiter accumulation globally; the current explicit suite run passed 178/178.

- `docs/SECURITY_AUDIT.md`
  - States content scripts are initialized on page load.
  - Current manifest has no content-script registration.

- `ARCHITECTURE.md`
  - States content scripts run on all URLs at `document_idle`.
  - Current manifest does not support that statement.

- `README.md`
  - Live demo URL differs from the production fallback/CSP/extension host.
  - Documents `NEXT_PUBLIC_API_BASE_URL`, but Docker build does not pass it at build time.

### 13.3 Design Limitations

- Confidence bands are heuristic and not calibrated.
- No external evaluation dataset or precision/recall/F1 benchmark is present.
- No adversarial robustness testing is present.
- No PostgreSQL or hosted database support is present.
- No full user authentication, authorization, or scan ownership model is present.
- No distributed rate limiting or persistent threat cache is present.
- Extension behavior on SPA navigation, shadow DOM, and cross-origin iframes is not fully handled.
- Campaign similarity is not used to group related variants.
- Threat feeds are partially implemented.

---

## 14. Recommendations

### 14.1 Priority 0 - Restore Correct Operation

1. Fix the Vercel `logger` defect in `server/config.py`.
2. Register `content.js` in the extension manifest or inject it with `chrome.scripting`.
3. Pass the scan result into `attachSubmitGuardForNode()` and fix the undefined `result`.
4. Remove the duplicate `report-admin` listener and fix popup settings initialization.
5. Fix `/feeds/refresh` imports and add a test for the endpoint.
6. Add `analysis_mode` to `ScanResponse` and `build_scan_response`.
7. Add a coherent API-key configuration path for the web client and extension.
8. Fix Docker client API URL configuration and rebuild semantics.
9. Standardize frontend/backend URLs across docs, CSP, config, client, and extension.

### 14.2 Priority 1 - Strengthen Verification and Security

1. Add an actual browser/extension smoke test covering injection, page scan, form guard, and popup.
2. Add endpoint tests for `/feeds/refresh`, `/feeds/status`, `/metrics`, and export.
3. Add DNS resolution and redirect validation to SSRF protection.
4. Move rate limiting and threat caching to a shared store if deploying multiple instances.
5. Replace SQLite on Vercel with a hosted database or persistent mounted volume.
6. Harden CSP by removing `'unsafe-eval'` and minimizing inline scripts.
7. Add scan ownership and export authorization if multiple users are supported.
8. Document the API-key flow and consent/transmission boundaries accurately.
9. Correct test counts and extension-verification claims in existing docs.

### 14.3 Priority 2 - Improve Detection and Intelligence

1. Implement similarity-based campaign grouping and merging.
2. Replace hash-only campaign IDs with stable cluster IDs.
3. Implement or remove OpenPhish/PhishTank stubs.
4. Calibrate confidence bands against a labeled dataset.
5. Add precision, recall, F1, false-positive, and false-negative evaluation.
6. Add adversarial/obfuscation testing.
7. Add model/version provenance to responses.
8. Add observability for enrichment latency, provider errors, and scan volume.
9. Add CI for backend tests, frontend type/build checks, extension tests, and documentation consistency.

---

## 15. Repository Map

```text
frostbyte/
├── ARCHITECTURE.md
├── CONTRIBUTING.md
├── README.md
├── docker-compose.yml
├── docs/
│   ├── FINAL_IMPLEMENTATION_REPORT.md
│   ├── IMPLEMENTATION_BASELINE.md
│   ├── PHASE7_VERIFICATION_REPORT.md
│   ├── RESEARCH_EVALUATION_PLAN.md
│   └── SECURITY_AUDIT.md
├── client/
│   ├── app/
│   │   ├── analyze/
│   │   ├── history/
│   │   ├── results/
│   │   ├── analysis.css
│   │   ├── error.tsx
│   │   ├── globals.css
│   │   ├── layout.tsx
│   │   ├── not-found.tsx
│   │   ├── page.tsx
│   │   ├── robots.ts
│   │   └── sitemap.ts
│   ├── components/
│   │   ├── analysis/AnalysisUI.tsx
│   │   ├── FeatureCard.tsx
│   │   ├── Logo.tsx
│   │   ├── RiskMeter.tsx
│   │   ├── ThemeToggle.tsx
│   │   └── ThreatFeedStatus.tsx
│   ├── lib/api.ts
│   ├── __tests__/
│   ├── Dockerfile
│   ├── next.config.mjs
│   ├── package.json
│   └── tailwind.config.ts
├── server/
│   ├── ai.py
│   ├── app.py
│   ├── campaign_intel.py
│   ├── config.py
│   ├── constants.py
│   ├── db.py
│   ├── main.py
│   ├── models.py
│   ├── pipeline.py
│   ├── retry.py
│   ├── routes.py
│   ├── scoring.py
│   ├── threat_intel.py
│   ├── tests/
│   ├── Dockerfile
│   └── vercel.json
└── extension/
    ├── background.js
    ├── content.js
    ├── manifest.json
    ├── popup.css
    ├── popup.html
    ├── popup.js
    ├── icons/
    └── __tests__/
```

---

## 16. Conclusion

CyberShield has a substantial implementation across the backend, frontend, and extension surfaces. The backend analysis pipeline, scoring model, casefile generation, persistence, SSRF defenses, and test suite are the strongest parts of the current repository. The frontend redesign is complete enough to present a coherent analyzer and casefile experience, and the backend suite currently passes 178 tests.

The project is not yet deployable as an integrated production system without fixes. The most urgent issues are the Vercel startup failure, the extension manifest/content-script mismatch, the broken form-guard reference, the popup handler defect, the broken feed-refresh endpoint, the authentication mismatch between server and clients, and the Docker/Vercel persistence and URL configuration problems.

The existing documentation is useful but should be treated as a prior verification snapshot rather than a description of the current source. The next engineering phase should focus on restoring end-to-end operation, correcting verification claims, and adding browser/runtime tests before any deployment or public demonstration.
