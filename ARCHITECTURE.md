# CyberShield Architecture

## System Overview

CyberShield is a real-time scam detection and intervention platform built on three runtime surfaces:

```
Browser Extension  ──>  FastAPI Server  ──>  AI Model / Threat Feeds
       │                       │
       │                       ├── SQLite (scan history, reports)
       │                       │
       └──── Next.js Client ───┘
```

| Surface | Stack | Purpose |
|---------|-------|---------|
| `server/` | FastAPI + Python | Content analysis, threat scoring, manipulation mapping, impact forecasting, history storage, explanation generation |
| `client/` | Next.js + React + Tailwind | Analyzer UI, results console, campaign command center, landing experience |
| `extension/` | Chrome Extension (Manifest V3) | Page scanning, suspicious signal highlighting, form submission guarding, intervention panel |

## Backend Module Structure (`server/`)

```
server/
  config.py          - Environment variable loading and application configuration
  constants.py       - Scam detection keyword lists (urgency, reward, authority, financial, crypto)
  models.py          - Pydantic request/response models (AnalyzeRequest, AnalyzeResponse, ThreatCasefile, etc.)
  scoring.py         - Pattern matching, risk scoring, casefile generation, manipulation mapping, impact forecasting
  threat_intel.py    - External threat intelligence enrichment (URLhaus, VirusTotal) with caching and rate limiting
  ai.py              - AI model integration (HuggingFace-compatible ML API, OpenAI explanation generation, heuristic fallback)
  retry.py           - Retry logic with exponential backoff for sync and async HTTP calls
  pipeline.py        - Core analysis pipeline connecting scoring, AI, threat intel, and storage
  routes.py          - FastAPI route handlers (analyze, scan-url, scan-page, history, export, explain, report, metrics)
  db.py              - SQLite database management with context managers and schema migrations
  main.py            - FastAPI application entry point with CORS, rate limiting, and auth middleware
  app.py             - Vercel serverless entrypoint (imports from main.py)
  conftest.py        - Pytest path configuration
  tests/             - Backend test suite
```

## Data Flow

```
Client/Extension
       │
       ▼
 POST /analyze  or  POST /scan-url  or  POST /scan-page
       │
       ▼
 ┌─────────────────────────────────────────────┐
 │  pipeline.analyze_text_and_urls()           │
 │                                             │
 │  1. normalize_text()                        │
 │  2. match_patterns() ─── keyword scoring    │
 │  3. extract_urls()                          │
 │  4. inspect_domain() ── per-URL analysis    │
 │  5. score_urls()                            │
 │  6. score_text_model_api() or score_text_ai() │
 │  7. compute_risk_score() ── weighted blend  │
 │  8. compute_behavior_bonus()                │
 │  9. build_threat_casefile()                 │
 │ 10. build_manipulation_map()                │
 │ 11. build_impact_forecast()                 │
 │ 12. store_scan() ─── persist to SQLite      │
 └─────────────────────────────────────────────┘
       │
       ├──> response returned immediately
       │
       └──> (background) run_threat_enrichment()
                    │
                    ├── urlhaus_check()
                    ├── virustotal_check()
                    ├── apply_intel_update()
                    └── update_scan()
```

## Database Schema

SQLite database at `server/data/scan_history.db`.

### `scans` table

| Column | Type | Description |
|--------|------|-------------|
| id | TEXT (PK) | UUID of the scan |
| input | TEXT | Original input text |
| scam_probability | INTEGER | 0-100 probability score |
| risk_score | INTEGER | 0-100 weighted risk score |
| risk_level | TEXT | Low / Medium / High |
| categories | TEXT (JSON) | Category probabilities (safe, spam, phishing, financial_scam, crypto_scam) |
| reasons | TEXT (JSON) | List of detection reasons |
| patterns | TEXT (JSON) | Matched keyword patterns |
| url_findings | TEXT (JSON) | Per-URL inspection results |
| threat_intel_status | TEXT (JSON) | Status per threat feed |
| scan_status | TEXT | pending / complete |
| ai_provider | TEXT | AI provider name |
| ai_model | TEXT | AI model name |
| highlights | TEXT (JSON) | Suspicious language hits |
| confidence | TEXT (JSON) | Confidence band values |
| behavior_signals | TEXT (JSON) | Page behavior signals from extension |
| threat_casefile | TEXT (JSON) | Attacker archetype and tactics |
| manipulation_map | TEXT (JSON) | Psychological manipulation scores |
| impact_forecast | TEXT (JSON) | Predicted damage and intervention |
| created_at | TEXT | ISO 8601 timestamp |

### `reports` table

| Column | Type | Description |
|--------|------|-------------|
| id | TEXT (PK) | UUID of the report |
| url | TEXT | Reported URL |
| source | TEXT | Report source (web, extension, etc.) |
| notes | TEXT | Optional notes |
| created_at | TEXT | ISO 8601 timestamp |

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/analyze` | Analyze text for scam risk |
| POST | `/scan-url` | Scan a URL for scam indicators |
| POST | `/scan-page` | Scan a full page with behavior signals |
| GET | `/history` | List past scans (paginated) |
| GET | `/scan/{scan_id}` | Get a single scan by ID |
| GET | `/feeds/status` | Threat feed status |
| POST | `/feeds/refresh` | Refresh threat feeds |
| POST | `/report` | Submit a URL report |
| POST | `/explain` | Generate a plain-language explanation via OpenAI |
| GET | `/metrics` | Dashboard metrics (blocked this week, risk saved, top reports) |
| GET | `/export` | Export all scans as JSON or CSV |
| GET | `/export/{scan_id}` | Export a single scan as JSON or CSV |
| GET | `/campaigns` | List similarity-grouped campaign clusters |
| GET | `/campaigns/{campaign_id}` | Get one campaign cluster by ID |
| GET | `/health` | Health check |

## Extension Architecture

```
extension/
  manifest.json      - Manifest V3 configuration, permissions, content script injection
  background.js      - Service worker: API calls, alarm scheduling, storage management
  content.js         - Content script: DOM inspection, form monitoring, behavior signal collection
  popup.html/js/css  - Extension popup UI: status display, manual scan trigger
  test-phishing.html - Local test page for development
```

**Permissions:** `storage`, `activeTab`, `tabs`, `alarms`

**Content script** is declared in `manifest.json` (`content_scripts`, http/https, `document_idle`), auto-scans each page once on load (plus on-demand via popup/context menu), and collects:
- Password/email/OTP field counts
- Hidden input field counts
- Popup/overlay detection
- Form submission interception

**Background service worker** communicates scan results to the backend API and manages extension state.

## Deployment Architecture

### Docker Compose (local)

```yaml
services:
  server:   # FastAPI on port 8000
  client:   # Next.js on port 3000, depends on server
```

### Vercel (production)

Two separate Vercel projects from the same repository:

1. **Frontend project** - Root directory: `client/`, serves the Next.js app.
2. **Backend project** - Root directory: `server/`, serves the FastAPI app via `app.py` as the serverless entrypoint.

**Important:** SQLite storage is ephemeral on Vercel. For durable history, use a hosted Postgres — `docs/supabase_schema.sql` contains ready-to-apply Supabase schema (scans/reports/campaigns); wiring `DATABASE_URL` into `server/db.py` is the remaining migration step.

Detection-quality evaluation (synthetic smoke dataset): `python scripts/prepare_evaluation_dataset.py && python scripts/evaluate_detector.py` → `docs/EVALUATION_RESULTS.md`.
