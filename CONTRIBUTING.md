# Contributing to CyberShield

## Development Setup

### Backend (server/)

```powershell
cd server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend (client/)

```powershell
cd client
npm install
copy .env.example .env.local
npm run dev
```

### Browser Extension (extension/)

1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the `extension/` directory

## Code Style

### Python (server/)

- Python 3.12+ with `from __future__ import annotations` at the top of every module.
- Pydantic v2 models for all request/response schemas.
- Type hints on every function signature.
- Prefer `httpx` over `requests` for HTTP calls.
- Use the project's `retry_async` / `retry_sync` wrappers for external API calls.
- Log with `logging.getLogger("cybershield")`.
- Keep secrets out of source; use `config.py` to read from environment variables.

### TypeScript / React (client/)

- Next.js App Router conventions.
- Tailwind CSS for styling.
- ESLint is configured in `.eslintrc.json`.
- Prefer server components; mark `"use client"` only when client interactivity is needed.

### JavaScript (extension/)

- Vanilla JS (no framework).
- Manifest V3 API conventions.
- Content scripts run at `document_idle`.

## Testing

### Backend

```powershell
cd server
pip install pytest
pytest -v
```

Tests live in `server/tests/` and use `fastapi.testclient.TestClient`.

### Frontend

```powershell
cd client
npm run test
```

Tests use Vitest and live in `client/__tests__/`.

## Linting

### Backend

```powershell
cd server
python -m py_compile main.py
python -m py_compile app.py
python -m py_compile pipeline.py
python -m py_compile scoring.py
python -m py_compile routes.py
```

### Frontend

```powershell
cd client
npm run lint
```

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Make changes in small, focused commits.
3. Run backend tests (`pytest -v`) and frontend lint (`npm run lint`) before pushing.
4. Open a pull request with a clear title and description of what changed and why.
5. Ensure the PR passes any CI checks before requesting review.
6. Address review feedback with additional commits; avoid force-pushing during review.

## PR Guidelines

- One logical change per PR.
- Include or update tests for new functionality.
- Do not commit `.env` files, API keys, or credentials.
- Update this document or `README.md` if your change affects setup or usage.
