# Sentinel Rural X — Backend (Person 3)

Proactive cyber-threat detection and prevention REST API built with **Python 3.11+**, **FastAPI**, **Pydantic v2**, and **SQLite**.

## Features

- **5-Step Secure URL Scan Pipeline (`POST /api/scan`)**:
  1. Strict URL validation (`http`/`https` only, rejects embedded credentials, malformed hosts, and oversized URLs — zero SSRF / never fetches submitted URLs).
  2. Normalization (lowercased host, default port stripping, fragment removal, path/query preservation, registrable domain extraction).
  3. **Evidence Book** lookup (exact URL -> exact domain -> dot-boundary subdomain -> regex pattern). Verified matches short-circuit directly to `malicious` / `block`.
  4. **ML Model Adapter** (`predict_url(url: str) -> dict`) with full resilience against unavailable models, runtime errors, and malformed responses (never fabricates fake predictions).
  5. **Risk Decision Engine** combining Evidence Book, ML predictions, and static URL heuristics with a conservative warning policy for unverified URLs.
- **Operating Modes**: `24x7`, `periodic`, and `manual` with configurable block/warn thresholds.
- **Full Persistence**: SQLite tables for `scan_history`, `evidence_entries`, `alerts`, `mode_settings`, and `user_reports`.

## Quick Start

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```

- **Swagger API Docs**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

## Running Tests

```powershell
cd backend
pytest -v
```

## Team Integration

See [API_CONTRACT.md](API_CONTRACT.md) for full request/response schemas and integration details for Frontend (Person 1), ML (Person 2), Evidence Book (Person 4), and Monitoring (Person 5).
