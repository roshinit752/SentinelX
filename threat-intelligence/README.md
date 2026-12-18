# SentinelX — Threat Intelligence & Evidence Book (Person 4)

Threat intelligence database, external feed ingestion, normalization, anti-poisoning trust management, expiry/delisting, and integration-ready export for **SentinelX** (integrated with Person 3's FastAPI + SQLite `backend/` via `EvidenceBookAdapter`).

## Features

- **SQLite Threat Intelligence Data Layer** (`threat_intel/database.py`, `threat_intel/repository.py`):
  - Stores normalized `url`, `domain`, and `pattern` indicators with SHA-256 `indicator_hash`, trust levels, verification states, first-seen / last-seen timestamps, expiry TTLs, delisting metadata, multi-source provenance (`indicator_sources`), feed run history (`feed_runs`), and audit trail (`indicator_audit_log`).
  - Synchronizes active, verified indicators safely into Backend 1's `evidence_entries` table without overwriting existing data.
- **External & Offline Threat Feeds** (`threat_intel/feeds/`):
  - **URLhaus (abuse.ch)**: JSON API (`https://urlhaus-api.abuse.ch/v1/urls/recent/`, optional `URLHAUS_AUTH_KEY` header) & CSV support, respecting the 5-minute dump cadence.
  - **OpenPhish Community Feed**: Plain-text URL feed (`https://openphish.com/feed.txt`, no API key required), respecting the 12-hour refresh cadence.
  - **Local Curated JSON Feed** (`feeds/sample_feed.json`): Safe RFC 2606 (`.test` / `.example`) demo indicators for zero-key offline execution and testing.
- **Normalization & Validation** (`threat_intel/normalization.py`):
  - Strict `http`/`https` validation, embedded credential rejection, IDN/punycode canonicalization, trailing dot removal, default port stripping, fragment removal, IPv4/IPv6 support, and collision-safe type-scoped SHA-256 hashing.
- **Anti-Poisoning, Trust & Verification** (`threat_intel/trust.py`):
  - Caps user-report reliability (`<= 30`), deduplicates repeated submissions from the same source, requires multi-source corroboration or server-side admin token verification (`TI_ADMIN_TOKEN` / `THREAT_INTEL_ADMIN_TOKEN`), and blocks external feeds from resurrecting delisted false positives.
- **Expiry & Delisting** (`threat_intel/expiry.py`):
  - Automatic expiry sweeps remove stale/expired or delisted indicators from active Evidence Book lookups while retaining full source provenance and audit logs.
- **Single-Flight Scheduler & CLI** (`threat_intel/scheduler.py`, `threat_intel/cli.py`):
  - Overlap-locked periodic updates + one-command CLI for init, collection, expiry, verification, delisting, and JSON/CSV export.

## Quick Start (Team Setup)

```powershell
# 1. From repo root, create & activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install Backend 1 + Threat Intelligence dependencies
pip install -r backend\requirements.txt
pip install -r threat-intelligence\requirements.txt

# 3. Copy environment templates (do NOT commit .env files)
Copy-Item backend\.env.example backend\.env
Copy-Item threat-intelligence\.env.example threat-intelligence\.env
```

### Initialize Database & Run Offline Feed Collection

```powershell
cd threat-intelligence
python -m threat_intel.cli init-db
python -m threat_intel.cli collect --force --feed local_curated
python -m threat_intel.cli status
python -m threat_intel.cli export --format json
```

### Start Integrated Backend (Person 3 + Person 4)

```powershell
cd backend
uvicorn app.main:app --reload --port 8000
```

- Swagger Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`
- Threat Intel Status: `GET http://localhost:8000/api/threat-intel/status`
- Manual Feed Refresh: `POST http://localhost:8000/api/threat-intel/refresh?force=true`
- Integration Export: `GET http://localhost:8000/api/threat-intel/export`

## Running All Tests (Offline, No API Keys Required)

```powershell
# Person 4 unit & backend-integration tests (36 tests)
cd threat-intelligence
pytest -v

# Person 3 Backend 1 compatibility tests (25 tests)
cd ..\backend
pytest -v
```

See [docs/THREAT_INTELLIGENCE.md](docs/THREAT_INTELLIGENCE.md) for detailed architecture, normalization rules, API examples, security controls, and troubleshooting.
