# SentinelX Threat Intelligence Technical Documentation (Person 4)

## 1. Architecture & Integration Overview

Person 4's module lives in `threat-intelligence/` and integrates directly with Person 3's authoritative FastAPI + SQLite backend (`backend/`) through `backend/app/integrations/evidence_adapter.py`.

```text
+-----------------------------------+
| External & Local Threat Feeds     |
|  - URLhaus (abuse.ch Auth-Key)    |
|  - OpenPhish (feed.txt)           |
|  - Local JSON (sample_feed.json)  |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| ThreatFeedCollector & Scheduler   |
|  - Rate-limit guard               |
|  - Single-flight lock             |
|  - Normalization & Validation     |
|  - Deduplication & Trust Scoring  |
|  - Expiry & Delisting Sweeps      |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| Shared SQLite DB                  |
| (sentinel_rural_x.db)             |
|  - threat_indicators              |
|  - indicator_sources              |
|  - feed_sources / feed_runs       |
|  - indicator_audit_log            |
|  - evidence_entries (synced)      |
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| Backend 1 EvidenceBookAdapter     |
|  - Exact URL -> Exact Domain ->   |
|    Dot-boundary Subdomain ->      |
|    Pattern                        |
|  - Suppresses expired/delisted    |
+-----------------------------------+
```

All existing Backend 1 routes (`/health`, `/api/scan`, `/api/evidence`, `/api/alerts`, `/api/modes`, `/api/reports`, `/api/stats`) remain untouched and 100% contract-compatible. Additive operational routes are exposed under `/api/threat-intel/*`.

---

## 2. Database Schema & Safe Initialization

`threat_intel/database.py` creates tables idempotently using `CREATE TABLE IF NOT EXISTS` and never drops or overwrites existing data:

- `threat_indicators`: Canonical indicator record (`indicator_type`, `raw_value`, `normalized_value`, `indicator_hash`, `hostname`, `domain`, `threat_type`, `severity`, `confidence`, `trust_level`, `verification_status`, `verified`, `source_count`, `primary_source`, `first_seen_at`, `last_seen_at`, `expires_at`, `is_delisted`, `delisted_at`, `delist_reason`, `delisted_by`, `evidence_entry_id`). Enforces `UNIQUE(indicator_type, normalized_value)` and `UNIQUE(indicator_hash)`.
- `indicator_sources`: Tracks per-source provenance with `UNIQUE(indicator_id, source_name)` so repeated reports from one source increment `report_count` instead of inflating `source_count`.
- `feed_sources`: Feed provider registry, reliability scores, rate-limit intervals, `last_run_at`, `last_success_at`, and `consecutive_failures`.
- `feed_runs`: Execution log per feed (`fetched_count`, `valid_count`, `invalid_count`, `duplicate_count`, `inserted_count`, `updated_count`, `skipped_delisted_count`, `error_message`).
- `indicator_audit_log`: Immutable state-transition log (`created`, `updated`, `corroborated`, `verified`, `expired`, `delisted`, `reinstated`, `skipped_delisted`).
- `evidence_entries`: Backend 1's table, kept synchronized with active verified indicators.

---

## 3. URL & Domain Normalization Rules

Implemented in `threat_intel/normalization.py` (aligned with `backend/app/services/url_analyzer.py`):

1. **URLs**:
   - Trim leading/trailing whitespace; reject empty strings, control characters/spaces, and lengths `> max_url_length` (2048).
   - Allow **only** `http://` and `https://` schemes; reject `ftp://`, `javascript:`, `file:`, `data:`, etc.
   - Reject embedded credentials (`user:pass@host` or `user@host`).
   - Validate port (`1..65535`) and strip default ports (`:80` for `http`, `:443` for `https`).
   - Canonicalize hostname: lowercase, strip trailing dot, convert IDN Unicode labels to ASCII punycode (`münchen.de` -> `xn--mnchen-3ya.de`), validate IPv4/IPv6 literals (wrap IPv6 in `[...]`).
   - Preserve path and query string verbatim (so `/Login` and `/login` do not collide); normalize empty path to `/`; strip `#fragment`.
2. **Domains**:
   - Must be bare hostnames or IP literals (reject schemes, `/`, `?`, `#`, `@`, ports, single-label non-localhost names, and all-numeric TLDs).
   - Lowercase, strip trailing dots, IDN-encode to ASCII punycode.
3. **Patterns**:
   - Non-empty, max 512 chars, compiled via `re.compile()` to reject malformed regexes.
4. **Collision-Safe Hashing**:
   - `indicator_hash = SHA-256(f"{indicator_type.value}:{normalized_value}")` so a domain (`evil.test`) and URL (`http://evil.test/`) never collide.

---

## 4. External Threat Feeds

| Provider | Endpoint / Path | Auth | Fair-Use / Cadence | Behavior When Unavailable |
| :--- | :--- | :--- | :--- | :--- |
| **URLhaus (abuse.ch)** | `https://urlhaus-api.abuse.ch/v1/urls/recent/` (JSON) or `.csv` | `Auth-Key` header via `URLHAUS_AUTH_KEY` | 5 minutes (`300s` min interval) | Skips cleanly if `URLHAUS_AUTH_KEY` is blank; logs `FAILED` without crashing on HTTP/network/parse errors |
| **OpenPhish Community** | `https://openphish.com/feed.txt` | None | 12 hours (`43200s` min interval) | Skips within rate-limit window; logs `FAILED` cleanly on upstream errors |
| **Local Curated JSON** | `feeds/sample_feed.json` | None | Always available offline | Uses safe RFC 2606 `.test` / `.example` fixtures |

---

## 5. Trust Levels, Anti-Poisoning & Verification Safeguards

Implemented in `threat_intel/trust.py`:

- **Trust Levels**: `untrusted` -> `low` -> `medium` -> `high` -> `verified`.
- **Verification States**: `pending`, `verified`, `rejected`, `expired`, `delisted`.
- **Anti-Poisoning Safeguards**:
  1. `USER_REPORT` reliability is strictly capped at `TI_USER_REPORT_MAX_RELIABILITY` (default `30`), and confidence at `45`. User reports **never** self-verify (`verified=False`).
  2. Repeated submissions from the same `source_name` hit `UNIQUE(indicator_id, source_name)` and increment `report_count` only—preventing Sybil/spam inflation of `source_count`.
  3. Even multiple distinct user reporters cap at `MEDIUM` / `PENDING` unless confirmed by server-side admin verification or trusted external feeds.
  4. HTTP `/api/threat-intel/indicators/{id}/verify` and `/delist` require `THREAT_INTEL_ADMIN_TOKEN` to be configured and sent in `X-Admin-Token` (compared via `hmac.compare_digest`), returning `403 Forbidden` otherwise.
  5. Delisted indicators (`is_delisted=1`) are immune to re-activation by external feeds (`skipped_delisted`), requiring explicit admin reinstatement.

---

## 6. Expiry & Delisting Lifecycle

- Default TTLs: URLs `168h` (7 days), Domains `720h` (30 days), Patterns `720h` (30 days).
- `expire_stale_indicators()` transitions past-TTL indicators to `verification_status='expired'`, `verified=0`, `trust_level='low'` and removes them from active `evidence_entries`, while preserving `indicator_sources` and `indicator_audit_log`.
- `EvidenceBookAdapter` also checks `is_suppressed_in_threat_intel()` as defense-in-depth so expired or delisted indicators never trigger `malicious` / `block` verdicts.

---

## 7. API Examples & CLI Commands

### CLI Commands (from `threat-intelligence/`)

```powershell
# Initialize database tables
python -m threat_intel.cli init-db

# Collect feeds (use --force to bypass rate-limit window during testing)
python -m threat_intel.cli collect --force

# Collect only the offline demo feed
python -m threat_intel.cli collect --force --feed local_curated

# Run continuous background scheduler (every 30 minutes)
python -m threat_intel.cli scheduler --interval-minutes 30 --run-on-start

# Run expiry sweep
python -m threat_intel.cli expire

# Verify or delist an indicator (server-side)
python -m threat_intel.cli verify 1
python -m threat_intel.cli delist 1 --reason "Confirmed false positive"

# Export Backend 1-compatible snapshots
python -m threat_intel.cli export --out exports/active_threats.json --format json
python -m threat_intel.cli export --out exports/active_threats.csv --format csv

# Inspect database & feed status
python -m threat_intel.cli status
```

### Example API Requests

- **Scan URL (blocks Threat Intel match)**:
  ```json
  POST /api/scan
  {
    "url": "https://login.phishing-bank.test/kyc",
    "source": "browser",
    "mode": "24x7"
  }
  ```
- **Trigger Manual Feed Refresh**:
  `POST /api/threat-intel/refresh?force=true` (include header `X-Admin-Token: <token>` if `THREAT_INTEL_ADMIN_TOKEN` is set)
- **Export Active Verified Threats**:
  `GET /api/threat-intel/export?active_only=true`

---

## 8. Troubleshooting

- **`URLHAUS_AUTH_KEY not configured` in feed run status**: Expected when running without an abuse.ch key. Register for a free key at `https://auth.abuse.ch/` and set `URLHAUS_AUTH_KEY` in `threat-intelligence/.env`.
- **`403 Forbidden` on `/api/threat-intel/indicators/{id}/verify` or `/delist`**: Set `THREAT_INTEL_ADMIN_TOKEN` in `backend/.env` and pass it in the `X-Admin-Token` request header.
- **Database path mismatch between CLI and Backend**: Ensure `TI_DATABASE_PATH` in `threat-intelligence/.env` points to `../backend/sentinel_rural_x.db` (the default) so CLI runs and the FastAPI server share the same SQLite database.
