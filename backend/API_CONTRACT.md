# Sentinel Rural X — Backend API Contract

**Base URL (Local Development):** `http://localhost:8000`  
**Swagger UI:** `http://localhost:8000/docs`  
**OpenAPI JSON:** `http://localhost:8000/openapi.json`

This contract defines the stable interfaces between **Person 3 (Backend)** and the other four team members so each module can integrate independently.

---

## 1. System Health

### `GET /health`
Returns service readiness, active operating mode, and whether Person 2's ML model is loaded.

```json
{
  "status": "ok",
  "service": "Sentinel Rural X Backend",
  "version": "1.0.0",
  "database": "sentinel_rural_x.db",
  "active_mode": "24x7",
  "ml_model_loaded": false
}
```

---

## 2. URL Scanning (Person 1 Frontend & Person 5 Monitoring Agent)

### `POST /api/scan`

**Request Body:**
```json
{
  "url": "https://example-suspicious.com/login",
  "source": "browser",
  "mode": "24x7"
}
```
- `url` *(required, string)*: `http://` or `https://` URL (max 2048 chars, no embedded credentials). The backend **never fetches or visits** the submitted URL.
- `source` *(optional, default `"manual"`)*: `"browser"` | `"sms"` | `"download"` | `"monitoring"` | `"manual"`
- `mode` *(optional, defaults to active mode)*: `"24x7"` | `"periodic"` | `"manual"`

**Response (`200 OK`):**
```json
{
  "scan_id": 1,
  "url": "https://example-suspicious.com/login",
  "normalized_url": "https://example-suspicious.com/login",
  "hostname": "example-suspicious.com",
  "domain": "example-suspicious.com",
  "source": "browser",
  "mode": "24x7",
  "status": "suspicious",
  "action": "warn",
  "risk_score": 78,
  "threat_type": "phishing",
  "evidence_matched": false,
  "evidence_id": null,
  "ml_used": true,
  "ml_available": true,
  "reasons": [
    "Suspicious domain pattern",
    "Unusual URL structure"
  ],
  "created_at": "2026-12-18T08:30:00+00:00"
}
```
- `status`: `"safe"` | `"suspicious"` | `"malicious"` | `"unknown"`
- `action`: `"allow"` | `"warn"` | `"block"`
- **Validation Errors (`422 Unprocessable Entity`)**: Malformed URL, non-HTTP(S) scheme, embedded `user:pass@`, or length > 2048.

### `GET /api/scan/history`
Query parameters: `status`, `mode`, `source`, `limit` (1–200), `offset`.

### `GET /api/scan/{scan_id}`
Returns a single `ScanResponse` or `404`.

---

## 3. Evidence Book (Person 4 Threat Intelligence)

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/evidence` | List entries (`indicator_type`, `verified`, `search`, `limit`, `offset`) |
| `POST` | `/api/evidence` | Add indicator (`indicator_type`: `url` \| `domain` \| `pattern`) |
| `GET` | `/api/evidence/{id}` | Retrieve single indicator |
| `PATCH` | `/api/evidence/{id}` | Update `threat_type`, `severity`, `confidence`, `verified`, `description` |
| `DELETE` | `/api/evidence/{id}` | Delete indicator |

**Matching Order:**
1. Exact normalized URL
2. Exact hostname/domain
3. Proper dot-boundary subdomain match (`login.evil.test` matches `evil.test`; `notevil.test` does **not**)
4. Verified regex pattern

Verified matches immediately return `status: "malicious"`, `action: "block"`, and skip ML inference.

---

## 4. Machine Learning Integration (Person 2 ML Engineer)

Set `ML_MODULE_PATH` in `.env` (e.g., `ML_MODULE_PATH=ml_service.predictor:predict_url`) or inject via `create_app(ml_predict_fn=predict_url)`.

**Required Python Function Signature:**
```python
def predict_url(url: str) -> dict:
    return {
        "status": "suspicious",      # "safe" | "suspicious" | "malicious" | "unknown"
        "risk_score": 78,            # int/float in 0..100
        "threat_type": "phishing",   # threat category string
        "reason": [                  # list[str]
            "Suspicious domain pattern",
            "Unusual URL structure",
        ],
    }
```
If the model is unavailable, raises an exception, or returns an invalid payload, the backend **never fabricates a safe result**—it returns `status: "unknown"`, `action: "warn"`.

---

## 5. Alerts, Modes, Reports & Statistics (Person 1 Frontend)

- **`GET /api/alerts`** (`?status=open&severity=critical`) & **`PATCH /api/alerts/{id}`** (`{"status": "acknowledged" | "resolved"}`)
- **`GET /api/modes`** & **`PUT /api/modes`** (`active_mode`, `periodic_interval_minutes`, `auto_block_threshold`, `warn_threshold`, `monitoring_enabled`)
- **`POST /api/reports`**, **`GET /api/reports`**, **`PATCH /api/reports/{id}/review`** (supports `promote_to_evidence: true`)
- **`GET /api/stats`**: Aggregated scan counts, blocked/warned/allowed totals, open alerts, evidence count, active mode, top threat types, and breakdowns by source & mode.
