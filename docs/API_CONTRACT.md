# SentinelX - API Contract

## Project Details
Project: SentinelX
Frontend: React
Backend: Python FastAPI
Machine Learning: Python Scikit-learn
Database: MongoDB

Backend URL: http://localhost:8000

## 1. Health Check
GET /api/health

Response:
{
  "status": "ok",
  "project": "SentinelX"
}

## 2. Scan URL
POST /api/scan

Request:
{
  "url": "https://example.com",
  "source": "browser",
  "mode": "24x7"
}

Response:
{
  "url": "https://example.com",
  "status": "safe",
  "risk_score": 5,
  "threat_type": "none",
  "action": "allow",
  "reason": [],
  "evidence_match": false
}

Allowed status:
safe, suspicious, malicious, unknown

Allowed action:
allow, warn, block

## 3. Get Evidence Book
GET /api/evidence

Response:
{
  "items": []
}

## 4. Add Verified Threat
POST /api/evidence

Request:
{
  "url": "https://example-malicious.com",
  "domain": "example-malicious.com",
  "threat_type": "phishing",
  "source": "verified_report",
  "status": "verified"
}

## 5. Get Alerts
GET /api/alerts

Response:
{
  "alerts": []
}

## 6. Get Monitoring Mode
GET /api/mode

Response:
{
  "mode": "24x7",
  "enabled": true
}

## 7. Update Monitoring Mode
POST /api/mode

Request:
{
  "mode": "periodic",
  "enabled": true,
  "interval_minutes": 30
}

Allowed modes:
24x7, periodic, manual

## 8. Dashboard Statistics
GET /api/stats

Response:
{
  "total_scans": 100,
  "malicious": 20,
  "suspicious": 15,
  "safe": 65
}

## Team Responsibilities
Person 1: Frontend
Person 2: Machine Learning
Person 3: Backend
Person 4: Evidence Book and Threat Intelligence
Person 5: Monitoring and Integration

## Integration Rules
1. Everyone follows this API contract.
2. Do not rename endpoints independently.
3. Do not change JSON field names independently.
4. Test modules separately.
5. Use mock data until actual modules are ready.
6. Integrate all modules before final submission.

## Threat Detection Process
1. Detect incoming URL.
2. Check Evidence Book.
3. If no match, use ML prediction.
4. Calculate risk.
5. Decide Allow, Warn or Block.
6. Store verified new threats in Evidence Book.

## Security Rules
1. ML predictions are not proof of fraud.
2. Unverified threats must not enter the verified Evidence Book.
3. Never store passwords or OTPs.
4. Unknown URLs must not automatically be considered safe.
