"""End-to-end compatibility tests integrating Person 4 Threat Intel with Person 3 Backend 1."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from threat_intel.exporter import ThreatIntelExporter  # noqa: E402
from threat_intel.models import IndicatorType, SourceType  # noqa: E402


def test_backend_scan_uses_threat_intel_and_respects_delist_and_expiry(tmp_path: Path) -> None:
    db_path = str(tmp_path / "integrated.db")
    cfg = Settings(
        database_path=db_path,
        seed_demo_evidence=False,
        threat_intel_enabled=True,
        threat_intel_scheduler_enabled=False,
        threat_intel_admin_token="integration-secret",
    )
    app = create_app(settings=cfg)

    with TestClient(app) as client:
        ti_runtime = app.state.threat_intel
        assert ti_runtime is not None
        ti_repo = ti_runtime["repository"]

        # 1. Ingest a verified feed domain indicator via Person 4
        ind, _ = ti_repo.ingest_indicator(
            indicator_type=IndicatorType.DOMAIN,
            raw_value="feed-phish.test",
            source_name="urlhaus",
            source_type=SourceType.FEED,
            reliability_score=90,
            threat_type="phishing",
            raw_confidence=95,
            description="Collected from URLhaus feed",
        )
        assert ind.verified is True

        # 2. Backend 1 /api/scan on subdomain immediately BLOCKS via EvidenceBookAdapter
        scan_res = client.post(
            "/api/scan",
            json={
                "url": "https://login.feed-phish.test/kyc",
                "source": "browser",
                "mode": "24x7",
            },
        )
        assert scan_res.status_code == 200
        body = scan_res.json()
        assert body["status"] == "malicious"
        assert body["action"] == "block"
        assert body["evidence_matched"] is True

        # 3. Export bundle contains the verified active indicator in Backend 1 format
        export_res = client.get("/api/threat-intel/export")
        assert export_res.status_code == 200
        export_body = export_res.json()
        assert export_body["total"] == 1
        assert export_body["items"][0]["value"] == "feed-phish.test"
        assert export_body["items"][0]["verified"] is True

        # 4. Unauthorized HTTP delist/verify must fail with 403
        unauth = client.post(
            f"/api/threat-intel/indicators/{ind.id}/delist",
            json={"reason": "spoofed"},
        )
        assert unauth.status_code == 403

        # 5. Authorized delist removes from Evidence Book -> /api/scan no longer blocks
        delist_res = client.post(
            f"/api/threat-intel/indicators/{ind.id}/delist",
            json={"reason": "False positive cleared"},
            headers={"X-Admin-Token": "integration-secret"},
        )
        assert delist_res.status_code == 200
        assert delist_res.json()["is_delisted"] is True

        scan_after = client.post(
            "/api/scan",
            json={"url": "https://login.feed-phish.test/kyc", "source": "browser"},
        )
        assert scan_after.status_code == 200
        assert scan_after.json()["evidence_matched"] is False
        assert scan_after.json()["action"] == "warn"  # ML unavailable conservative policy

        # 6. Expired indicator must also stop blocking
        expired_ind, _ = ti_repo.ingest_indicator(
            indicator_type=IndicatorType.URL,
            raw_value="https://short-lived.test/drop.apk",
            source_name="openphish",
            source_type=SourceType.FEED,
            reliability_score=88,
            raw_confidence=90,
            explicit_expires_at=(datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        )
        assert expired_ind.verified is True
        exp_res = client.post(
            "/api/threat-intel/expire",
            headers={"X-Admin-Token": "integration-secret"},
        )
        assert exp_res.status_code == 200
        assert exp_res.json()["expired_count"] == 1

        scan_exp = client.post(
            "/api/scan",
            json={"url": "https://short-lived.test/drop.apk", "source": "download"},
        )
        assert scan_exp.status_code == 200
        assert scan_exp.json()["evidence_matched"] is False

        # 7. Exporter JSON/CSV snapshot verification
        exporter = ThreatIntelExporter(ti_repo)
        json_out = tmp_path / "export.json"
        csv_out = tmp_path / "export.csv"
        bundle = exporter.export_json(json_out, active_only=True)
        exporter.export_csv(csv_out, active_only=True)
        assert bundle.total == 0
        assert json.loads(json_out.read_text(encoding="utf-8"))["total"] == 0
        assert csv_out.exists()
