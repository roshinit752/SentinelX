"""Tests for operating modes, alerts acknowledgement, user reports, and stats."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path) -> TestClient:
    settings = Settings(
        database_path=str(tmp_path / "test_modes.db"),
        seed_demo_evidence=True,
    )
    return TestClient(create_app(settings=settings))


def test_operating_modes_get_and_update(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        initial = client.get("/api/modes")
        assert initial.status_code == 200
        assert initial.json()["active_mode"] == "24x7"

        # Switch to periodic mode
        updated = client.put(
            "/api/modes",
            json={
                "active_mode": "periodic",
                "periodic_interval_minutes": 30,
                "auto_block_threshold": 85,
                "warn_threshold": 45,
            },
        )
        assert updated.status_code == 200
        body = updated.json()
        assert body["active_mode"] == "periodic"
        assert body["periodic_interval_minutes"] == 30
        assert body["auto_block_threshold"] == 85
        assert body["warn_threshold"] == 45

        # Reject invalid threshold ordering (warn >= auto_block)
        invalid = client.put(
            "/api/modes",
            json={"auto_block_threshold": 60, "warn_threshold": 65},
        )
        assert invalid.status_code == 422


def test_reports_promote_to_evidence_and_stats_update(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Submit a community report
        rep = client.post(
            "/api/reports",
            json={
                "url": "https://fake-crop-insurance.test/claim",
                "threat_type": "phishing",
                "description": "Received suspicious SMS link",
                "reporter": "village-user-1",
            },
        )
        assert rep.status_code == 201
        report_id = rep.json()["id"]

        # Verify & promote to Evidence Book
        reviewed = client.patch(
            f"/api/reports/{report_id}/review",
            json={
                "status": "verified",
                "promote_to_evidence": True,
                "indicator_type": "domain",
                "severity": "high",
            },
        )
        assert reviewed.status_code == 200
        assert reviewed.json()["status"] == "verified"
        assert reviewed.json()["promoted_evidence_id"] is not None

        # Scanning that newly promoted domain must now immediately BLOCK via Evidence Book
        scan = client.post(
            "/api/scan",
            json={
                "url": "https://portal.fake-crop-insurance.test/login",
                "source": "sms",
                "mode": "24x7",
            },
        )
        assert scan.status_code == 200
        assert scan.json()["action"] == "block"
        assert scan.json()["evidence_matched"] is True

        # Acknowledge the generated alert
        alerts = client.get("/api/alerts?status=open").json()["items"]
        assert len(alerts) == 1
        ack = client.patch(f"/api/alerts/{alerts[0]['id']}", json={"status": "acknowledged"})
        assert ack.status_code == 200
        assert ack.json()["status"] == "acknowledged"
        assert ack.json()["acknowledged_at"] is not None

        # Check stats summary
        stats = client.get("/api/stats").json()
        assert stats["total_scans"] == 1
        assert stats["blocked_count"] == 1
        assert stats["open_alerts"] == 0
        assert stats["total_alerts"] == 1
        assert stats["pending_reports"] == 0
