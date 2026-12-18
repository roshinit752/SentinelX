"""Tests for Evidence Book CRUD and threat indicator matching."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path) -> TestClient:
    settings = Settings(
        database_path=str(tmp_path / "test_evidence.db"),
        seed_demo_evidence=False,
    )
    return TestClient(create_app(settings=settings))


def test_evidence_crud_and_normalization(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Create domain indicator with mixed case and trailing dot
        create_res = client.post(
            "/api/evidence",
            json={
                "indicator_type": "domain",
                "value": "Fraud-Loan.TEST.",
                "threat_type": "loan_scam",
                "severity": "critical",
                "confidence": 97,
                "verified": True,
                "description": "Fake rural loan app portal",
            },
        )
        assert create_res.status_code == 201
        created = create_res.json()
        assert created["value"] == "fraud-loan.test"
        entry_id = created["id"]

        # Duplicate insert should return 409 Conflict
        dup_res = client.post(
            "/api/evidence",
            json={
                "indicator_type": "domain",
                "value": "fraud-loan.test",
                "threat_type": "loan_scam",
            },
        )
        assert dup_res.status_code == 409

        # List & search
        list_res = client.get("/api/evidence?search=fraud-loan")
        assert list_res.status_code == 200
        assert list_res.json()["total"] == 1

        # Update
        patch_res = client.patch(
            f"/api/evidence/{entry_id}",
            json={"confidence": 99, "description": "Confirmed by team"},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["confidence"] == 99

        # Delete
        del_res = client.delete(f"/api/evidence/{entry_id}")
        assert del_res.status_code == 204
        assert client.get(f"/api/evidence/{entry_id}").status_code == 404


def test_evidence_pattern_and_exact_url_matching(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Add a verified regex pattern indicator
        p_res = client.post(
            "/api/evidence",
            json={
                "indicator_type": "pattern",
                "value": r"/free-tractor-subsidy-\d+\.apk$",
                "threat_type": "malware_download",
                "severity": "critical",
                "confidence": 96,
                "verified": True,
            },
        )
        assert p_res.status_code == 201

        scan_res = client.post(
            "/api/scan",
            json={
                "url": "https://cdn-files.example/free-tractor-subsidy-2026.apk",
                "source": "download",
                "mode": "24x7",
            },
        )
        assert scan_res.status_code == 200
        body = scan_res.json()
        assert body["evidence_matched"] is True
        assert body["status"] == "malicious"
        assert body["action"] == "block"
        assert body["ml_used"] is False


def test_evidence_rejects_invalid_domain_and_regex(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        bad_domain = client.post(
            "/api/evidence",
            json={
                "indicator_type": "domain",
                "value": "https://not-a-bare-domain.test/path",
                "threat_type": "phishing",
            },
        )
        assert bad_domain.status_code == 422

        bad_regex = client.post(
            "/api/evidence",
            json={
                "indicator_type": "pattern",
                "value": "[unclosed-regex",
                "threat_type": "phishing",
            },
        )
        assert bad_regex.status_code == 422
