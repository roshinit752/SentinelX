"""End-to-end tests for POST /api/scan, scan history, ML adapter handling, and alerts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path, ml_predict_fn: Any = None, seed: bool = True) -> TestClient:
    settings = Settings(
        database_path=str(tmp_path / "test_scan.db"),
        seed_demo_evidence=seed,
    )
    app = create_app(settings=settings, ml_predict_fn=ml_predict_fn)
    return TestClient(app)


def test_health_endpoint(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        res = client.get("/health")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert body["service"] == "Sentinel Rural X Backend"
        assert body["active_mode"] == "24x7"
        assert body["ml_model_loaded"] is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "not-a-url",
        "ftp://files.example.com/file.zip",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://user:pass@phishing-bank.test/login",
        "https://admin@example.com/panel",
        "https://bad host.example.com/path",
        "https://" + "a" * 2050 + ".com",
    ],
)
def test_scan_rejects_invalid_and_unsafe_urls(tmp_path: Path, bad_url: str) -> None:
    with _make_client(tmp_path) as client:
        res = client.post(
            "/api/scan",
            json={"url": bad_url, "source": "browser", "mode": "24x7"},
        )
        assert res.status_code == 422


def test_scan_verified_evidence_short_circuits_ml(tmp_path: Path) -> None:
    ml_called = False

    def should_not_be_called(_url: str) -> dict[str, Any]:
        nonlocal ml_called
        ml_called = True
        return {"status": "safe", "risk_score": 1, "threat_type": "none", "reason": []}

    with _make_client(tmp_path, ml_predict_fn=should_not_be_called) as client:
        # Subdomain of seeded 'phishing-bank.test' with uppercase host, default port, fragment
        res = client.post(
            "/api/scan",
            json={
                "url": "HTTPS://Login.Phishing-Bank.TEST:443/kyc?id=9#top",
                "source": "sms",
                "mode": "24x7",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["normalized_url"] == "https://login.phishing-bank.test/kyc?id=9"
        assert body["status"] == "malicious"
        assert body["action"] == "block"
        assert body["evidence_matched"] is True
        assert body["ml_used"] is False
        assert ml_called is False

        # Verify an alert was automatically created
        alerts_res = client.get("/api/alerts")
        assert alerts_res.status_code == 200
        assert alerts_res.json()["total"] == 1
        assert alerts_res.json()["items"][0]["action"] == "block"


def test_scan_does_not_use_unsafe_substring_domain_matching(tmp_path: Path) -> None:
    def safe_ml(_url: str) -> dict[str, Any]:
        return {
            "status": "safe",
            "risk_score": 5,
            "threat_type": "none",
            "reason": ["Clean domain reputation"],
        }

    with _make_client(tmp_path, ml_predict_fn=safe_ml) as client:
        # Contains 'phishing-bank.test' as a substring, NOT as a proper subdomain!
        res = client.post(
            "/api/scan",
            json={
                "url": "https://notphishing-bank.test/home",
                "source": "browser",
                "mode": "manual",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["evidence_matched"] is False
        assert body["ml_used"] is True
        assert body["status"] == "safe"
        assert body["action"] == "allow"


def test_scan_calls_ml_and_returns_suspicious_warning(tmp_path: Path) -> None:
    def suspicious_ml(_url: str) -> dict[str, Any]:
        return {
            "status": "suspicious",
            "risk_score": 72,
            "threat_type": "phishing",
            "reason": ["Suspicious domain pattern", "Unusual URL structure"],
        }

    with _make_client(tmp_path, ml_predict_fn=suspicious_ml) as client:
        res = client.post(
            "/api/scan",
            json={
                "url": "https://rural-kyc-update.example/login",
                "source": "monitoring",
                "mode": "24x7",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "suspicious"
        assert body["action"] == "warn"
        assert body["risk_score"] == 72
        assert body["threat_type"] == "phishing"
        assert body["ml_used"] is True
        assert body["ml_available"] is True
        assert "Suspicious domain pattern" in body["reasons"]


def test_scan_ml_unavailable_applies_conservative_warning_policy(tmp_path: Path) -> None:
    with _make_client(tmp_path, ml_predict_fn=None) as client:
        res = client.post(
            "/api/scan",
            json={
                "url": "https://unseen-portal.example/offers",
                "source": "download",
                "mode": "periodic",
            },
        )
        assert res.status_code == 200
        body = res.json()
        # Must NEVER fabricate a 'safe' result when ML is unavailable
        assert body["status"] == "unknown"
        assert body["action"] == "warn"
        assert body["ml_used"] is True
        assert body["ml_available"] is False


def test_scan_ml_error_and_invalid_response_handled_gracefully(tmp_path: Path) -> None:
    def broken_ml(_url: str) -> dict[str, Any]:
        raise RuntimeError("Model weights file missing")

    with _make_client(tmp_path, ml_predict_fn=broken_ml) as client:
        res = client.post(
            "/api/scan",
            json={"url": "https://another-site.example/page", "source": "manual"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "unknown"
        assert body["action"] == "warn"
        assert body["ml_available"] is False

    def malformed_ml(_url: str) -> dict[str, Any]:
        return {"status": "invalid_label", "risk_score": 999}

    with _make_client(tmp_path, ml_predict_fn=malformed_ml) as client:
        res = client.post(
            "/api/scan",
            json={"url": "https://another-site.example/page2", "source": "manual"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "unknown"
        assert body["action"] == "warn"


def test_scan_history_and_detail_endpoints(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        first = client.post(
            "/api/scan",
            json={"url": "https://phishing-bank.test/a", "source": "browser", "mode": "24x7"},
        ).json()
        client.post(
            "/api/scan",
            json={"url": "https://unknown-site.example/b", "source": "manual", "mode": "manual"},
        )

        hist = client.get("/api/scan/history?status=malicious")
        assert hist.status_code == 200
        assert hist.json()["total"] == 1
        assert hist.json()["items"][0]["scan_id"] == first["scan_id"]

        detail = client.get(f"/api/scan/{first['scan_id']}")
        assert detail.status_code == 200
        assert detail.json()["domain"] == "phishing-bank.test"
