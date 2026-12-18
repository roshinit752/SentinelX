"""Tests for indicator expiry, stale detection, delisting, and feed re-ingestion protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from threat_intel.config import ThreatIntelSettings
from threat_intel.database import get_connection, init_threat_intel_db
from threat_intel.models import IndicatorType, SourceType, TrustLevel, VerificationStatus
from threat_intel.repository import ThreatIntelRepository


def test_expiry_removes_from_active_evidence_and_retains_history(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_expiry.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path, TI_STALE_AFTER_HOURS=24)
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    future_expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    rec, _ = repo.ingest_indicator(
        indicator_type=IndicatorType.URL,
        raw_value="https://expired-campaign.test/claim",
        source_name="urlhaus",
        source_type=SourceType.FEED,
        reliability_score=88,
        raw_confidence=90,
        explicit_expires_at=future_expiry,
    )
    assert rec.verified is True
    assert rec.evidence_entry_id is not None

    # Sweep expired indicators after TTL passes
    expired_count = repo.expire_stale_indicators(
        now=datetime.now(timezone.utc) + timedelta(hours=2)
    )
    assert expired_count == 1

    after = repo.get_indicator(rec.id)
    assert after is not None
    assert after.verification_status == VerificationStatus.EXPIRED
    assert after.verified is False
    assert after.trust_level == TrustLevel.LOW
    assert after.evidence_entry_id is None

    # Active lookup must NOT return expired indicator
    assert repo.find_active_indicator(IndicatorType.URL, after.normalized_value) is None
    assert repo.is_suppressed_in_threat_intel(IndicatorType.URL, after.normalized_value) is True

    # Source history and audit trail are preserved
    assert len(repo.get_indicator_sources(rec.id)) == 1
    actions = [a["action"] for a in repo.get_audit_log(rec.id)]
    assert "expired" in actions

    # Evidence table must no longer contain the expired URL
    with get_connection(db_path) as conn:
        ev_cnt = conn.execute(
            "SELECT COUNT(*) FROM evidence_entries WHERE value = ?", (after.normalized_value,)
        ).fetchone()[0]
        assert ev_cnt == 0


def test_delisting_blocks_feed_resurrection_until_admin_reinstate(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_delist.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path, TI_ADMIN_TOKEN="adm-secret")
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    rec, _ = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="false-positive.example",
        source_name="openphish",
        source_type=SourceType.FEED,
        reliability_score=88,
        raw_confidence=90,
    )
    assert rec.verified is True
    assert rec.evidence_entry_id is not None

    delisted = repo.delist_indicator(
        rec.id,
        reason="Verified false positive by analyst",
        actor="analyst",
        admin_token="adm-secret",
    )
    assert delisted is not None
    assert delisted.is_delisted is True
    assert delisted.verification_status == VerificationStatus.DELISTED
    assert delisted.verified is False
    assert delisted.evidence_entry_id is None

    # External feed re-reporting must NOT re-activate a delisted indicator
    still_delisted, outcome = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="false-positive.example",
        source_name="urlhaus",
        source_type=SourceType.FEED,
        reliability_score=95,
        raw_confidence=99,
    )
    assert outcome == "skipped_delisted"
    assert still_delisted.is_delisted is True
    assert still_delisted.verified is False
    assert still_delisted.evidence_entry_id is None
    # New source history is still recorded for auditability
    assert still_delisted.source_count == 2

    # Admin reinstatement restores indicator safely
    reinstated = repo.reinstate_indicator(
        rec.id, admin_token="adm-secret", verify_immediately=True
    )
    assert reinstated is not None
    assert reinstated.is_delisted is False
    assert reinstated.verified is True
    assert reinstated.evidence_entry_id is not None
