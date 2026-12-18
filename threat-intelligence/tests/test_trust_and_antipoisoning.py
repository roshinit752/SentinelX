"""Tests for trust levels, source reliability, server-side verification, and anti-poisoning."""

from __future__ import annotations

from pathlib import Path

import pytest

from threat_intel.config import ThreatIntelSettings
from threat_intel.database import init_threat_intel_db
from threat_intel.models import IndicatorType, SourceType, TrustLevel, VerificationStatus
from threat_intel.repository import ThreatIntelRepository
from threat_intel.trust import UnauthorizedActionError


def test_user_reports_cannot_poison_or_self_verify(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_trust.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path, TI_ADMIN_TOKEN="secret-admin-key")
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    # Malicious user tries submitting with inflated reliability=100 and confidence=100
    rec, _ = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="legit-community-portal.example",
        source_name="user:attacker1",
        source_type=SourceType.USER_REPORT,
        reliability_score=100,
        threat_type="phishing",
        raw_confidence=100,
    )
    assert rec.verified is False
    assert rec.verification_status == VerificationStatus.PENDING
    assert rec.trust_level in (TrustLevel.LOW, TrustLevel.UNTRUSTED)
    assert rec.confidence <= 45

    # Repeating from same user cannot escalate source_count or trust
    for _ in range(5):
        rec_repeat, out = repo.ingest_indicator(
            indicator_type=IndicatorType.DOMAIN,
            raw_value="legit-community-portal.example",
            source_name="user:attacker1",
            source_type=SourceType.USER_REPORT,
            reliability_score=100,
            raw_confidence=100,
        )
        assert out == "duplicate_same_source"
        assert rec_repeat.source_count == 1
        assert rec_repeat.verified is False

    # Even 3 distinct user reports only reach MEDIUM/PENDING, NEVER VERIFIED without review/feeds
    for idx in (2, 3):
        rec_multi, _ = repo.ingest_indicator(
            indicator_type=IndicatorType.DOMAIN,
            raw_value="legit-community-portal.example",
            source_name=f"user:reporter{idx}",
            source_type=SourceType.USER_REPORT,
            reliability_score=90,
            raw_confidence=95,
        )
    assert rec_multi.source_count == 3
    assert rec_multi.trust_level == TrustLevel.MEDIUM
    assert rec_multi.verification_status == VerificationStatus.PENDING
    assert rec_multi.verified is False


def test_corroboration_between_medium_feeds_and_admin_verification_safeguards(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_corrob.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path, TI_ADMIN_TOKEN="top-secret-token")
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    # Single medium-reliability feed (reliability=75) -> PENDING, MEDIUM
    r1, _ = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="suspicious-loan.test",
        source_name="feed_a",
        source_type=SourceType.FEED,
        reliability_score=75,
        raw_confidence=78,
    )
    assert r1.trust_level == TrustLevel.MEDIUM
    assert r1.verified is False

    # Second independent feed corroborates -> confidence crosses >=80 and source_count=2 -> VERIFIED
    r2, out = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="suspicious-loan.test",
        source_name="feed_b",
        source_type=SourceType.FEED,
        reliability_score=76,
        raw_confidence=78,
    )
    assert out == "corroborated"
    assert r2.source_count == 2
    assert r2.trust_level == TrustLevel.HIGH
    assert r2.verified is True

    # Unauthorized verification attempt must fail
    r_low, _ = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="manual-check.test",
        source_name="user:alice",
        source_type=SourceType.USER_REPORT,
    )
    with pytest.raises(UnauthorizedActionError):
        repo.verify_indicator(r_low.id, admin_token="wrong-token")

    # Valid admin token succeeds
    verified = repo.verify_indicator(r_low.id, admin_token="top-secret-token", actor="analyst")
    assert verified is not None
    assert verified.verified is True
    assert verified.trust_level == TrustLevel.VERIFIED
