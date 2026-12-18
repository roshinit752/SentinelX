"""Tests for SQLite schema initialization, constraints, non-destructive migrations, and deduplication."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from threat_intel.config import ThreatIntelSettings
from threat_intel.database import get_connection, init_threat_intel_db
from threat_intel.models import IndicatorType, SourceType
from threat_intel.repository import ThreatIntelRepository


def test_database_init_is_non_destructive_and_enforces_constraints(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_test.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path)
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    rec, outcome = repo.ingest_indicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value="Evil-Bank.TEST.",
        source_name="urlhaus",
        source_type=SourceType.FEED,
        reliability_score=88,
        threat_type="phishing",
        raw_confidence=90,
    )
    assert outcome == "inserted"
    assert rec.normalized_value == "evil-bank.test"

    # Re-running init_threat_intel_db must NEVER wipe existing rows
    init_threat_intel_db(db_path)
    loaded = repo.get_indicator(rec.id)
    assert loaded is not None
    assert loaded.normalized_value == "evil-bank.test"

    # Verify DB UNIQUE constraint prevents duplicate (indicator_type, normalized_value)
    with pytest.raises(sqlite3.IntegrityError):
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO threat_indicators (
                    indicator_type, raw_value, normalized_value, indicator_hash,
                    hostname, domain, threat_type, severity, confidence,
                    trust_level, verification_status, verified, source_count,
                    primary_source, description, first_seen_at, last_seen_at,
                    is_delisted, created_at, updated_at
                ) VALUES ('domain', 'evil-bank.test', 'evil-bank.test', 'otherhash',
                          'evil-bank.test', 'evil-bank.test', 'phishing', 'high', 80,
                          'high', 'verified', 1, 1, 'x', '', '2026-01-01', '2026-01-01',
                          0, '2026-01-01', '2026-01-01')
                """
            )


def test_duplicate_detection_normalizes_and_tracks_multiple_sources(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_dedup.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path)
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    r1, out1 = repo.ingest_indicator(
        indicator_type=IndicatorType.URL,
        raw_value="HTTPS://Drop.Example:443/payload.apk#v1",
        source_name="urlhaus",
        source_type=SourceType.FEED,
        reliability_score=88,
        threat_type="malware_download",
        raw_confidence=90,
    )
    assert out1 == "inserted"

    # Same URL normalized from the SAME source -> deduplicated, source_count stays 1
    r2, out2 = repo.ingest_indicator(
        indicator_type=IndicatorType.URL,
        raw_value="https://drop.example/payload.apk",
        source_name="urlhaus",
        source_type=SourceType.FEED,
        reliability_score=88,
        threat_type="malware_download",
        raw_confidence=90,
    )
    assert out2 == "duplicate_same_source"
    assert r2.id == r1.id
    assert r2.source_count == 1

    # Same URL from a SECOND independent source -> corroborated, source_count becomes 2
    r3, out3 = repo.ingest_indicator(
        indicator_type=IndicatorType.URL,
        raw_value="https://drop.example/payload.apk#mirror",
        source_name="openphish",
        source_type=SourceType.FEED,
        reliability_score=85,
        threat_type="phishing",
        raw_confidence=85,
    )
    assert out3 == "corroborated"
    assert r3.id == r1.id
    assert r3.source_count == 2

    sources = repo.get_indicator_sources(r1.id)
    assert {s.source_name for s in sources} == {"urlhaus", "openphish"}
    urlhaus_src = next(s for s in sources if s.source_name == "urlhaus")
    assert urlhaus_src.report_count == 2
