"""SQLite schema, safe migrations, and connection management for Person 4 Threat Intelligence."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
from typing import Iterator

logger = logging.getLogger(__name__)

# Ensures compatibility even when Threat Intelligence runs standalone before Backend 1 init_db().
EVIDENCE_COMPAT_SQL = """
CREATE TABLE IF NOT EXISTS evidence_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url', 'domain', 'pattern')),
    value TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    verified INTEGER NOT NULL DEFAULT 1 CHECK (verified IN (0, 1)),
    source TEXT NOT NULL DEFAULT 'evidence_book',
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (indicator_type, value)
);

CREATE INDEX IF NOT EXISTS idx_evidence_type_value
    ON evidence_entries (indicator_type, value);
"""

THREAT_INTEL_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS feed_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    reliability_score INTEGER NOT NULL CHECK (reliability_score BETWEEN 0 AND 100),
    default_threat_type TEXT NOT NULL DEFAULT 'malware',
    default_ttl_hours INTEGER NOT NULL DEFAULT 168 CHECK (default_ttl_hours >= 1),
    rate_limit_seconds INTEGER NOT NULL DEFAULT 300 CHECK (rate_limit_seconds >= 0),
    last_run_at TEXT,
    last_success_at TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url', 'domain', 'pattern')),
    raw_value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    indicator_hash TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    trust_level TEXT NOT NULL CHECK (trust_level IN ('untrusted', 'low', 'medium', 'high', 'verified')),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('pending', 'verified', 'rejected', 'expired', 'delisted')),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    source_count INTEGER NOT NULL DEFAULT 1 CHECK (source_count >= 1),
    primary_source TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT,
    is_delisted INTEGER NOT NULL DEFAULT 0 CHECK (is_delisted IN (0, 1)),
    delisted_at TEXT,
    delist_reason TEXT NOT NULL DEFAULT '',
    delisted_by TEXT NOT NULL DEFAULT '',
    evidence_entry_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (indicator_type, normalized_value),
    FOREIGN KEY (evidence_entry_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ti_type_norm
    ON threat_indicators (indicator_type, normalized_value);
CREATE INDEX IF NOT EXISTS idx_ti_hash
    ON threat_indicators (indicator_hash);
CREATE INDEX IF NOT EXISTS idx_ti_hostname
    ON threat_indicators (hostname);
CREATE INDEX IF NOT EXISTS idx_ti_domain
    ON threat_indicators (domain);
CREATE INDEX IF NOT EXISTS idx_ti_active_lookup
    ON threat_indicators (verification_status, is_delisted, expires_at);
CREATE INDEX IF NOT EXISTS idx_ti_trust_level
    ON threat_indicators (trust_level);

CREATE TABLE IF NOT EXISTS indicator_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_id INTEGER NOT NULL,
    source_name TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('feed', 'user_report', 'admin', 'scan')),
    reliability_score INTEGER NOT NULL CHECK (reliability_score BETWEEN 0 AND 100),
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    threat_type TEXT NOT NULL,
    raw_indicator TEXT NOT NULL,
    external_ref TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    report_count INTEGER NOT NULL DEFAULT 1 CHECK (report_count >= 1),
    UNIQUE (indicator_id, source_name),
    FOREIGN KEY (indicator_id) REFERENCES threat_indicators(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ind_sources_indicator_id
    ON indicator_sources (indicator_id);
CREATE INDEX IF NOT EXISTS idx_ind_sources_source_name
    ON indicator_sources (source_name);

CREATE TABLE IF NOT EXISTS feed_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'success', 'partial', 'failed', 'skipped')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    fetched_count INTEGER NOT NULL DEFAULT 0,
    valid_count INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    inserted_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    skipped_delisted_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_feed_runs_name_started
    ON feed_runs (feed_name, started_at DESC);

CREATE TABLE IF NOT EXISTS indicator_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    previous_status TEXT NOT NULL DEFAULT '',
    new_status TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (indicator_id) REFERENCES threat_indicators(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audit_indicator_created
    ON indicator_audit_log (indicator_id, created_at DESC);
"""


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


@contextmanager
def get_connection(db_path: str) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with foreign keys and clean commit/rollback."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_threat_intel_db(db_path: str) -> None:
    """Safely initialize Threat Intelligence tables without overwriting existing data."""
    with get_connection(db_path) as conn:
        conn.executescript(EVIDENCE_COMPAT_SQL)
        conn.executescript(THREAT_INTEL_SCHEMA_SQL)
    logger.info("Threat Intelligence SQLite schema initialized at %s", db_path)
