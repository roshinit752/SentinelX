"""SQLite database initialization and connection management."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
from typing import Iterator

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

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

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    original_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    domain TEXT NOT NULL,
    source TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('safe', 'suspicious', 'malicious', 'unknown')),
    action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'block')),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    threat_type TEXT NOT NULL,
    evidence_matched INTEGER NOT NULL DEFAULT 0 CHECK (evidence_matched IN (0, 1)),
    evidence_id INTEGER,
    ml_used INTEGER NOT NULL DEFAULT 0 CHECK (ml_used IN (0, 1)),
    ml_available INTEGER NOT NULL DEFAULT 0 CHECK (ml_available IN (0, 1)),
    reasons_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_history_created_at
    ON scan_history (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_history_status
    ON scan_history (status);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    threat_type TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'block')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    message TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_created
    ON alerts (status, created_at DESC);

CREATE TABLE IF NOT EXISTS mode_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_mode TEXT NOT NULL CHECK (active_mode IN ('24x7', 'periodic', 'manual')),
    periodic_interval_minutes INTEGER NOT NULL CHECK (periodic_interval_minutes >= 1),
    auto_block_threshold INTEGER NOT NULL CHECK (auto_block_threshold BETWEEN 50 AND 100),
    warn_threshold INTEGER NOT NULL CHECK (warn_threshold BETWEEN 10 AND 90),
    monitoring_enabled INTEGER NOT NULL DEFAULT 1 CHECK (monitoring_enabled IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    domain TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    reporter TEXT NOT NULL DEFAULT 'anonymous',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'rejected')),
    promoted_evidence_id INTEGER,
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    FOREIGN KEY (promoted_evidence_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_user_reports_status
    ON user_reports (status, created_at DESC);
"""

# Safe RFC 2606 (.test / .example) seed indicators for local demos.
DEMO_EVIDENCE_SEED = [
    (
        "domain",
        "phishing-bank.test",
        "phishing",
        "critical",
        98,
        1,
        "evidence_book_seed",
        "Verified demo phishing domain targeting rural banking credentials.",
    ),
    (
        "domain",
        "malware-drop.example",
        "malware_download",
        "critical",
        96,
        1,
        "evidence_book_seed",
        "Verified demo malicious APK/installer distribution domain.",
    ),
    (
        "url",
        "http://credential-harvest.test/verify-kyc",
        "phishing",
        "high",
        95,
        1,
        "evidence_book_seed",
        "Verified demo KYC phishing URL.",
    ),
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_connection(db_path: str) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and commit/close cleanly."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(
    db_path: str,
    *,
    default_mode: str = "24x7",
    periodic_interval_minutes: int = 15,
    auto_block_threshold: int = 80,
    warn_threshold: int = 40,
    seed_demo_evidence: bool = True,
) -> None:
    """Create all tables, initialize default mode settings, and optionally seed demo threats."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)

        conn.execute(
            """
            INSERT OR IGNORE INTO mode_settings (
                id, active_mode, periodic_interval_minutes,
                auto_block_threshold, warn_threshold, monitoring_enabled, updated_at
            ) VALUES (1, ?, ?, ?, ?, 1, ?)
            """,
            (
                default_mode,
                periodic_interval_minutes,
                auto_block_threshold,
                warn_threshold,
                now,
            ),
        )

        if seed_demo_evidence:
            count = conn.execute("SELECT COUNT(*) FROM evidence_entries").fetchone()[0]
            if count == 0:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO evidence_entries (
                        indicator_type, value, threat_type, severity, confidence,
                        verified, source, description, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [(*row, now, now) for row in DEMO_EVIDENCE_SEED],
                )
    logger.info("SQLite database initialized at %s", db_path)
