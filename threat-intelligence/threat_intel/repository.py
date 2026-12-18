"""SQLite repository for Person 4 Threat Intelligence storage, dedup, trust, expiry & Evidence sync."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any

from threat_intel.config import ThreatIntelSettings
from threat_intel.database import get_connection, utc_now_iso
from threat_intel.expiry import compute_expires_at, is_indicator_stale, is_timestamp_expired
from threat_intel.models import (
    FeedRunRecord,
    FeedRunStatus,
    FeedSourceRecord,
    IndicatorSourceRecord,
    IndicatorType,
    SeverityLevel,
    SourceType,
    ThreatIndicatorRecord,
    TrustLevel,
    VerificationStatus,
)
from threat_intel.normalization import NormalizedIndicator, normalize_indicator
from threat_intel.trust import (
    clamp_source_reliability,
    compute_source_confidence,
    evaluate_indicator_trust,
    verify_admin_authorization,
)


def _severity_from_confidence(confidence: int, threat_type: str) -> SeverityLevel:
    lowered = threat_type.lower()
    if confidence >= 90 or any(k in lowered for k in ("ransomware", "malware", "trojan", "banking")):
        return SeverityLevel.CRITICAL
    if confidence >= 75 or "phish" in lowered:
        return SeverityLevel.HIGH
    if confidence >= 45:
        return SeverityLevel.MEDIUM
    return SeverityLevel.LOW


class ThreatIntelRepository:
    """Data-access layer for Person 4 Threat Intelligence and Evidence Book synchronization."""

    def __init__(self, db_path: str, settings: ThreatIntelSettings | None = None) -> None:
        self.db_path = db_path
        self.settings = settings or ThreatIntelSettings(TI_DATABASE_PATH=db_path)

    # ------------------------------------------------------------------
    # Row Mappers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_indicator(row: sqlite3.Row) -> ThreatIndicatorRecord:
        return ThreatIndicatorRecord(
            id=row["id"],
            indicator_type=IndicatorType(row["indicator_type"]),
            raw_value=row["raw_value"],
            normalized_value=row["normalized_value"],
            indicator_hash=row["indicator_hash"],
            hostname=row["hostname"],
            domain=row["domain"],
            threat_type=row["threat_type"],
            severity=SeverityLevel(row["severity"]),
            confidence=row["confidence"],
            trust_level=TrustLevel(row["trust_level"]),
            verification_status=VerificationStatus(row["verification_status"]),
            verified=bool(row["verified"]),
            source_count=row["source_count"],
            primary_source=row["primary_source"],
            description=row["description"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            expires_at=row["expires_at"],
            is_delisted=bool(row["is_delisted"]),
            delisted_at=row["delisted_at"],
            delist_reason=row["delist_reason"],
            delisted_by=row["delisted_by"],
            evidence_entry_id=row["evidence_entry_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_source(row: sqlite3.Row) -> IndicatorSourceRecord:
        return IndicatorSourceRecord(
            id=row["id"],
            indicator_id=row["indicator_id"],
            source_name=row["source_name"],
            source_type=SourceType(row["source_type"]),
            reliability_score=row["reliability_score"],
            confidence=row["confidence"],
            threat_type=row["threat_type"],
            raw_indicator=row["raw_indicator"],
            external_ref=row["external_ref"],
            report_count=row["report_count"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
        )

    @staticmethod
    def _row_to_feed_source(row: sqlite3.Row) -> FeedSourceRecord:
        return FeedSourceRecord(
            id=row["id"],
            name=row["name"],
            provider_type=row["provider_type"],
            url=row["url"],
            enabled=bool(row["enabled"]),
            reliability_score=row["reliability_score"],
            default_threat_type=row["default_threat_type"],
            default_ttl_hours=row["default_ttl_hours"],
            rate_limit_seconds=row["rate_limit_seconds"],
            last_run_at=row["last_run_at"],
            last_success_at=row["last_success_at"],
            consecutive_failures=row["consecutive_failures"],
        )

    @staticmethod
    def _row_to_feed_run(row: sqlite3.Row) -> FeedRunRecord:
        return FeedRunRecord(
            id=row["id"],
            feed_name=row["feed_name"],
            status=FeedRunStatus(row["status"]),
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            fetched_count=row["fetched_count"],
            valid_count=row["valid_count"],
            invalid_count=row["invalid_count"],
            duplicate_count=row["duplicate_count"],
            inserted_count=row["inserted_count"],
            updated_count=row["updated_count"],
            skipped_delisted_count=row["skipped_delisted_count"],
            error_message=row["error_message"],
        )

    # ------------------------------------------------------------------
    # Feed Source Registry & Run History
    # ------------------------------------------------------------------

    def upsert_feed_source(
        self,
        *,
        name: str,
        provider_type: str,
        url: str,
        enabled: bool,
        reliability_score: int,
        default_threat_type: str = "malware",
        default_ttl_hours: int = 168,
        rate_limit_seconds: int = 300,
    ) -> FeedSourceRecord:
        now = utc_now_iso()
        bounded_rel = max(0, min(100, reliability_score))
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO feed_sources (
                    name, provider_type, url, enabled, reliability_score,
                    default_threat_type, default_ttl_hours, rate_limit_seconds,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    provider_type = excluded.provider_type,
                    url = excluded.url,
                    enabled = excluded.enabled,
                    reliability_score = excluded.reliability_score,
                    default_threat_type = excluded.default_threat_type,
                    default_ttl_hours = excluded.default_ttl_hours,
                    rate_limit_seconds = excluded.rate_limit_seconds,
                    updated_at = excluded.updated_at
                """,
                (
                    name,
                    provider_type,
                    url,
                    1 if enabled else 0,
                    bounded_rel,
                    default_threat_type,
                    default_ttl_hours,
                    rate_limit_seconds,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM feed_sources WHERE name = ?", (name,)).fetchone()
            return self._row_to_feed_source(row)

    def get_feed_source(self, name: str) -> FeedSourceRecord | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM feed_sources WHERE name = ?", (name,)).fetchone()
            return self._row_to_feed_source(row) if row else None

    def list_feed_sources(self) -> list[FeedSourceRecord]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute("SELECT * FROM feed_sources ORDER BY name ASC").fetchall()
            return [self._row_to_feed_source(r) for r in rows]

    def start_feed_run(self, feed_name: str) -> FeedRunRecord:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO feed_runs (feed_name, status, started_at)
                VALUES (?, 'running', ?)
                """,
                (feed_name, now),
            )
            conn.execute(
                "UPDATE feed_sources SET last_run_at = ?, updated_at = ? WHERE name = ?",
                (now, now, feed_name),
            )
            row = conn.execute("SELECT * FROM feed_runs WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_feed_run(row)

    def finish_feed_run(
        self,
        run_id: int,
        *,
        feed_name: str,
        status: FeedRunStatus,
        fetched_count: int = 0,
        valid_count: int = 0,
        invalid_count: int = 0,
        duplicate_count: int = 0,
        inserted_count: int = 0,
        updated_count: int = 0,
        skipped_delisted_count: int = 0,
        error_message: str = "",
    ) -> FeedRunRecord:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                UPDATE feed_runs
                SET status = ?,
                    finished_at = ?,
                    fetched_count = ?,
                    valid_count = ?,
                    invalid_count = ?,
                    duplicate_count = ?,
                    inserted_count = ?,
                    updated_count = ?,
                    skipped_delisted_count = ?,
                    error_message = ?
                WHERE id = ?
                """,
                (
                    status.value,
                    now,
                    fetched_count,
                    valid_count,
                    invalid_count,
                    duplicate_count,
                    inserted_count,
                    updated_count,
                    skipped_delisted_count,
                    error_message[:1000],
                    run_id,
                ),
            )
            if status in (FeedRunStatus.SUCCESS, FeedRunStatus.PARTIAL):
                conn.execute(
                    """
                    UPDATE feed_sources
                    SET last_success_at = ?, consecutive_failures = 0, updated_at = ?
                    WHERE name = ?
                    """,
                    (now, now, feed_name),
                )
            elif status == FeedRunStatus.FAILED:
                conn.execute(
                    """
                    UPDATE feed_sources
                    SET consecutive_failures = consecutive_failures + 1, updated_at = ?
                    WHERE name = ?
                    """,
                    (now, feed_name),
                )
            row = conn.execute("SELECT * FROM feed_runs WHERE id = ?", (run_id,)).fetchone()
            return self._row_to_feed_run(row)

    def list_feed_runs(
        self, *, feed_name: str | None = None, limit: int = 50
    ) -> list[FeedRunRecord]:
        with get_connection(self.db_path) as conn:
            if feed_name:
                rows = conn.execute(
                    "SELECT * FROM feed_runs WHERE feed_name = ? ORDER BY id DESC LIMIT ?",
                    (feed_name, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM feed_runs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_feed_run(r) for r in rows]

    # ------------------------------------------------------------------
    # Indicator Ingestion, Deduplication & Evidence Synchronization
    # ------------------------------------------------------------------

    @staticmethod
    def _write_audit(
        conn: sqlite3.Connection,
        *,
        indicator_id: int,
        action: str,
        actor: str,
        previous_status: str,
        new_status: str,
        details: str,
        now: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO indicator_audit_log (
                indicator_id, action, actor, previous_status, new_status, details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (indicator_id, action, actor, previous_status, new_status, details[:1000], now),
        )

    @staticmethod
    def _sync_single_indicator_to_evidence(
        conn: sqlite3.Connection,
        indicator_id: int,
        now: str,
    ) -> int | None:
        row = conn.execute(
            "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
        ).fetchone()
        if row is None:
            return None

        is_active_verified = (
            row["verified"] == 1
            and row["is_delisted"] == 0
            and row["verification_status"] == VerificationStatus.VERIFIED.value
            and not is_timestamp_expired(row["expires_at"])
        )

        if not is_active_verified:
            if row["evidence_entry_id"] is not None:
                conn.execute(
                    "DELETE FROM evidence_entries WHERE id = ?",
                    (row["evidence_entry_id"],),
                )
                conn.execute(
                    "UPDATE threat_indicators SET evidence_entry_id = NULL, updated_at = ? WHERE id = ?",
                    (now, indicator_id),
                )
            else:
                conn.execute(
                    "DELETE FROM evidence_entries WHERE indicator_type = ? AND value = ?",
                    (row["indicator_type"], row["normalized_value"]),
                )
            return None

        # Upsert into Backend 1's evidence_entries table
        existing_ev = conn.execute(
            "SELECT id FROM evidence_entries WHERE indicator_type = ? AND value = ?",
            (row["indicator_type"], row["normalized_value"]),
        ).fetchone()
        source_label = f"threat_intel:{row['primary_source']}"
        if existing_ev is None:
            cur = conn.execute(
                """
                INSERT INTO evidence_entries (
                    indicator_type, value, threat_type, severity, confidence,
                    verified, source, description, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    row["indicator_type"],
                    row["normalized_value"],
                    row["threat_type"],
                    row["severity"],
                    row["confidence"],
                    source_label,
                    row["description"],
                    row["created_at"],
                    now,
                ),
            )
            ev_id = cur.lastrowid
        else:
            ev_id = existing_ev["id"]
            conn.execute(
                """
                UPDATE evidence_entries
                SET threat_type = ?,
                    severity = ?,
                    confidence = ?,
                    verified = 1,
                    source = ?,
                    description = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    row["threat_type"],
                    row["severity"],
                    row["confidence"],
                    source_label,
                    row["description"],
                    now,
                    ev_id,
                ),
            )

        conn.execute(
            "UPDATE threat_indicators SET evidence_entry_id = ?, updated_at = ? WHERE id = ?",
            (ev_id, now, indicator_id),
        )
        return ev_id

    def ingest_indicator(
        self,
        *,
        indicator_type: IndicatorType,
        raw_value: str,
        source_name: str,
        source_type: SourceType = SourceType.FEED,
        reliability_score: int = 80,
        threat_type: str = "malware",
        severity: SeverityLevel | None = None,
        raw_confidence: int | None = None,
        description: str = "",
        external_ref: str = "",
        metadata: dict[str, Any] | None = None,
        ttl_hours: int | None = None,
        explicit_expires_at: str | None = None,
        analyst_verified: bool = False,
        admin_token: str | None = None,
    ) -> tuple[ThreatIndicatorRecord, str]:
        """Normalize, deduplicate, score trust, and store an indicator safely.

        Returns `(record, outcome)` where `outcome` is one of:
        `'inserted'`, `'updated'`, `'duplicate_same_source'`, `'corroborated'`, `'skipped_delisted'`.
        """
        if analyst_verified:
            verify_admin_authorization(
                self.settings,
                provided_token=admin_token,
                server_authorized=(source_type == SourceType.ADMIN),
            )

        normalized: NormalizedIndicator = normalize_indicator(
            indicator_type,
            raw_value,
            max_url_length=self.settings.max_url_length,
        )
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()

        clean_threat_type = (threat_type or "malware").strip().lower()[:100] or "malware"
        clean_source_name = source_name.strip()[:120] or "unknown_source"
        clean_desc = (description or "").strip()[:1000]
        capped_rel = clamp_source_reliability(reliability_score, source_type, self.settings)
        src_conf = compute_source_confidence(raw_confidence, capped_rel, source_type, self.settings)
        meta_json = json.dumps(metadata or {}, sort_keys=True)

        with get_connection(self.db_path) as conn:
            existing = conn.execute(
                "SELECT * FROM threat_indicators WHERE indicator_hash = ?",
                (normalized.indicator_hash,),
            ).fetchone()

            if existing is None:
                expires_at = compute_expires_at(
                    indicator_type,
                    self.settings,
                    now=now_dt,
                    override_ttl_hours=ttl_hours,
                    explicit_expires_at=explicit_expires_at,
                )
                initial_sources = [
                    {
                        "source_name": clean_source_name,
                        "source_type": source_type.value,
                        "reliability_score": capped_rel,
                        "confidence": src_conf,
                    }
                ]
                trust_eval = evaluate_indicator_trust(
                    sources=initial_sources,
                    is_delisted=False,
                    is_expired=False,
                    analyst_verified=analyst_verified,
                    settings=self.settings,
                )
                eff_severity = severity or _severity_from_confidence(
                    trust_eval.confidence, clean_threat_type
                )
                cur = conn.execute(
                    """
                    INSERT INTO threat_indicators (
                        indicator_type, raw_value, normalized_value, indicator_hash,
                        hostname, domain, threat_type, severity, confidence,
                        trust_level, verification_status, verified, source_count,
                        primary_source, description, first_seen_at, last_seen_at,
                        expires_at, is_delisted, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        normalized.indicator_type.value,
                        raw_value.strip()[:2048],
                        normalized.normalized_value,
                        normalized.indicator_hash,
                        normalized.hostname,
                        normalized.domain,
                        clean_threat_type,
                        eff_severity.value,
                        trust_eval.confidence,
                        trust_eval.trust_level.value,
                        trust_eval.verification_status.value,
                        1 if trust_eval.verified else 0,
                        clean_source_name,
                        clean_desc,
                        now,
                        now,
                        expires_at,
                        now,
                        now,
                    ),
                )
                ind_id = cur.lastrowid
                conn.execute(
                    """
                    INSERT INTO indicator_sources (
                        indicator_id, source_name, source_type, reliability_score,
                        confidence, threat_type, raw_indicator, external_ref,
                        metadata_json, first_seen_at, last_seen_at, report_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        ind_id,
                        clean_source_name,
                        source_type.value,
                        capped_rel,
                        src_conf,
                        clean_threat_type,
                        raw_value.strip()[:2048],
                        external_ref[:500],
                        meta_json,
                        now,
                        now,
                    ),
                )
                self._write_audit(
                    conn,
                    indicator_id=ind_id,
                    action="created",
                    actor=clean_source_name,
                    previous_status="",
                    new_status=trust_eval.verification_status.value,
                    details=f"trust={trust_eval.trust_level.value}, confidence={trust_eval.confidence}",
                    now=now,
                )
                self._sync_single_indicator_to_evidence(conn, ind_id, now)
                row = conn.execute("SELECT * FROM threat_indicators WHERE id = ?", (ind_id,)).fetchone()
                return self._row_to_indicator(row), "inserted"

            # Existing indicator found -> record source observation & prevent duplicate inflation
            ind_id = existing["id"]
            prev_status = existing["verification_status"]
            existing_src = conn.execute(
                "SELECT id FROM indicator_sources WHERE indicator_id = ? AND source_name = ?",
                (ind_id, clean_source_name),
            ).fetchone()

            if existing_src is None:
                conn.execute(
                    """
                    INSERT INTO indicator_sources (
                        indicator_id, source_name, source_type, reliability_score,
                        confidence, threat_type, raw_indicator, external_ref,
                        metadata_json, first_seen_at, last_seen_at, report_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        ind_id,
                        clean_source_name,
                        source_type.value,
                        capped_rel,
                        src_conf,
                        clean_threat_type,
                        raw_value.strip()[:2048],
                        external_ref[:500],
                        meta_json,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE indicator_sources
                    SET reliability_score = MAX(reliability_score, ?),
                        confidence = MAX(confidence, ?),
                        threat_type = ?,
                        external_ref = CASE WHEN ? != '' THEN ? ELSE external_ref END,
                        metadata_json = ?,
                        last_seen_at = ?,
                        report_count = report_count + 1
                    WHERE id = ?
                    """,
                    (
                        capped_rel,
                        src_conf,
                        clean_threat_type,
                        external_ref[:500],
                        external_ref[:500],
                        meta_json,
                        now,
                        existing_src["id"],
                    ),
                )

            source_rows = conn.execute(
                "SELECT * FROM indicator_sources WHERE indicator_id = ?", (ind_id,)
            ).fetchall()
            source_dicts = [dict(r) for r in source_rows]
            source_count = len(source_dicts)

            # Anti-poisoning: delisted indicators CANNOT be re-enabled by external feeds or users
            if existing["is_delisted"] == 1:
                conn.execute(
                    "UPDATE threat_indicators SET last_seen_at = ?, source_count = ?, updated_at = ? WHERE id = ?",
                    (now, source_count, now, ind_id),
                )
                self._write_audit(
                    conn,
                    indicator_id=ind_id,
                    action="skipped_delisted",
                    actor=clean_source_name,
                    previous_status=prev_status,
                    new_status=VerificationStatus.DELISTED.value,
                    details="Blocked re-activation of delisted indicator by feed/report.",
                    now=now,
                )
                row = conn.execute("SELECT * FROM threat_indicators WHERE id = ?", (ind_id,)).fetchone()
                return self._row_to_indicator(row), "skipped_delisted"

            was_expired = (
                existing["verification_status"] == VerificationStatus.EXPIRED.value
                or is_timestamp_expired(existing["expires_at"], now=now_dt)
            )
            # Only trusted feeds or admin can renew an expired indicator's TTL
            can_renew = source_type in (SourceType.FEED, SourceType.ADMIN)
            new_expires_at = existing["expires_at"]
            still_expired = was_expired
            if can_renew:
                new_expires_at = compute_expires_at(
                    indicator_type,
                    self.settings,
                    now=now_dt,
                    override_ttl_hours=ttl_hours,
                    explicit_expires_at=explicit_expires_at,
                )
                still_expired = False

            was_admin_verified = (
                existing["trust_level"] == TrustLevel.VERIFIED.value
                and existing["verified"] == 1
                and not was_expired
            )
            trust_eval = evaluate_indicator_trust(
                sources=source_dicts,
                is_delisted=False,
                is_expired=still_expired,
                analyst_verified=(analyst_verified or was_admin_verified),
                settings=self.settings,
            )

            eff_severity = SeverityLevel(existing["severity"])
            if severity is not None and source_type in (SourceType.FEED, SourceType.ADMIN):
                eff_severity = severity
            elif trust_eval.confidence > existing["confidence"]:
                eff_severity = _severity_from_confidence(trust_eval.confidence, clean_threat_type)

            eff_description = existing["description"] or clean_desc
            if clean_desc and source_type in (SourceType.FEED, SourceType.ADMIN):
                eff_description = clean_desc

            conn.execute(
                """
                UPDATE threat_indicators
                SET threat_type = ?,
                    severity = ?,
                    confidence = ?,
                    trust_level = ?,
                    verification_status = ?,
                    verified = ?,
                    source_count = ?,
                    description = ?,
                    last_seen_at = ?,
                    expires_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    clean_threat_type if source_type != SourceType.USER_REPORT else existing["threat_type"],
                    eff_severity.value,
                    trust_eval.confidence,
                    trust_eval.trust_level.value,
                    trust_eval.verification_status.value,
                    1 if trust_eval.verified else 0,
                    source_count,
                    eff_description,
                    now,
                    new_expires_at,
                    now,
                    ind_id,
                ),
            )

            if existing_src is None:
                outcome = "corroborated"
            elif was_expired and can_renew:
                outcome = "updated"
            else:
                outcome = "duplicate_same_source"

            self._write_audit(
                conn,
                indicator_id=ind_id,
                action=outcome,
                actor=clean_source_name,
                previous_status=prev_status,
                new_status=trust_eval.verification_status.value,
                details=f"source_count={source_count}, trust={trust_eval.trust_level.value}",
                now=now,
            )
            self._sync_single_indicator_to_evidence(conn, ind_id, now)
            row = conn.execute("SELECT * FROM threat_indicators WHERE id = ?", (ind_id,)).fetchone()
            return self._row_to_indicator(row), outcome

    # ------------------------------------------------------------------
    # Privileged Verification, Delisting, Reinstatement & Expiry
    # ------------------------------------------------------------------

    def verify_indicator(
        self,
        indicator_id: int,
        *,
        actor: str = "admin",
        admin_token: str | None = None,
        server_authorized: bool = False,
        notes: str = "",
    ) -> ThreatIndicatorRecord | None:
        """Server-authorized verification promoting an indicator to VERIFIED."""
        verify_admin_authorization(
            self.settings,
            provided_token=admin_token,
            server_authorized=server_authorized,
        )
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            if row is None:
                return None

            prev_status = row["verification_status"]
            ind_type = IndicatorType(row["indicator_type"])
            new_expiry = row["expires_at"]
            if is_timestamp_expired(new_expiry, now=now_dt) or not new_expiry:
                new_expiry = compute_expires_at(ind_type, self.settings, now=now_dt)

            new_conf = max(int(row["confidence"]), 92)
            conn.execute(
                """
                UPDATE threat_indicators
                SET is_delisted = 0,
                    delisted_at = NULL,
                    delist_reason = '',
                    delisted_by = '',
                    verification_status = 'verified',
                    trust_level = 'verified',
                    verified = 1,
                    confidence = ?,
                    expires_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_conf, new_expiry, now, indicator_id),
            )
            self._write_audit(
                conn,
                indicator_id=indicator_id,
                action="verified",
                actor=actor,
                previous_status=prev_status,
                new_status=VerificationStatus.VERIFIED.value,
                details=notes or "Verified via server-side review.",
                now=now,
            )
            self._sync_single_indicator_to_evidence(conn, indicator_id, now)
            updated = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            return self._row_to_indicator(updated)

    def delist_indicator(
        self,
        indicator_id: int,
        *,
        reason: str,
        actor: str = "admin",
        admin_token: str | None = None,
        server_authorized: bool = False,
    ) -> ThreatIndicatorRecord | None:
        """Delist an indicator, deactivate it from Evidence Book, and retain source history."""
        verify_admin_authorization(
            self.settings,
            provided_token=admin_token,
            server_authorized=server_authorized,
        )
        now = utc_now_iso()
        clean_reason = reason.strip()[:500] or "Delisted by administrator"
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            if row is None:
                return None

            prev_status = row["verification_status"]
            conn.execute(
                """
                UPDATE threat_indicators
                SET is_delisted = 1,
                    delisted_at = ?,
                    delist_reason = ?,
                    delisted_by = ?,
                    verification_status = 'delisted',
                    trust_level = 'untrusted',
                    verified = 0,
                    updated_at = ?
                WHERE id = ?
                """,
                (now, clean_reason, actor, now, indicator_id),
            )
            self._write_audit(
                conn,
                indicator_id=indicator_id,
                action="delisted",
                actor=actor,
                previous_status=prev_status,
                new_status=VerificationStatus.DELISTED.value,
                details=clean_reason,
                now=now,
            )
            self._sync_single_indicator_to_evidence(conn, indicator_id, now)
            updated = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            return self._row_to_indicator(updated)

    def reinstate_indicator(
        self,
        indicator_id: int,
        *,
        actor: str = "admin",
        admin_token: str | None = None,
        server_authorized: bool = False,
        verify_immediately: bool = False,
    ) -> ThreatIndicatorRecord | None:
        """Admin-only reinstatement of a previously delisted indicator."""
        verify_admin_authorization(
            self.settings,
            provided_token=admin_token,
            server_authorized=server_authorized,
        )
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            if row is None:
                return None

            prev_status = row["verification_status"]
            source_dicts = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM indicator_sources WHERE indicator_id = ?", (indicator_id,)
                ).fetchall()
            ]
            new_expiry = compute_expires_at(
                IndicatorType(row["indicator_type"]),
                self.settings,
                now=now_dt,
            )
            trust_eval = evaluate_indicator_trust(
                sources=source_dicts,
                is_delisted=False,
                is_expired=False,
                analyst_verified=verify_immediately,
                settings=self.settings,
            )
            conn.execute(
                """
                UPDATE threat_indicators
                SET is_delisted = 0,
                    delisted_at = NULL,
                    delist_reason = '',
                    delisted_by = '',
                    verification_status = ?,
                    trust_level = ?,
                    verified = ?,
                    confidence = ?,
                    expires_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    trust_eval.verification_status.value,
                    trust_eval.trust_level.value,
                    1 if trust_eval.verified else 0,
                    trust_eval.confidence,
                    new_expiry,
                    now,
                    indicator_id,
                ),
            )
            self._write_audit(
                conn,
                indicator_id=indicator_id,
                action="reinstated",
                actor=actor,
                previous_status=prev_status,
                new_status=trust_eval.verification_status.value,
                details=f"verify_immediately={verify_immediately}",
                now=now,
            )
            self._sync_single_indicator_to_evidence(conn, indicator_id, now)
            updated = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            return self._row_to_indicator(updated)

    def expire_stale_indicators(self, *, now: datetime | None = None) -> int:
        """Expire indicators past expires_at and deactivate them in Evidence Book."""
        ref = now or datetime.now(timezone.utc)
        now_iso = ref.isoformat()
        expired_count = 0
        with get_connection(self.db_path) as conn:
            candidates = conn.execute(
                """
                SELECT * FROM threat_indicators
                WHERE is_delisted = 0
                  AND verification_status IN ('pending', 'verified')
                  AND expires_at IS NOT NULL
                """
            ).fetchall()
            for row in candidates:
                if not is_timestamp_expired(row["expires_at"], now=ref):
                    continue
                ind_id = row["id"]
                prev_status = row["verification_status"]
                conn.execute(
                    """
                    UPDATE threat_indicators
                    SET verification_status = 'expired',
                        trust_level = 'low',
                        verified = 0,
                        confidence = MIN(confidence, 45),
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, ind_id),
                )
                self._write_audit(
                    conn,
                    indicator_id=ind_id,
                    action="expired",
                    actor="expiry_sweeper",
                    previous_status=prev_status,
                    new_status=VerificationStatus.EXPIRED.value,
                    details=f"Expired at {row['expires_at']}",
                    now=now_iso,
                )
                self._sync_single_indicator_to_evidence(conn, ind_id, now_iso)
                expired_count += 1
        return expired_count

    def list_stale_indicators(self, *, now: datetime | None = None) -> list[ThreatIndicatorRecord]:
        """Return active indicators whose last_seen_at exceeds stale_after_hours."""
        ref = now or datetime.now(timezone.utc)
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT * FROM threat_indicators
                WHERE is_delisted = 0
                  AND verification_status IN ('pending', 'verified')
                ORDER BY last_seen_at ASC
                """
            ).fetchall()
            return [
                self._row_to_indicator(r)
                for r in rows
                if is_indicator_stale(
                    r["last_seen_at"],
                    stale_after_hours=self.settings.stale_after_hours,
                    now=ref,
                )
            ]

    def sync_all_to_evidence_book(self) -> int:
        """Synchronize all active verified indicators into Backend 1's evidence_entries."""
        now = utc_now_iso()
        synced = 0
        with get_connection(self.db_path) as conn:
            rows = conn.execute("SELECT id FROM threat_indicators").fetchall()
            for row in rows:
                ev_id = self._sync_single_indicator_to_evidence(conn, row["id"], now)
                if ev_id is not None:
                    synced += 1
        return synced

    # ------------------------------------------------------------------
    # Queries & Backend 1 Adapter Helpers
    # ------------------------------------------------------------------

    def get_indicator(self, indicator_id: int) -> ThreatIndicatorRecord | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM threat_indicators WHERE id = ?", (indicator_id,)
            ).fetchone()
            return self._row_to_indicator(row) if row else None

    def get_indicator_by_value(
        self, indicator_type: IndicatorType, normalized_value: str
    ) -> ThreatIndicatorRecord | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT * FROM threat_indicators
                WHERE indicator_type = ? AND normalized_value = ?
                """,
                (indicator_type.value, normalized_value),
            ).fetchone()
            return self._row_to_indicator(row) if row else None

    def list_indicators(
        self,
        *,
        indicator_type: IndicatorType | None = None,
        verification_status: VerificationStatus | None = None,
        trust_level: TrustLevel | None = None,
        active_only: bool = False,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[ThreatIndicatorRecord]]:
        clauses: list[str] = []
        params: list[Any] = []
        if indicator_type is not None:
            clauses.append("indicator_type = ?")
            params.append(indicator_type.value)
        if verification_status is not None:
            clauses.append("verification_status = ?")
            params.append(verification_status.value)
        if trust_level is not None:
            clauses.append("trust_level = ?")
            params.append(trust_level.value)
        if active_only:
            clauses.append("is_delisted = 0 AND verification_status = 'verified'")
        if search:
            clauses.append("(normalized_value LIKE ? OR threat_type LIKE ? OR primary_source LIKE ?)")
            pat = f"%{search.strip()}%"
            params.extend([pat, pat, pat])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with get_connection(self.db_path) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM threat_indicators {where_sql}", params
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM threat_indicators
                {where_sql}
                ORDER BY verified DESC, confidence DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            records = [self._row_to_indicator(r) for r in rows]
            if active_only:
                now_dt = datetime.now(timezone.utc)
                records = [r for r in records if not is_timestamp_expired(r.expires_at, now=now_dt)]
                total = len(records) if offset == 0 and len(records) < limit else total
            return total, records

    def get_indicator_sources(self, indicator_id: int) -> list[IndicatorSourceRecord]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM indicator_sources WHERE indicator_id = ? ORDER BY last_seen_at DESC",
                (indicator_id,),
            ).fetchall()
            return [self._row_to_source(r) for r in rows]

    def get_audit_log(self, indicator_id: int) -> list[dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM indicator_audit_log WHERE indicator_id = ? ORDER BY id DESC",
                (indicator_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def find_active_indicator(
        self, indicator_type: IndicatorType, normalized_value: str
    ) -> ThreatIndicatorRecord | None:
        """Return an indicator only if it is active (not delisted, not expired)."""
        rec = self.get_indicator_by_value(indicator_type, normalized_value)
        if rec is None or rec.is_delisted:
            return None
        if rec.verification_status in (
            VerificationStatus.EXPIRED,
            VerificationStatus.DELISTED,
            VerificationStatus.REJECTED,
        ):
            return None
        if is_timestamp_expired(rec.expires_at):
            return None
        return rec

    def find_active_domain_candidates(self, candidates: list[str]) -> list[ThreatIndicatorRecord]:
        """Return active domain indicators matching exact/parent dot-boundary candidates."""
        if not candidates:
            return []
        placeholders = ",".join("?" for _ in candidates)
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM threat_indicators
                WHERE indicator_type = 'domain'
                  AND normalized_value IN ({placeholders})
                  AND is_delisted = 0
                  AND verification_status IN ('verified', 'pending')
                ORDER BY verified DESC, confidence DESC
                """,
                candidates,
            ).fetchall()
        now_dt = datetime.now(timezone.utc)
        return [
            self._row_to_indicator(r)
            for r in rows
            if not is_timestamp_expired(r["expires_at"], now=now_dt)
        ]

    def is_suppressed_in_threat_intel(
        self, indicator_type: IndicatorType, normalized_value: str
    ) -> bool:
        """Return True if Threat Intel explicitly marked this indicator delisted, expired, or rejected."""
        rec = self.get_indicator_by_value(indicator_type, normalized_value)
        if rec is None:
            return False
        if rec.is_delisted or rec.verification_status in (
            VerificationStatus.DELISTED,
            VerificationStatus.EXPIRED,
            VerificationStatus.REJECTED,
        ):
            return True
        return is_timestamp_expired(rec.expires_at)

    def get_summary_stats(self) -> dict[str, Any]:
        with get_connection(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) FROM threat_indicators").fetchone()[0]
            by_status = {
                r["verification_status"]: r["cnt"]
                for r in conn.execute(
                    "SELECT verification_status, COUNT(*) AS cnt FROM threat_indicators GROUP BY verification_status"
                ).fetchall()
            }
            by_trust = {
                r["trust_level"]: r["cnt"]
                for r in conn.execute(
                    "SELECT trust_level, COUNT(*) AS cnt FROM threat_indicators GROUP BY trust_level"
                ).fetchall()
            }
            by_type = {
                r["indicator_type"]: r["cnt"]
                for r in conn.execute(
                    "SELECT indicator_type, COUNT(*) AS cnt FROM threat_indicators GROUP BY indicator_type"
                ).fetchall()
            }
            feed_count = conn.execute("SELECT COUNT(*) FROM feed_sources WHERE enabled = 1").fetchone()[0]
            last_run = conn.execute(
                "SELECT * FROM feed_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return {
                "total_indicators": total,
                "active_verified": by_status.get("verified", 0),
                "pending": by_status.get("pending", 0),
                "expired": by_status.get("expired", 0),
                "delisted": by_status.get("delisted", 0),
                "by_trust_level": by_trust,
                "by_indicator_type": by_type,
                "enabled_feeds": feed_count,
                "last_feed_run": self._row_to_feed_run(last_run).model_dump() if last_run else None,
            }
