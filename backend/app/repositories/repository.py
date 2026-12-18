"""SQLite repository for scan history, Evidence Book, alerts, modes, and reports."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from app.database import get_connection, utc_now_iso
from app.schemas import (
    AlertItem,
    AlertStatus,
    EvidenceCreate,
    EvidenceEntry,
    EvidenceUpdate,
    IndicatorType,
    ModeConfig,
    ModeUpdateRequest,
    OperatingMode,
    ReportItem,
    ReportStatus,
    ScanResponse,
    ScanSource,
    SecurityAction,
    SeverityLevel,
    StatsSummary,
    ThreatStatus,
)


class DuplicateIndicatorError(ValueError):
    """Raised when attempting to insert a duplicate Evidence Book entry."""


class Repository:
    """Data-access layer encapsulating all SQLite queries."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    # ------------------------------------------------------------------
    # Evidence Book
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceEntry:
        return EvidenceEntry(
            id=row["id"],
            indicator_type=IndicatorType(row["indicator_type"]),
            value=row["value"],
            threat_type=row["threat_type"],
            severity=SeverityLevel(row["severity"]),
            confidence=row["confidence"],
            verified=bool(row["verified"]),
            source=row["source"],
            description=row["description"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create_evidence(self, payload: EvidenceCreate, normalized_value: str) -> EvidenceEntry:
        now = utc_now_iso()
        try:
            with get_connection(self.db_path) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO evidence_entries (
                        indicator_type, value, threat_type, severity, confidence,
                        verified, source, description, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload.indicator_type.value,
                        normalized_value,
                        payload.threat_type.strip().lower(),
                        payload.severity.value,
                        payload.confidence,
                        1 if payload.verified else 0,
                        payload.source.strip(),
                        payload.description.strip(),
                        now,
                        now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM evidence_entries WHERE id = ?",
                    (cur.lastrowid,),
                ).fetchone()
                return self._row_to_evidence(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateIndicatorError(
                f"Indicator ({payload.indicator_type.value}, '{normalized_value}') already exists."
            ) from exc

    def get_evidence(self, entry_id: int) -> EvidenceEntry | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM evidence_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            return self._row_to_evidence(row) if row else None

    def list_evidence(
        self,
        *,
        indicator_type: IndicatorType | None = None,
        verified: bool | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[EvidenceEntry]]:
        clauses: list[str] = []
        params: list[Any] = []
        if indicator_type is not None:
            clauses.append("indicator_type = ?")
            params.append(indicator_type.value)
        if verified is not None:
            clauses.append("verified = ?")
            params.append(1 if verified else 0)
        if search:
            clauses.append("(value LIKE ? OR threat_type LIKE ? OR description LIKE ?)")
            pattern = f"%{search.strip()}%"
            params.extend([pattern, pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with get_connection(self.db_path) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM evidence_entries {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM evidence_entries
                {where_sql}
                ORDER BY verified DESC, confidence DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_evidence(r) for r in rows]

    def update_evidence(self, entry_id: int, payload: EvidenceUpdate) -> EvidenceEntry | None:
        updates: list[str] = []
        params: list[Any] = []
        if payload.threat_type is not None:
            updates.append("threat_type = ?")
            params.append(payload.threat_type.strip().lower())
        if payload.severity is not None:
            updates.append("severity = ?")
            params.append(payload.severity.value)
        if payload.confidence is not None:
            updates.append("confidence = ?")
            params.append(payload.confidence)
        if payload.verified is not None:
            updates.append("verified = ?")
            params.append(1 if payload.verified else 0)
        if payload.description is not None:
            updates.append("description = ?")
            params.append(payload.description.strip())

        if not updates:
            return self.get_evidence(entry_id)

        updates.append("updated_at = ?")
        params.append(utc_now_iso())
        params.append(entry_id)

        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                f"UPDATE evidence_entries SET {', '.join(updates)} WHERE id = ?",
                params,
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM evidence_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            return self._row_to_evidence(row)

    def delete_evidence(self, entry_id: int) -> bool:
        with get_connection(self.db_path) as conn:
            cur = conn.execute("DELETE FROM evidence_entries WHERE id = ?", (entry_id,))
            return cur.rowcount > 0

    def find_exact_evidence(self, indicator_type: IndicatorType, value: str) -> EvidenceEntry | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT * FROM evidence_entries
                WHERE indicator_type = ? AND value = ?
                ORDER BY verified DESC, confidence DESC
                LIMIT 1
                """,
                (indicator_type.value, value),
            ).fetchone()
            return self._row_to_evidence(row) if row else None

    def find_domain_candidates(self, domain_candidates: list[str]) -> list[EvidenceEntry]:
        if not domain_candidates:
            return []
        placeholders = ",".join("?" for _ in domain_candidates)
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM evidence_entries
                WHERE indicator_type = 'domain' AND value IN ({placeholders})
                ORDER BY verified DESC, confidence DESC
                """,
                domain_candidates,
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    def list_pattern_evidence(self) -> list[EvidenceEntry]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT * FROM evidence_entries
                WHERE indicator_type = 'pattern'
                ORDER BY verified DESC, confidence DESC
                """
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    # ------------------------------------------------------------------
    # Scan History
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanResponse:
        return ScanResponse(
            scan_id=row["id"],
            url=row["original_url"],
            normalized_url=row["normalized_url"],
            hostname=row["hostname"],
            domain=row["domain"],
            source=ScanSource(row["source"]),
            mode=OperatingMode(row["mode"]),
            status=ThreatStatus(row["status"]),
            action=SecurityAction(row["action"]),
            risk_score=row["risk_score"],
            threat_type=row["threat_type"],
            evidence_matched=bool(row["evidence_matched"]),
            evidence_id=row["evidence_id"],
            ml_used=bool(row["ml_used"]),
            ml_available=bool(row["ml_available"]),
            reasons=json.loads(row["reasons_json"]),
            created_at=row["created_at"],
        )

    def create_scan_record(
        self,
        *,
        original_url: str,
        normalized_url: str,
        hostname: str,
        domain: str,
        source: ScanSource,
        mode: OperatingMode,
        status: ThreatStatus,
        action: SecurityAction,
        risk_score: int,
        threat_type: str,
        evidence_matched: bool,
        evidence_id: int | None,
        ml_used: bool,
        ml_available: bool,
        reasons: list[str],
    ) -> ScanResponse:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_history (
                    original_url, normalized_url, hostname, domain, source, mode,
                    status, action, risk_score, threat_type, evidence_matched,
                    evidence_id, ml_used, ml_available, reasons_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    original_url,
                    normalized_url,
                    hostname,
                    domain,
                    source.value,
                    mode.value,
                    status.value,
                    action.value,
                    risk_score,
                    threat_type,
                    1 if evidence_matched else 0,
                    evidence_id,
                    1 if ml_used else 0,
                    1 if ml_available else 0,
                    json.dumps(reasons),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM scan_history WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_scan(row)

    def get_scan(self, scan_id: int) -> ScanResponse | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM scan_history WHERE id = ?",
                (scan_id,),
            ).fetchone()
            return self._row_to_scan(row) if row else None

    def list_scans(
        self,
        *,
        status: ThreatStatus | None = None,
        mode: OperatingMode | None = None,
        source: ScanSource | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ScanResponse]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if mode is not None:
            clauses.append("mode = ?")
            params.append(mode.value)
        if source is not None:
            clauses.append("source = ?")
            params.append(source.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with get_connection(self.db_path) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM scan_history {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM scan_history
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_scan(r) for r in rows]

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> AlertItem:
        return AlertItem(
            id=row["id"],
            scan_id=row["scan_id"],
            url=row["url"],
            domain=row["domain"],
            severity=SeverityLevel(row["severity"]),
            threat_type=row["threat_type"],
            action=SecurityAction(row["action"]),
            status=AlertStatus(row["status"]),
            message=row["message"],
            source=row["source"],
            created_at=row["created_at"],
            acknowledged_at=row["acknowledged_at"],
        )

    def create_alert(
        self,
        *,
        scan_id: int | None,
        url: str,
        domain: str,
        severity: SeverityLevel,
        threat_type: str,
        action: SecurityAction,
        message: str,
        source: str,
    ) -> AlertItem:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    scan_id, url, domain, severity, threat_type,
                    action, status, message, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    scan_id,
                    url,
                    domain,
                    severity.value,
                    threat_type,
                    action.value,
                    message,
                    source,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_alert(row)

    def list_alerts(
        self,
        *,
        status: AlertStatus | None = None,
        severity: SeverityLevel | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[AlertItem]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with get_connection(self.db_path) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_alert(r) for r in rows]

    def update_alert_status(self, alert_id: int, status: AlertStatus) -> AlertItem | None:
        ack_at = utc_now_iso() if status in (AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED) else None
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                "UPDATE alerts SET status = ?, acknowledged_at = COALESCE(?, acknowledged_at) WHERE id = ?",
                (status.value, ack_at, alert_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._row_to_alert(row)

    # ------------------------------------------------------------------
    # Operating Modes
    # ------------------------------------------------------------------

    def get_mode_config(self) -> ModeConfig:
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM mode_settings WHERE id = 1").fetchone()
            return ModeConfig(
                active_mode=OperatingMode(row["active_mode"]),
                periodic_interval_minutes=row["periodic_interval_minutes"],
                auto_block_threshold=row["auto_block_threshold"],
                warn_threshold=row["warn_threshold"],
                monitoring_enabled=bool(row["monitoring_enabled"]),
                updated_at=row["updated_at"],
            )

    def update_mode_config(self, payload: ModeUpdateRequest) -> ModeConfig:
        current = self.get_mode_config()
        new_mode = payload.active_mode or current.active_mode
        new_interval = (
            payload.periodic_interval_minutes
            if payload.periodic_interval_minutes is not None
            else current.periodic_interval_minutes
        )
        new_block = (
            payload.auto_block_threshold
            if payload.auto_block_threshold is not None
            else current.auto_block_threshold
        )
        new_warn = (
            payload.warn_threshold
            if payload.warn_threshold is not None
            else current.warn_threshold
        )
        if new_warn >= new_block:
            raise ValueError("warn_threshold must be strictly lower than auto_block_threshold.")

        new_monitoring = (
            payload.monitoring_enabled
            if payload.monitoring_enabled is not None
            else current.monitoring_enabled
        )
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                UPDATE mode_settings
                SET active_mode = ?,
                    periodic_interval_minutes = ?,
                    auto_block_threshold = ?,
                    warn_threshold = ?,
                    monitoring_enabled = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (
                    new_mode.value,
                    new_interval,
                    new_block,
                    new_warn,
                    1 if new_monitoring else 0,
                    now,
                ),
            )
        return self.get_mode_config()

    # ------------------------------------------------------------------
    # User Reports
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_report(row: sqlite3.Row) -> ReportItem:
        return ReportItem(
            id=row["id"],
            url=row["url"],
            normalized_url=row["normalized_url"],
            hostname=row["hostname"],
            domain=row["domain"],
            threat_type=row["threat_type"],
            description=row["description"],
            reporter=row["reporter"],
            status=ReportStatus(row["status"]),
            promoted_evidence_id=row["promoted_evidence_id"],
            created_at=row["created_at"],
            reviewed_at=row["reviewed_at"],
        )

    def create_report(
        self,
        *,
        url: str,
        normalized_url: str,
        hostname: str,
        domain: str,
        threat_type: str,
        description: str,
        reporter: str,
    ) -> ReportItem:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO user_reports (
                    url, normalized_url, hostname, domain, threat_type,
                    description, reporter, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    url,
                    normalized_url,
                    hostname,
                    domain,
                    threat_type.strip().lower(),
                    description.strip(),
                    reporter.strip(),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_report(row)

    def get_report(self, report_id: int) -> ReportItem | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            return self._row_to_report(row) if row else None

    def list_reports(
        self,
        *,
        status: ReportStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ReportItem]]:
        where_sql = "WHERE status = ?" if status is not None else ""
        params: list[Any] = [status.value] if status is not None else []
        with get_connection(self.db_path) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM user_reports {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM user_reports {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_report(r) for r in rows]

    def update_report_review(
        self,
        report_id: int,
        *,
        status: ReportStatus,
        promoted_evidence_id: int | None = None,
    ) -> ReportItem | None:
        now = utc_now_iso()
        with get_connection(self.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE user_reports
                SET status = ?, promoted_evidence_id = COALESCE(?, promoted_evidence_id), reviewed_at = ?
                WHERE id = ?
                """,
                (status.value, promoted_evidence_id, now, report_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            return self._row_to_report(row)

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def get_stats_summary(self) -> StatsSummary:
        with get_connection(self.db_path) as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            action_rows = conn.execute(
                "SELECT action, COUNT(*) AS cnt FROM scan_history GROUP BY action"
            ).fetchall()
            actions = {r["action"]: r["cnt"] for r in action_rows}

            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM scan_history GROUP BY status"
            ).fetchall()
            statuses = {r["status"]: r["cnt"] for r in status_rows}

            source_rows = conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM scan_history GROUP BY source"
            ).fetchall()
            mode_rows = conn.execute(
                "SELECT mode, COUNT(*) AS cnt FROM scan_history GROUP BY mode"
            ).fetchall()
            threat_rows = conn.execute(
                """
                SELECT threat_type, COUNT(*) AS cnt
                FROM scan_history
                WHERE status IN ('malicious', 'suspicious')
                GROUP BY threat_type
                ORDER BY cnt DESC
                LIMIT 5
                """
            ).fetchall()

            open_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'open'"
            ).fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            evidence_count = conn.execute("SELECT COUNT(*) FROM evidence_entries").fetchone()[0]
            pending_reports = conn.execute(
                "SELECT COUNT(*) FROM user_reports WHERE status = 'pending'"
            ).fetchone()[0]
            active_mode_row = conn.execute(
                "SELECT active_mode FROM mode_settings WHERE id = 1"
            ).fetchone()

        return StatsSummary(
            total_scans=total_scans,
            blocked_count=actions.get("block", 0),
            warned_count=actions.get("warn", 0),
            allowed_count=actions.get("allow", 0),
            malicious_count=statuses.get("malicious", 0),
            suspicious_count=statuses.get("suspicious", 0),
            safe_count=statuses.get("safe", 0),
            unknown_count=statuses.get("unknown", 0),
            open_alerts=open_alerts,
            total_alerts=total_alerts,
            evidence_entries_count=evidence_count,
            pending_reports=pending_reports,
            active_mode=OperatingMode(active_mode_row["active_mode"]),
            scans_by_source={r["source"]: r["cnt"] for r in source_rows},
            scans_by_mode={r["mode"]: r["cnt"] for r in mode_rows},
            top_threat_types=[
                {"threat_type": r["threat_type"], "count": r["cnt"]} for r in threat_rows
            ],
        )
