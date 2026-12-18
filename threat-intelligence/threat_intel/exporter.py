"""Integration-ready exporter producing Backend 1-compatible threat intelligence snapshots."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from threat_intel.database import utc_now_iso
from threat_intel.models import (
    BackendEvidenceExportItem,
    ThreatIndicatorRecord,
    ThreatIntelExportBundle,
)
from threat_intel.repository import ThreatIntelRepository


class ThreatIntelExporter:
    """Exports verified, active threat indicators in Backend 1-compatible schemas."""

    def __init__(self, repository: ThreatIntelRepository) -> None:
        self.repository = repository

    @staticmethod
    def to_export_item(rec: ThreatIndicatorRecord) -> BackendEvidenceExportItem:
        """Convert an internal ThreatIndicatorRecord into a Backend 1-compatible export record."""
        return BackendEvidenceExportItem(
            threat_indicator_id=rec.id,
            evidence_entry_id=rec.evidence_entry_id,
            indicator_type=rec.indicator_type,
            value=rec.normalized_value,
            indicator_hash=rec.indicator_hash,
            threat_type=rec.threat_type,
            severity=rec.severity,
            confidence=rec.confidence,
            verified=rec.verified,
            trust_level=rec.trust_level,
            verification_status=rec.verification_status,
            source=f"threat_intel:{rec.primary_source}",
            source_count=rec.source_count,
            description=rec.description,
            first_seen_at=rec.first_seen_at,
            last_seen_at=rec.last_seen_at,
            expires_at=rec.expires_at,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )

    def build_export_bundle(
        self,
        *,
        active_only: bool = True,
        limit: int = 5000,
    ) -> ThreatIntelExportBundle:
        """Build an integration-ready export bundle for Backend 1 and team consumers."""
        _, rows = self.repository.list_indicators(
            active_only=active_only,
            limit=limit,
            offset=0,
        )
        items = [self.to_export_item(r) for r in rows]
        return ThreatIntelExportBundle(
            generated_at=utc_now_iso(),
            active_only=active_only,
            total=len(items),
            items=items,
        )

    def export_json(
        self,
        output_path: str | Path,
        *,
        active_only: bool = True,
        limit: int = 5000,
    ) -> ThreatIntelExportBundle:
        """Write an export bundle to disk as formatted JSON."""
        bundle = self.build_export_bundle(active_only=active_only, limit=limit)
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(bundle.model_dump(), indent=2), encoding="utf-8")
        return bundle

    def export_csv(
        self,
        output_path: str | Path,
        *,
        active_only: bool = True,
        limit: int = 5000,
    ) -> ThreatIntelExportBundle:
        """Write an export snapshot to disk as CSV compatible with Evidence Book fields."""
        bundle = self.build_export_bundle(active_only=active_only, limit=limit)
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "threat_indicator_id",
            "evidence_entry_id",
            "indicator_type",
            "value",
            "indicator_hash",
            "threat_type",
            "severity",
            "confidence",
            "verified",
            "trust_level",
            "verification_status",
            "source",
            "source_count",
            "description",
            "first_seen_at",
            "last_seen_at",
            "expires_at",
        ]
        with target.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for item in bundle.items:
                row = item.model_dump()
                writer.writerow({k: row[k] for k in fieldnames})
        return bundle
