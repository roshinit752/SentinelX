"""URL scanning orchestration service implementing the 5-step security pipeline."""

from __future__ import annotations

import logging

from app.integrations.evidence_adapter import EvidenceBookAdapter
from app.integrations.ml_adapter import MLModelAdapter
from app.repositories.repository import Repository
from app.schemas import (
    MLPredictionResult,
    ScanRequest,
    ScanResponse,
    SecurityAction,
)
from app.services.risk_engine import RiskEngine
from app.services.url_analyzer import validate_and_normalize_url

logger = logging.getLogger(__name__)


class ScannerService:
    """Orchestrates URL validation, normalization, Evidence Book lookup, ML, and risk scoring."""

    def __init__(
        self,
        *,
        repository: Repository,
        evidence_adapter: EvidenceBookAdapter,
        ml_adapter: MLModelAdapter,
        risk_engine: RiskEngine,
        max_url_length: int = 2048,
    ) -> None:
        self.repository = repository
        self.evidence_adapter = evidence_adapter
        self.ml_adapter = ml_adapter
        self.risk_engine = risk_engine
        self.max_url_length = max_url_length

    def scan_url(self, request: ScanRequest) -> ScanResponse:
        """Execute Steps 1–5 of the URL scan pipeline and persist scan history & alerts."""
        mode_config = self.repository.get_mode_config()
        effective_mode = request.mode or mode_config.active_mode

        # STEP 1 & STEP 2: Strict URL validation & normalization (zero outbound network calls)
        analyzed = validate_and_normalize_url(request.url, max_length=self.max_url_length)

        # STEP 3: Query Person 4's Evidence Book
        evidence_match = self.evidence_adapter.check_url(analyzed)

        # STEP 4: Call Person 2's ML model ONLY if no verified malicious Evidence Book match
        ml_used = False
        ml_result: MLPredictionResult | None = None
        if not (evidence_match.matched and evidence_match.verified):
            ml_used = True
            ml_result = self.ml_adapter.predict(analyzed.normalized_url)

        # STEP 5: Risk Decision Engine
        decision = self.risk_engine.evaluate(
            analyzed_url=analyzed,
            evidence_match=evidence_match,
            ml_result=ml_result,
            mode_config=mode_config,
        )

        # Persist scan history
        scan_record = self.repository.create_scan_record(
            original_url=request.url,
            normalized_url=analyzed.normalized_url,
            hostname=analyzed.hostname,
            domain=analyzed.domain,
            source=request.source,
            mode=effective_mode,
            status=decision.status,
            action=decision.action,
            risk_score=decision.risk_score,
            threat_type=decision.threat_type,
            evidence_matched=evidence_match.matched,
            evidence_id=evidence_match.entry.id if evidence_match.entry else None,
            ml_used=ml_used,
            ml_available=bool(ml_result.available) if ml_result is not None else self.ml_adapter.is_loaded,
            reasons=decision.reasons,
        )

        # Automatically raise an alert for blocked or warned URLs
        if decision.action in (SecurityAction.BLOCK, SecurityAction.WARN):
            alert_prefix = "BLOCKED" if decision.action == SecurityAction.BLOCK else "WARNING"
            alert_msg = (
                f"[{alert_prefix}] {decision.threat_type.upper()} detected on "
                f"{analyzed.hostname} (risk_score={decision.risk_score}). "
                f"{decision.reasons[0] if decision.reasons else ''}"
            ).strip()
            self.repository.create_alert(
                scan_id=scan_record.scan_id,
                url=analyzed.normalized_url,
                domain=analyzed.domain,
                severity=decision.severity,
                threat_type=decision.threat_type,
                action=decision.action,
                message=alert_msg,
                source=request.source.value,
            )

        logger.info(
            "Scan completed: id=%s domain=%s source=%s mode=%s status=%s action=%s score=%s evidence=%s ml_used=%s",
            scan_record.scan_id,
            analyzed.domain,
            request.source.value,
            effective_mode.value,
            decision.status.value,
            decision.action.value,
            decision.risk_score,
            evidence_match.matched,
            ml_used,
        )
        return scan_record
