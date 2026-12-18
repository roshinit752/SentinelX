"""Risk Decision Engine combining Evidence Book, ML prediction, and URL heuristics."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import (
    EvidenceMatchResult,
    MLPredictionResult,
    ModeConfig,
    SecurityAction,
    SeverityLevel,
    ThreatStatus,
)
from app.services.url_analyzer import AnalyzedURL


@dataclass(frozen=True)
class RiskDecision:
    """Final security verdict produced by the Risk Engine."""

    status: ThreatStatus
    action: SecurityAction
    risk_score: int
    threat_type: str
    severity: SeverityLevel
    reasons: list[str]


class RiskEngine:
    """Deterministic risk scoring and policy decision engine."""

    def evaluate(
        self,
        *,
        analyzed_url: AnalyzedURL,
        evidence_match: EvidenceMatchResult,
        ml_result: MLPredictionResult | None,
        mode_config: ModeConfig,
    ) -> RiskDecision:
        reasons: list[str] = []

        # 1. Verified Evidence Book match -> immediate BLOCK (ML was intentionally skipped)
        if evidence_match.matched and evidence_match.verified and evidence_match.entry is not None:
            entry = evidence_match.entry
            score = max(95, entry.confidence)
            reasons.append(
                f"Matched verified Evidence Book indicator ({evidence_match.match_type}: '{entry.value}')."
            )
            if entry.description:
                reasons.append(entry.description)
            return RiskDecision(
                status=ThreatStatus.MALICIOUS,
                action=SecurityAction.BLOCK,
                risk_score=min(score, 100),
                threat_type=entry.threat_type,
                severity=entry.severity,
                reasons=reasons,
            )

        # Include unverified Evidence Book note if matched
        unverified_floor = 0
        unverified_threat_type: str | None = None
        if evidence_match.matched and evidence_match.entry is not None:
            entry = evidence_match.entry
            unverified_floor = max(55, min(entry.confidence, 75))
            unverified_threat_type = entry.threat_type
            reasons.append(
                f"Matched unverified Evidence Book indicator ({evidence_match.match_type}: '{entry.value}')."
            )

        # Include static structural signals (never fabricate ML results)
        reasons.extend(analyzed_url.structural_signals)

        # 2. ML unavailable, errored, or returned unknown -> conservative warning policy
        if ml_result is None or not ml_result.available or ml_result.status == ThreatStatus.UNKNOWN:
            if ml_result is not None:
                reasons.extend(ml_result.reasons)
            else:
                reasons.append("ML classification was not executed; applying conservative warning policy.")

            base_unknown_score = max(50, unverified_floor)
            final_score = min(base_unknown_score + analyzed_url.structural_risk_bonus, 79)
            threat_type = unverified_threat_type or (
                ml_result.threat_type if ml_result and ml_result.threat_type != "unknown" else "unverified"
            )
            return RiskDecision(
                status=ThreatStatus.UNKNOWN,
                action=SecurityAction.WARN,
                risk_score=final_score,
                threat_type=threat_type,
                severity=SeverityLevel.MEDIUM,
                reasons=self._dedupe_reasons(reasons),
            )

        # 3. ML available with valid classification (safe / suspicious / malicious)
        reasons.extend(ml_result.reasons)
        ml_score = ml_result.risk_score if ml_result.risk_score is not None else 85

        # Combine ML score with unverified Evidence Book floor and bounded structural bonus
        structural_boost = (
            analyzed_url.structural_risk_bonus // 2
            if ml_result.status == ThreatStatus.SAFE
            else analyzed_url.structural_risk_bonus
        )
        combined_score = min(100, max(ml_score + structural_boost, unverified_floor))

        block_threshold = mode_config.auto_block_threshold
        warn_threshold = mode_config.warn_threshold

        if ml_result.status == ThreatStatus.MALICIOUS or combined_score >= block_threshold:
            status = ThreatStatus.MALICIOUS
            action = SecurityAction.BLOCK
            severity = SeverityLevel.CRITICAL if combined_score >= 90 else SeverityLevel.HIGH
        elif (
            ml_result.status == ThreatStatus.SUSPICIOUS
            or combined_score >= warn_threshold
            or unverified_floor > 0
        ):
            status = ThreatStatus.SUSPICIOUS
            action = SecurityAction.WARN
            severity = SeverityLevel.HIGH if combined_score >= 65 else SeverityLevel.MEDIUM
        else:
            status = ThreatStatus.SAFE
            action = SecurityAction.ALLOW
            severity = SeverityLevel.LOW
            if not reasons:
                reasons.append("No threats detected in Evidence Book or ML classification.")

        threat_type = (
            unverified_threat_type
            if (unverified_threat_type and ml_result.threat_type in {"none", "benign", "safe", "unknown"})
            else ml_result.threat_type
        )
        if status == ThreatStatus.SAFE and threat_type in {"unknown", ""}:
            threat_type = "none"

        return RiskDecision(
            status=status,
            action=action,
            risk_score=combined_score,
            threat_type=threat_type,
            severity=severity,
            reasons=self._dedupe_reasons(reasons),
        )

    @staticmethod
    def _dedupe_reasons(reasons: list[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for reason in reasons:
            cleaned = reason.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                result.append(cleaned)
        return result
