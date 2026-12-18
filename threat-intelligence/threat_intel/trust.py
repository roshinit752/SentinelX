"""Source reliability, trust-level scoring, verification, and anti-poisoning safeguards."""

from __future__ import annotations

from dataclasses import dataclass
import hmac

from threat_intel.config import ThreatIntelSettings
from threat_intel.models import SourceType, TrustLevel, VerificationStatus


class UnauthorizedActionError(PermissionError):
    """Raised when a privileged verification or delisting operation lacks authorization."""


@dataclass(frozen=True)
class TrustEvaluation:
    """Server-computed trust level, confidence, and verification status."""

    confidence: int
    trust_level: TrustLevel
    verification_status: VerificationStatus
    verified: bool


def verify_admin_authorization(
    settings: ThreatIntelSettings,
    *,
    provided_token: str | None = None,
    server_authorized: bool = False,
) -> None:
    """Enforce server-side authorization for privileged verification or delisting."""
    configured = settings.admin_token.strip()
    if configured:
        if not provided_token or not hmac.compare_digest(provided_token.strip(), configured):
            raise UnauthorizedActionError(
                "Valid admin authorization token is required for this operation."
            )
        return
    if not server_authorized:
        raise UnauthorizedActionError(
            "Privileged verification/delisting requires server-side authorization."
        )


def clamp_source_reliability(
    raw_reliability: int,
    source_type: SourceType,
    settings: ThreatIntelSettings,
) -> int:
    """Prevent user reports or untrusted sources from claiming high reliability."""
    bounded = max(0, min(100, int(raw_reliability)))
    if source_type == SourceType.USER_REPORT:
        return min(bounded, settings.user_report_max_reliability)
    return bounded


def compute_source_confidence(
    raw_confidence: int | None,
    reliability_score: int,
    source_type: SourceType,
    settings: ThreatIntelSettings,
) -> int:
    """Compute bounded confidence without trusting client-inflated values."""
    capped_reliability = clamp_source_reliability(reliability_score, source_type, settings)
    if source_type == SourceType.USER_REPORT:
        # User-submitted reports are capped strictly below verified/high-trust thresholds.
        base = raw_confidence if raw_confidence is not None else capped_reliability
        return max(10, min(base, capped_reliability, 45))

    if raw_confidence is None:
        return capped_reliability
    # Blend reported confidence with source reliability so low-reliability feeds cannot self-verify.
    blended = round((int(raw_confidence) * 0.5) + (capped_reliability * 0.5))
    return max(0, min(100, min(blended, max(capped_reliability, 50))))


def evaluate_indicator_trust(
    *,
    sources: list[dict],
    is_delisted: bool,
    is_expired: bool,
    analyst_verified: bool,
    settings: ThreatIntelSettings,
) -> TrustEvaluation:
    """Deterministically compute trust_level and verification_status from source provenance."""
    if is_delisted:
        return TrustEvaluation(
            confidence=0,
            trust_level=TrustLevel.UNTRUSTED,
            verification_status=VerificationStatus.DELISTED,
            verified=False,
        )

    if is_expired:
        max_conf = max((int(s["confidence"]) for s in sources), default=0)
        return TrustEvaluation(
            confidence=min(max_conf, 45),
            trust_level=TrustLevel.LOW,
            verification_status=VerificationStatus.EXPIRED,
            verified=False,
        )

    if not sources:
        return TrustEvaluation(
            confidence=0,
            trust_level=TrustLevel.UNTRUSTED,
            verification_status=VerificationStatus.PENDING,
            verified=False,
        )

    non_user_sources = [s for s in sources if s["source_type"] != SourceType.USER_REPORT.value]
    user_sources = [s for s in sources if s["source_type"] == SourceType.USER_REPORT.value]

    max_non_user_rel = max((int(s["reliability_score"]) for s in non_user_sources), default=0)
    max_non_user_conf = max((int(s["confidence"]) for s in non_user_sources), default=0)

    # Multi-source corroboration bonus for independent non-user feeds
    independent_non_user = len(non_user_sources)
    corroboration_bonus = min(15, max(0, independent_non_user - 1) * 8)

    if non_user_sources:
        aggregate_confidence = min(100, max_non_user_conf + corroboration_bonus)
    else:
        # User-only reports can never reach high/verified confidence without server review.
        distinct_users = len(user_sources)
        user_bonus = min(15, max(0, distinct_users - 1) * 5)
        aggregate_confidence = min(55, max((int(s["confidence"]) for s in user_sources), default=25) + user_bonus)

    if analyst_verified:
        return TrustEvaluation(
            confidence=max(aggregate_confidence, 92),
            trust_level=TrustLevel.VERIFIED,
            verification_status=VerificationStatus.VERIFIED,
            verified=True,
        )

    # High-reliability external feed OR >= N independent feeds with sufficient confidence
    if non_user_sources and (
        (max_non_user_rel >= settings.high_trust_threshold and aggregate_confidence >= settings.high_trust_threshold)
        or (
            independent_non_user >= settings.corroboration_min_sources
            and aggregate_confidence >= settings.high_trust_threshold
        )
    ):
        return TrustEvaluation(
            confidence=aggregate_confidence,
            trust_level=TrustLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            verified=True,
        )

    if (
        (non_user_sources and aggregate_confidence >= settings.medium_trust_threshold)
        or len(user_sources) >= 3
    ):
        return TrustEvaluation(
            confidence=aggregate_confidence,
            trust_level=TrustLevel.MEDIUM,
            verification_status=VerificationStatus.PENDING,
            verified=False,
        )

    if aggregate_confidence >= 25:
        return TrustEvaluation(
            confidence=aggregate_confidence,
            trust_level=TrustLevel.LOW,
            verification_status=VerificationStatus.PENDING,
            verified=False,
        )

    return TrustEvaluation(
        confidence=aggregate_confidence,
        trust_level=TrustLevel.UNTRUSTED,
        verification_status=VerificationStatus.PENDING,
        verified=False,
    )
