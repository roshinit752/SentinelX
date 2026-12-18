"""Adapter for Person 4's Evidence Book threat-intelligence store.

Supports:
1. Exact normalized URL match
2. Exact domain/hostname match
3. Proper dot-boundary subdomain match (never unsafe substring matching)
4. Verified threat regex/pattern match

Integrates Person 4's Threat Intelligence store (`threat-intelligence/`) while keeping
100% backward compatibility with Backend 1's `evidence_entries` repository and routes.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.repositories.repository import Repository
from app.schemas import (
    EvidenceEntry,
    EvidenceMatchResult,
    IndicatorType,
    SeverityLevel,
)
from app.services.url_analyzer import AnalyzedURL, domain_hierarchy

logger = logging.getLogger(__name__)


class EvidenceBookAdapter:
    """Queries verified and unverified threat indicators from the Evidence Book and Threat Intel."""

    def __init__(
        self,
        repository: Repository,
        threat_intel_repo: Any | None = None,
    ) -> None:
        self.repository = repository
        self.threat_intel_repo = threat_intel_repo

    def check_url(self, analyzed: AnalyzedURL) -> EvidenceMatchResult:
        """Check an analyzed URL against the Evidence Book and active Threat Intelligence."""
        # 1. Exact normalized URL match
        exact_url = self.repository.find_exact_evidence(IndicatorType.URL, analyzed.normalized_url)
        if exact_url is not None and not self._is_suppressed(IndicatorType.URL, exact_url.value):
            return EvidenceMatchResult(
                matched=True,
                verified=exact_url.verified,
                match_type="exact_url",
                entry=exact_url,
            )

        ti_url = self._lookup_ti_exact(IndicatorType.URL, analyzed.normalized_url)
        if ti_url is not None:
            return EvidenceMatchResult(
                matched=True,
                verified=ti_url.verified,
                match_type="exact_url",
                entry=ti_url,
            )

        # 2 & 3. Exact hostname match or proper parent-domain (subdomain) match
        candidates = domain_hierarchy(analyzed.hostname)
        domain_matches = [
            entry
            for entry in self.repository.find_domain_candidates(candidates)
            if not self._is_suppressed(IndicatorType.DOMAIN, entry.value)
        ]
        ti_domain_matches = self._lookup_ti_domains(candidates)
        if ti_domain_matches:
            seen_values = {entry.value for entry in domain_matches}
            for entry in ti_domain_matches:
                if entry.value not in seen_values:
                    domain_matches.append(entry)

        if domain_matches:
            best = self._select_best_domain_match(analyzed.hostname, domain_matches)
            match_type = "exact_domain" if best.value == analyzed.hostname else "subdomain"
            return EvidenceMatchResult(
                matched=True,
                verified=best.verified,
                match_type=match_type,
                entry=best,
            )

        # 4. Threat pattern match (safe regex evaluation)
        for pattern_entry in self.repository.list_pattern_evidence():
            if self._is_suppressed(IndicatorType.PATTERN, pattern_entry.value):
                continue
            if self._matches_pattern(pattern_entry, analyzed.normalized_url):
                return EvidenceMatchResult(
                    matched=True,
                    verified=pattern_entry.verified,
                    match_type="pattern",
                    entry=pattern_entry,
                )

        return EvidenceMatchResult(matched=False)

    def _is_suppressed(self, indicator_type: IndicatorType, value: str) -> bool:
        """Return True if Person 4 Threat Intel marked this indicator expired or delisted."""
        if self.threat_intel_repo is None:
            return False
        try:
            from threat_intel.models import IndicatorType as TI_IndicatorType

            return bool(
                self.threat_intel_repo.is_suppressed_in_threat_intel(
                    TI_IndicatorType(indicator_type.value),
                    value,
                )
            )
        except Exception as exc:
            logger.debug("Threat Intel suppression check skipped: %s", exc)
            return False

    def _lookup_ti_exact(self, indicator_type: IndicatorType, value: str) -> EvidenceEntry | None:
        if self.threat_intel_repo is None:
            return None
        try:
            from threat_intel.models import IndicatorType as TI_IndicatorType

            rec = self.threat_intel_repo.find_active_indicator(
                TI_IndicatorType(indicator_type.value),
                value,
            )
            return self._ti_record_to_evidence(rec) if rec is not None else None
        except Exception as exc:
            logger.debug("Threat Intel exact lookup skipped: %s", exc)
            return None

    def _lookup_ti_domains(self, candidates: list[str]) -> list[EvidenceEntry]:
        if self.threat_intel_repo is None:
            return []
        try:
            recs = self.threat_intel_repo.find_active_domain_candidates(candidates)
            return [self._ti_record_to_evidence(rec) for rec in recs]
        except Exception as exc:
            logger.debug("Threat Intel domain lookup skipped: %s", exc)
            return []

    @staticmethod
    def _ti_record_to_evidence(rec: Any) -> EvidenceEntry:
        return EvidenceEntry(
            id=rec.evidence_entry_id if rec.evidence_entry_id is not None else -rec.id,
            indicator_type=IndicatorType(rec.indicator_type.value),
            value=rec.normalized_value,
            threat_type=rec.threat_type,
            severity=SeverityLevel(rec.severity.value),
            confidence=rec.confidence,
            verified=rec.verified,
            source=f"threat_intel:{rec.primary_source}",
            description=rec.description,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )

    @staticmethod
    def _select_best_domain_match(hostname: str, matches: list[EvidenceEntry]) -> EvidenceEntry:
        """Prefer verified entries, then exact hostname matches, then highest confidence."""
        return sorted(
            matches,
            key=lambda e: (
                1 if e.verified else 0,
                1 if e.value == hostname else 0,
                len(e.value),
                e.confidence,
            ),
            reverse=True,
        )[0]

    @staticmethod
    def _matches_pattern(entry: EvidenceEntry, normalized_url: str) -> bool:
        try:
            return re.search(entry.value, normalized_url, flags=re.IGNORECASE) is not None
        except re.error as exc:
            logger.warning(
                "Skipping invalid regex pattern in Evidence Book (id=%s): %s",
                entry.id,
                exc,
            )
            return False
