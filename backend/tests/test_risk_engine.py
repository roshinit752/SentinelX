"""Unit tests for RiskEngine decision logic and URL analyzer normalization."""

from __future__ import annotations

import pytest

from app.schemas import (
    EvidenceEntry,
    EvidenceMatchResult,
    IndicatorType,
    MLPredictionResult,
    ModeConfig,
    OperatingMode,
    SecurityAction,
    SeverityLevel,
    ThreatStatus,
)
from app.services.risk_engine import RiskEngine
from app.services.url_analyzer import (
    URLValidationError,
    domain_hierarchy,
    validate_and_normalize_url,
)


def _default_mode_config() -> ModeConfig:
    return ModeConfig(
        active_mode=OperatingMode.ALWAYS_ON,
        periodic_interval_minutes=15,
        auto_block_threshold=80,
        warn_threshold=40,
        monitoring_enabled=True,
        updated_at="2026-01-01T00:00:00+00:00",
    )


def test_url_normalization_and_domain_hierarchy() -> None:
    analyzed = validate_and_normalize_url("HTTPS://Sub.Portal.GOV.IN:443/Scheme?x=1#section")
    assert analyzed.normalized_url == "https://sub.portal.gov.in/Scheme?x=1"
    assert analyzed.hostname == "sub.portal.gov.in"
    assert analyzed.domain == "portal.gov.in"
    assert domain_hierarchy(analyzed.hostname) == [
        "sub.portal.gov.in",
        "portal.gov.in",
        "gov.in",
    ]


def test_url_analyzer_rejects_embedded_credentials() -> None:
    with pytest.raises(URLValidationError):
        validate_and_normalize_url("https://bank.gov.in@evil.test/login")


def test_risk_engine_verified_evidence_always_blocks() -> None:
    engine = RiskEngine()
    analyzed = validate_and_normalize_url("https://phishing-bank.test/login")
    entry = EvidenceEntry(
        id=1,
        indicator_type=IndicatorType.DOMAIN,
        value="phishing-bank.test",
        threat_type="phishing",
        severity=SeverityLevel.CRITICAL,
        confidence=98,
        verified=True,
        source="evidence_book",
        description="Known phishing domain",
        created_at="2026-01-01T00:00:00+00:00",
        updated_at="2026-01-01T00:00:00+00:00",
    )
    decision = engine.evaluate(
        analyzed_url=analyzed,
        evidence_match=EvidenceMatchResult(
            matched=True, verified=True, match_type="exact_domain", entry=entry
        ),
        ml_result=None,
        mode_config=_default_mode_config(),
    )
    assert decision.status == ThreatStatus.MALICIOUS
    assert decision.action == SecurityAction.BLOCK
    assert decision.risk_score >= 95


def test_risk_engine_ml_unavailable_never_returns_safe() -> None:
    engine = RiskEngine()
    analyzed = validate_and_normalize_url("https://example-clean.test/home")
    ml = MLPredictionResult(
        available=False,
        status=ThreatStatus.UNKNOWN,
        risk_score=None,
        threat_type="unverified",
        reasons=["ML model unavailable"],
        error="model_unavailable",
    )
    decision = engine.evaluate(
        analyzed_url=analyzed,
        evidence_match=EvidenceMatchResult(matched=False),
        ml_result=ml,
        mode_config=_default_mode_config(),
    )
    assert decision.status == ThreatStatus.UNKNOWN
    assert decision.action == SecurityAction.WARN
    assert 50 <= decision.risk_score <= 79


def test_risk_engine_ml_malicious_blocks_and_safe_allows() -> None:
    engine = RiskEngine()
    analyzed = validate_and_normalize_url("https://trusted-portal.example/info")

    safe_decision = engine.evaluate(
        analyzed_url=analyzed,
        evidence_match=EvidenceMatchResult(matched=False),
        ml_result=MLPredictionResult(
            available=True,
            status=ThreatStatus.SAFE,
            risk_score=10,
            threat_type="none",
            reasons=["Benign URL features"],
        ),
        mode_config=_default_mode_config(),
    )
    assert safe_decision.status == ThreatStatus.SAFE
    assert safe_decision.action == SecurityAction.ALLOW

    malicious_decision = engine.evaluate(
        analyzed_url=analyzed,
        evidence_match=EvidenceMatchResult(matched=False),
        ml_result=MLPredictionResult(
            available=True,
            status=ThreatStatus.MALICIOUS,
            risk_score=88,
            threat_type="phishing",
            reasons=["High phishing probability"],
        ),
        mode_config=_default_mode_config(),
    )
    assert malicious_decision.status == ThreatStatus.MALICIOUS
    assert malicious_decision.action == SecurityAction.BLOCK
    assert malicious_decision.risk_score == 88
