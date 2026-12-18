"""Pydantic v2 domain models for SentinelX Threat Intelligence (Person 4)."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IndicatorType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    PATTERN = "pattern"


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TrustLevel(str, Enum):
    UNTRUSTED = "untrusted"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERIFIED = "verified"


class VerificationStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    REJECTED = "rejected"
    EXPIRED = "expired"
    DELISTED = "delisted"


class SourceType(str, Enum):
    FEED = "feed"
    USER_REPORT = "user_report"
    ADMIN = "admin"
    SCAN = "scan"


class FeedRunStatus(str, Enum):
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class RawFeedIndicator(BaseModel):
    """Unnormalized candidate indicator returned by an external or local feed."""

    model_config = ConfigDict(extra="ignore")

    indicator_type: IndicatorType
    value: str = Field(..., min_length=1, max_length=4096)
    threat_type: str = Field(default="malware", min_length=1, max_length=100)
    severity: SeverityLevel | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    description: str = Field(default="", max_length=1000)
    external_ref: str = Field(default="", max_length=500)
    tags: list[str] = Field(default_factory=list)
    reported_at: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IndicatorSourceRecord(BaseModel):
    """Per-source provenance attached to a normalized indicator."""

    id: int
    indicator_id: int
    source_name: str
    source_type: SourceType
    reliability_score: int = Field(ge=0, le=100)
    confidence: int = Field(ge=0, le=100)
    threat_type: str
    raw_indicator: str
    external_ref: str
    report_count: int = Field(ge=1)
    first_seen_at: str
    last_seen_at: str


class ThreatIndicatorRecord(BaseModel):
    """Canonical stored threat indicator with trust, verification, expiry, and delisting state."""

    id: int
    indicator_type: IndicatorType
    raw_value: str
    normalized_value: str
    indicator_hash: str
    hostname: str
    domain: str
    threat_type: str
    severity: SeverityLevel
    confidence: int = Field(ge=0, le=100)
    trust_level: TrustLevel
    verification_status: VerificationStatus
    verified: bool
    source_count: int = Field(ge=1)
    primary_source: str
    description: str
    first_seen_at: str
    last_seen_at: str
    expires_at: str | None = None
    is_delisted: bool = False
    delisted_at: str | None = None
    delist_reason: str = ""
    delisted_by: str = ""
    evidence_entry_id: int | None = None
    created_at: str
    updated_at: str


class FeedSourceRecord(BaseModel):
    """Registered external or local threat feed configuration & health status."""

    id: int
    name: str
    provider_type: str
    url: str
    enabled: bool
    reliability_score: int = Field(ge=0, le=100)
    default_threat_type: str
    default_ttl_hours: int = Field(ge=1)
    rate_limit_seconds: int = Field(ge=0)
    last_run_at: str | None = None
    last_success_at: str | None = None
    consecutive_failures: int = 0


class FeedRunRecord(BaseModel):
    """Execution audit record for a single feed collection run."""

    id: int
    feed_name: str
    status: FeedRunStatus
    started_at: str
    finished_at: str | None = None
    fetched_count: int = 0
    valid_count: int = 0
    invalid_count: int = 0
    duplicate_count: int = 0
    inserted_count: int = 0
    updated_count: int = 0
    skipped_delisted_count: int = 0
    error_message: str = ""


class CollectionSummary(BaseModel):
    """Aggregated result across one collection cycle of all enabled feeds."""

    started_at: str
    finished_at: str
    runs: list[FeedRunRecord]
    expired_count: int = 0
    synced_evidence_count: int = 0


class BackendEvidenceExportItem(BaseModel):
    """Indicator payload compatible with Backend 1's EvidenceEntry / EvidenceCreate contract."""

    threat_indicator_id: int
    evidence_entry_id: int | None = None
    indicator_type: IndicatorType
    value: str
    indicator_hash: str
    threat_type: str
    severity: SeverityLevel
    confidence: int = Field(ge=0, le=100)
    verified: bool
    trust_level: TrustLevel
    verification_status: VerificationStatus
    source: str
    source_count: int
    description: str
    first_seen_at: str
    last_seen_at: str
    expires_at: str | None = None
    created_at: str
    updated_at: str


class ThreatIntelExportBundle(BaseModel):
    """Integration-ready export snapshot for Backend 1 and team consumers."""

    schema_version: str = "1.0"
    generated_at: str
    active_only: bool
    total: int
    items: list[BackendEvidenceExportItem]
