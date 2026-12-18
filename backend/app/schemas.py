"""Pydantic v2 request, response, and domain schemas for Sentinel Rural X."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ScanSource(str, Enum):
    BROWSER = "browser"
    SMS = "sms"
    DOWNLOAD = "download"
    MONITORING = "monitoring"
    MANUAL = "manual"


class OperatingMode(str, Enum):
    ALWAYS_ON = "24x7"
    PERIODIC = "periodic"
    MANUAL = "manual"


class ThreatStatus(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class SecurityAction(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IndicatorType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    PATTERN = "pattern"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class ReportStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    REJECTED = "rejected"


# ---------------------------------------------------------------------------
# Scanning Schemas
# ---------------------------------------------------------------------------


class ScanRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=1,
        description="Target URL to analyze (HTTP or HTTPS only; never fetched by backend).",
        examples=["https://example-suspicious.com"],
    )
    source: ScanSource = Field(
        default=ScanSource.MANUAL,
        description="Origin component submitting the URL.",
        examples=["browser"],
    )
    mode: OperatingMode | None = Field(
        default=None,
        description="Operating mode for this scan. Defaults to the currently active mode.",
        examples=["24x7"],
    )


class ScanResponse(BaseModel):
    scan_id: int
    url: str
    normalized_url: str
    hostname: str
    domain: str
    source: ScanSource
    mode: OperatingMode
    status: ThreatStatus
    action: SecurityAction
    risk_score: int = Field(ge=0, le=100)
    threat_type: str
    evidence_matched: bool
    evidence_id: int | None = None
    ml_used: bool
    ml_available: bool
    reasons: list[str]
    created_at: str


class ScanHistoryResponse(BaseModel):
    total: int
    items: list[ScanResponse]


# ---------------------------------------------------------------------------
# Evidence Book Schemas
# ---------------------------------------------------------------------------


class EvidenceCreate(BaseModel):
    indicator_type: IndicatorType = Field(examples=["domain"])
    value: str = Field(..., min_length=1, max_length=2048, examples=["phishing-bank.test"])
    threat_type: str = Field(..., min_length=1, max_length=100, examples=["phishing"])
    severity: SeverityLevel = Field(default=SeverityLevel.HIGH)
    confidence: int = Field(default=95, ge=0, le=100)
    verified: bool = Field(default=True)
    source: str = Field(default="evidence_book", max_length=100)
    description: str = Field(default="", max_length=1000)


class EvidenceUpdate(BaseModel):
    threat_type: str | None = Field(default=None, min_length=1, max_length=100)
    severity: SeverityLevel | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    verified: bool | None = None
    description: str | None = Field(default=None, max_length=1000)


class EvidenceEntry(BaseModel):
    id: int
    indicator_type: IndicatorType
    value: str
    threat_type: str
    severity: SeverityLevel
    confidence: int
    verified: bool
    source: str
    description: str
    created_at: str
    updated_at: str


class EvidenceListResponse(BaseModel):
    total: int
    items: list[EvidenceEntry]


class EvidenceMatchResult(BaseModel):
    matched: bool
    verified: bool = False
    match_type: str | None = None
    entry: EvidenceEntry | None = None


# ---------------------------------------------------------------------------
# Alerts Schemas
# ---------------------------------------------------------------------------


class AlertItem(BaseModel):
    id: int
    scan_id: int | None = None
    url: str
    domain: str
    severity: SeverityLevel
    threat_type: str
    action: SecurityAction
    status: AlertStatus
    message: str
    source: str
    created_at: str
    acknowledged_at: str | None = None


class AlertListResponse(BaseModel):
    total: int
    items: list[AlertItem]


class AlertUpdateRequest(BaseModel):
    status: AlertStatus


# ---------------------------------------------------------------------------
# Operating Modes Schemas
# ---------------------------------------------------------------------------


class ModeConfig(BaseModel):
    active_mode: OperatingMode
    periodic_interval_minutes: int = Field(ge=1, le=1440)
    auto_block_threshold: int = Field(ge=50, le=100)
    warn_threshold: int = Field(ge=10, le=90)
    monitoring_enabled: bool
    updated_at: str


class ModeUpdateRequest(BaseModel):
    active_mode: OperatingMode | None = None
    periodic_interval_minutes: int | None = Field(default=None, ge=1, le=1440)
    auto_block_threshold: int | None = Field(default=None, ge=50, le=100)
    warn_threshold: int | None = Field(default=None, ge=10, le=90)
    monitoring_enabled: bool | None = None

    @model_validator(mode="after")
    def validate_thresholds(self) -> "ModeUpdateRequest":
        if (
            self.warn_threshold is not None
            and self.auto_block_threshold is not None
            and self.warn_threshold >= self.auto_block_threshold
        ):
            raise ValueError("warn_threshold must be strictly lower than auto_block_threshold.")
        return self


# ---------------------------------------------------------------------------
# User Reports Schemas
# ---------------------------------------------------------------------------


class ReportCreate(BaseModel):
    url: str = Field(..., min_length=1, examples=["https://fake-subsidy-portal.test/claim"])
    threat_type: str = Field(default="phishing", min_length=1, max_length=100)
    description: str = Field(default="", max_length=1000)
    reporter: str = Field(default="anonymous", max_length=120)


class ReportReviewRequest(BaseModel):
    status: ReportStatus
    promote_to_evidence: bool = Field(
        default=False,
        description="If true and status is 'verified', automatically add the domain/URL to the Evidence Book.",
    )
    indicator_type: IndicatorType = Field(default=IndicatorType.DOMAIN)
    severity: SeverityLevel = Field(default=SeverityLevel.HIGH)

    @model_validator(mode="after")
    def validate_review_status(self) -> "ReportReviewRequest":
        if self.status == ReportStatus.PENDING:
            raise ValueError("Review status must be 'verified' or 'rejected'.")
        return self


class ReportItem(BaseModel):
    id: int
    url: str
    normalized_url: str
    hostname: str
    domain: str
    threat_type: str
    description: str
    reporter: str
    status: ReportStatus
    promoted_evidence_id: int | None = None
    created_at: str
    reviewed_at: str | None = None


class ReportListResponse(BaseModel):
    total: int
    items: list[ReportItem]


# ---------------------------------------------------------------------------
# Stats, Health & Internal ML Schemas
# ---------------------------------------------------------------------------


class StatsSummary(BaseModel):
    total_scans: int
    blocked_count: int
    warned_count: int
    allowed_count: int
    malicious_count: int
    suspicious_count: int
    safe_count: int
    unknown_count: int
    open_alerts: int
    total_alerts: int
    evidence_entries_count: int
    pending_reports: int
    active_mode: OperatingMode
    scans_by_source: dict[str, int]
    scans_by_mode: dict[str, int]
    top_threat_types: list[dict[str, Any]]


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    database: str
    active_mode: OperatingMode
    ml_model_loaded: bool


class MLPredictionResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    available: bool
    status: ThreatStatus = ThreatStatus.UNKNOWN
    risk_score: int | None = Field(default=None, ge=0, le=100)
    threat_type: str = "unknown"
    reasons: list[str] = Field(default_factory=list)
    error: str | None = None
