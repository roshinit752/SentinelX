"""Configuration settings for SentinelX Threat Intelligence (Person 4)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ThreatIntelSettings(BaseSettings):
    """Runtime configuration loaded from environment variables or .env."""

    database_path: str = Field(
        default="../backend/sentinel_rural_x.db",
        alias="TI_DATABASE_PATH",
    )
    log_level: str = Field(default="INFO", alias="TI_LOG_LEVEL")
    max_url_length: int = Field(default=2048, ge=64, le=8192, alias="TI_MAX_URL_LENGTH")

    # Scheduler & HTTP fetch tuning
    scheduler_enabled: bool = Field(default=False, alias="TI_SCHEDULER_ENABLED")
    scheduler_interval_minutes: int = Field(
        default=30, ge=1, le=1440, alias="TI_SCHEDULER_INTERVAL_MINUTES"
    )
    request_timeout_seconds: float = Field(
        default=15.0, ge=1.0, le=120.0, alias="TI_REQUEST_TIMEOUT_SECONDS"
    )
    max_retries: int = Field(default=2, ge=0, le=5, alias="TI_MAX_RETRIES")
    retry_backoff_seconds: float = Field(
        default=1.0, ge=0.0, le=30.0, alias="TI_RETRY_BACKOFF_SECONDS"
    )

    # URLhaus (abuse.ch)
    urlhaus_enabled: bool = Field(default=True, alias="URLHAUS_ENABLED")
    urlhaus_feed_url: str = Field(
        default="https://urlhaus-api.abuse.ch/v1/urls/recent/",
        alias="URLHAUS_FEED_URL",
    )
    urlhaus_auth_key: str = Field(default="", alias="URLHAUS_AUTH_KEY")
    urlhaus_min_interval_seconds: int = Field(
        default=300, ge=60, le=86400, alias="URLHAUS_MIN_INTERVAL_SECONDS"
    )
    urlhaus_reliability: int = Field(default=88, ge=0, le=100, alias="URLHAUS_RELIABILITY")
    urlhaus_max_items: int = Field(default=500, ge=1, le=10000, alias="URLHAUS_MAX_ITEMS")

    # OpenPhish community feed
    openphish_enabled: bool = Field(default=True, alias="OPENPHISH_ENABLED")
    openphish_feed_url: str = Field(
        default="https://openphish.com/feed.txt",
        alias="OPENPHISH_FEED_URL",
    )
    openphish_min_interval_seconds: int = Field(
        default=43200, ge=60, le=172800, alias="OPENPHISH_MIN_INTERVAL_SECONDS"
    )
    openphish_reliability: int = Field(default=85, ge=0, le=100, alias="OPENPHISH_RELIABILITY")
    openphish_max_items: int = Field(default=500, ge=1, le=10000, alias="OPENPHISH_MAX_ITEMS")

    # Local offline JSON feed
    local_feed_enabled: bool = Field(default=True, alias="LOCAL_FEED_ENABLED")
    local_feed_path: str = Field(default="feeds/sample_feed.json", alias="LOCAL_FEED_PATH")
    local_feed_reliability: int = Field(default=90, ge=0, le=100, alias="LOCAL_FEED_RELIABILITY")

    # Trust, corroboration & anti-poisoning
    corroboration_min_sources: int = Field(
        default=2, ge=2, le=10, alias="TI_CORROBORATION_MIN_SOURCES"
    )
    high_trust_threshold: int = Field(default=80, ge=50, le=100, alias="TI_HIGH_TRUST_THRESHOLD")
    medium_trust_threshold: int = Field(
        default=55, ge=20, le=90, alias="TI_MEDIUM_TRUST_THRESHOLD"
    )
    user_report_max_reliability: int = Field(
        default=30, ge=0, le=60, alias="TI_USER_REPORT_MAX_RELIABILITY"
    )

    # Expiry & stale thresholds (hours)
    default_url_ttl_hours: int = Field(default=168, ge=1, le=8760, alias="TI_DEFAULT_URL_TTL_HOURS")
    default_domain_ttl_hours: int = Field(
        default=720, ge=1, le=8760, alias="TI_DEFAULT_DOMAIN_TTL_HOURS"
    )
    default_pattern_ttl_hours: int = Field(
        default=720, ge=1, le=8760, alias="TI_DEFAULT_PATTERN_TTL_HOURS"
    )
    stale_after_hours: int = Field(default=72, ge=1, le=8760, alias="TI_STALE_AFTER_HOURS")

    # Optional server-side admin verification token
    admin_token: str = Field(default="", alias="TI_ADMIN_TOKEN")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    def resolved_database_path(self) -> str:
        """Resolve SQLite path relative to threat-intelligence/ unless ':memory:' or absolute."""
        if self.database_path == ":memory:":
            return ":memory:"
        path = Path(self.database_path)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        return str(path.resolve())

    def resolved_local_feed_path(self) -> Path:
        """Resolve local JSON feed path relative to threat-intelligence/ if relative."""
        path = Path(self.local_feed_path)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        return path.resolve()


@lru_cache(maxsize=1)
def get_settings() -> ThreatIntelSettings:
    """Return cached ThreatIntelSettings instance."""
    return ThreatIntelSettings()
