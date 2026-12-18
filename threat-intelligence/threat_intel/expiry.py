"""Indicator expiry, stale detection, and delisting helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from threat_intel.config import ThreatIntelSettings
from threat_intel.models import IndicatorType


def parse_iso_utc(timestamp: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime."""
    if not timestamp:
        return None
    cleaned = timestamp.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def default_ttl_hours_for(
    indicator_type: IndicatorType,
    settings: ThreatIntelSettings,
    override_ttl_hours: int | None = None,
) -> int:
    """Return configured TTL in hours for an indicator type."""
    if override_ttl_hours is not None and override_ttl_hours > 0:
        return override_ttl_hours
    if indicator_type == IndicatorType.URL:
        return settings.default_url_ttl_hours
    if indicator_type == IndicatorType.DOMAIN:
        return settings.default_domain_ttl_hours
    return settings.default_pattern_ttl_hours


def compute_expires_at(
    indicator_type: IndicatorType,
    settings: ThreatIntelSettings,
    *,
    now: datetime | None = None,
    override_ttl_hours: int | None = None,
    explicit_expires_at: str | None = None,
) -> str:
    """Compute ISO-8601 UTC expiry timestamp."""
    if explicit_expires_at:
        parsed = parse_iso_utc(explicit_expires_at)
        if parsed is not None:
            return parsed.isoformat()
    base = now or datetime.now(timezone.utc)
    ttl_hours = default_ttl_hours_for(indicator_type, settings, override_ttl_hours)
    return (base + timedelta(hours=ttl_hours)).isoformat()


def is_timestamp_expired(expires_at: str | None, *, now: datetime | None = None) -> bool:
    """Return True if expires_at is present and <= current UTC time."""
    if not expires_at:
        return False
    parsed = parse_iso_utc(expires_at)
    if parsed is None:
        return False
    ref = now or datetime.now(timezone.utc)
    return parsed <= ref


def is_indicator_stale(
    last_seen_at: str | None,
    *,
    stale_after_hours: int,
    now: datetime | None = None,
) -> bool:
    """Return True if an indicator has not been re-observed within stale_after_hours."""
    parsed = parse_iso_utc(last_seen_at)
    if parsed is None:
        return True
    ref = now or datetime.now(timezone.utc)
    return (ref - parsed) >= timedelta(hours=stale_after_hours)
