"""Local JSON Threat Feed Provider for offline execution, demos, and deterministic testing."""

from __future__ import annotations

import json
from pathlib import Path

from threat_intel.config import ThreatIntelSettings
from threat_intel.feeds.base import BaseThreatFeed, FeedFetchError, FeedFetchResult
from threat_intel.models import IndicatorType, RawFeedIndicator, SeverityLevel


class LocalJsonThreatFeed(BaseThreatFeed):
    """Loads threat indicators from a local JSON file without requiring network or API keys."""

    def __init__(
        self,
        settings: ThreatIntelSettings,
        *,
        file_path: Path | None = None,
    ) -> None:
        resolved = file_path or settings.resolved_local_feed_path()
        super().__init__(
            name="local_curated",
            provider_type="local_json",
            feed_url=str(resolved),
            enabled=settings.local_feed_enabled,
            reliability_score=settings.local_feed_reliability,
            default_threat_type="phishing",
            default_ttl_hours=settings.default_domain_ttl_hours,
            rate_limit_seconds=0,
        )
        self.file_path = resolved

    def fetch(self) -> FeedFetchResult:
        if not self.enabled:
            return FeedFetchResult(feed_name=self.name, skipped_reason="Feed disabled in configuration.")
        if not self.file_path.exists():
            return FeedFetchResult(
                feed_name=self.name,
                skipped_reason=f"Local feed file not found at {self.file_path}",
            )

        try:
            raw_text = self.file_path.read_text(encoding="utf-8")
            payload = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            raise FeedFetchError(f"Failed to read local feed '{self.file_path}': {exc}") from exc

        if isinstance(payload, dict):
            records = payload.get("indicators", [])
        elif isinstance(payload, list):
            records = payload
        else:
            raise FeedFetchError("Local JSON feed must be a list or an object with 'indicators'.")

        if not isinstance(records, list):
            raise FeedFetchError("Local JSON feed 'indicators' field must be a list.")

        indicators: list[RawFeedIndicator] = []
        parse_errors = 0
        for item in records:
            if not isinstance(item, dict):
                parse_errors += 1
                continue
            try:
                ind_type = IndicatorType(str(item.get("indicator_type", "domain")).lower())
                val = str(item["value"])
                sev_raw = item.get("severity")
                sev = SeverityLevel(str(sev_raw).lower()) if sev_raw else None
                indicators.append(
                    RawFeedIndicator(
                        indicator_type=ind_type,
                        value=val,
                        threat_type=str(item.get("threat_type") or self.default_threat_type),
                        severity=sev,
                        confidence=item.get("confidence"),
                        description=str(item.get("description") or ""),
                        external_ref=str(item.get("external_ref") or self.file_path.name),
                        tags=[str(t) for t in (item.get("tags") or [])],
                    )
                )
            except Exception:
                parse_errors += 1

        return FeedFetchResult(
            feed_name=self.name,
            indicators=indicators,
            parse_errors=parse_errors,
        )
