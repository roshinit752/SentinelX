"""OpenPhish Community Threat Feed Provider.

Official documentation reference:
- Feed URL: https://openphish.com/feed.txt
- Format: plain-text line-separated phishing URLs (no authentication required)
- Fair-use update window: refreshed every 12 hours (43200s minimum interval).
"""

from __future__ import annotations

import httpx

from threat_intel.config import ThreatIntelSettings
from threat_intel.feeds.base import BaseThreatFeed, FeedFetchResult
from threat_intel.models import IndicatorType, RawFeedIndicator, SeverityLevel


class OpenPhishThreatFeed(BaseThreatFeed):
    """Fetches active phishing URLs from the OpenPhish Community Feed."""

    def __init__(
        self,
        settings: ThreatIntelSettings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            name="openphish",
            provider_type="openphish_txt",
            feed_url=settings.openphish_feed_url,
            enabled=settings.openphish_enabled,
            reliability_score=settings.openphish_reliability,
            default_threat_type="phishing",
            default_ttl_hours=settings.default_url_ttl_hours,
            rate_limit_seconds=settings.openphish_min_interval_seconds,
            timeout_seconds=settings.request_timeout_seconds,
            max_retries=settings.max_retries,
            retry_backoff_seconds=settings.retry_backoff_seconds,
            transport=transport,
        )
        self.max_items = settings.openphish_max_items

    def fetch(self) -> FeedFetchResult:
        if not self.enabled:
            return FeedFetchResult(feed_name=self.name, skipped_reason="Feed disabled in configuration.")

        body = self._http_get_text(self.feed_url)
        if not body or not body.strip():
            return FeedFetchResult(feed_name=self.name, indicators=[])

        indicators: list[RawFeedIndicator] = []
        parse_errors = 0
        for raw_line in body.splitlines():
            if len(indicators) >= self.max_items:
                break
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Reject obvious HTML error pages returned with 200 OK
            if line.lower().startswith("<html") or line.lower().startswith("<!doctype"):
                parse_errors += 1
                continue
            indicators.append(
                RawFeedIndicator(
                    indicator_type=IndicatorType.URL,
                    value=line,
                    threat_type=self.default_threat_type,
                    severity=SeverityLevel.HIGH,
                    confidence=85,
                    description="OpenPhish community phishing feed URL",
                    external_ref=self.feed_url,
                )
            )

        return FeedFetchResult(
            feed_name=self.name,
            indicators=indicators,
            parse_errors=parse_errors,
        )
