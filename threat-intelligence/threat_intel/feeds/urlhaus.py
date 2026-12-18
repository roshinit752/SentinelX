"""URLhaus (abuse.ch) Threat Intelligence Feed Provider.

Official documentation reference:
- API endpoint: https://urlhaus-api.abuse.ch/v1/urls/recent/
- Authentication: HTTP header `Auth-Key: <URLHAUS_AUTH_KEY>` (free key via https://auth.abuse.ch/)
- Fair-use update window: URLhaus recent dumps regenerate every 5 minutes (min 300s interval).
"""

from __future__ import annotations

import csv
import io
import json
import logging

import httpx

from threat_intel.config import ThreatIntelSettings
from threat_intel.feeds.base import BaseThreatFeed, FeedFetchError, FeedFetchResult
from threat_intel.models import IndicatorType, RawFeedIndicator, SeverityLevel

logger = logging.getLogger(__name__)


class URLhausThreatFeed(BaseThreatFeed):
    """Fetches recent malicious URLs from abuse.ch URLhaus API or CSV export."""

    def __init__(
        self,
        settings: ThreatIntelSettings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            name="urlhaus",
            provider_type="urlhaus_api",
            feed_url=settings.urlhaus_feed_url,
            enabled=settings.urlhaus_enabled,
            reliability_score=settings.urlhaus_reliability,
            default_threat_type="malware_download",
            default_ttl_hours=settings.default_url_ttl_hours,
            rate_limit_seconds=settings.urlhaus_min_interval_seconds,
            timeout_seconds=settings.request_timeout_seconds,
            max_retries=settings.max_retries,
            retry_backoff_seconds=settings.retry_backoff_seconds,
            transport=transport,
        )
        self.auth_key = settings.urlhaus_auth_key.strip()
        self.max_items = settings.urlhaus_max_items

    def fetch(self) -> FeedFetchResult:
        if not self.enabled:
            return FeedFetchResult(feed_name=self.name, skipped_reason="Feed disabled in configuration.")
        if not self.auth_key:
            return FeedFetchResult(
                feed_name=self.name,
                skipped_reason="URLHAUS_AUTH_KEY not configured; skipping URLhaus fetch cleanly.",
            )

        body = self._http_get_text(
            self.feed_url,
            headers={"Auth-Key": self.auth_key},
        )
        if not body or not body.strip():
            return FeedFetchResult(feed_name=self.name, indicators=[], parse_errors=0)

        if self.feed_url.lower().endswith(".csv") or body.lstrip().startswith("#"):
            return self._parse_csv(body)
        return self._parse_json(body)

    def _parse_json(self, body: str) -> FeedFetchResult:
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise FeedFetchError(f"URLhaus returned malformed JSON: {exc}") from exc

        if not isinstance(payload, dict):
            raise FeedFetchError("URLhaus JSON payload must be an object.")

        query_status = str(payload.get("query_status", "")).lower()
        if query_status in {"no_results", "empty"}:
            return FeedFetchResult(feed_name=self.name, indicators=[])
        if query_status and query_status != "ok":
            raise FeedFetchError(f"URLhaus query_status returned '{query_status}'.")

        raw_urls = payload.get("urls")
        if raw_urls is None:
            return FeedFetchResult(feed_name=self.name, indicators=[])
        if not isinstance(raw_urls, list):
            raise FeedFetchError("URLhaus JSON field 'urls' must be a list.")

        indicators: list[RawFeedIndicator] = []
        parse_errors = 0
        for item in raw_urls[: self.max_items]:
            if not isinstance(item, dict):
                parse_errors += 1
                continue
            url_val = item.get("url")
            if not isinstance(url_val, str) or not url_val.strip():
                parse_errors += 1
                continue

            url_status = str(item.get("url_status") or "").strip().lower()
            # Skip already-offline URLs so active blocklist prioritizes live threats
            if url_status == "offline":
                continue

            threat = str(item.get("threat") or self.default_threat_type).strip().lower()
            tags = [str(t).strip() for t in (item.get("tags") or []) if str(t).strip()]
            ref = str(item.get("urlhaus_reference") or "").strip()
            desc = f"URLhaus {threat} indicator"
            if tags:
                desc += f" (tags: {', '.join(tags[:5])})"

            indicators.append(
                RawFeedIndicator(
                    indicator_type=IndicatorType.URL,
                    value=url_val,
                    threat_type=threat or self.default_threat_type,
                    severity=SeverityLevel.HIGH,
                    confidence=90 if url_status == "online" else 80,
                    description=desc,
                    external_ref=ref,
                    tags=tags,
                    reported_at=str(item.get("date_added") or "") or None,
                    metadata={
                        "url_status": url_status or "unknown",
                        "reporter": str(item.get("reporter") or ""),
                        "urlhaus_id": str(item.get("id") or ""),
                    },
                )
            )

        return FeedFetchResult(
            feed_name=self.name,
            indicators=indicators,
            parse_errors=parse_errors,
        )

    def _parse_csv(self, body: str) -> FeedFetchResult:
        lines = [line for line in body.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if not lines:
            return FeedFetchResult(feed_name=self.name, indicators=[])

        indicators: list[RawFeedIndicator] = []
        parse_errors = 0
        reader = csv.reader(io.StringIO("\n".join(lines)))
        for row in reader:
            if len(indicators) >= self.max_items:
                break
            # URLhaus CSV format: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
            if len(row) < 6:
                parse_errors += 1
                continue
            url_val = row[2].strip()
            if not url_val or url_val.lower() == "url":
                continue
            url_status = row[3].strip().lower()
            if url_status == "offline":
                continue
            threat = (row[5].strip().lower() if len(row) > 5 and row[5].strip() else self.default_threat_type)
            tags = [t.strip() for t in (row[6].split(",") if len(row) > 6 else []) if t.strip()]
            ref = row[7].strip() if len(row) > 7 else ""
            indicators.append(
                RawFeedIndicator(
                    indicator_type=IndicatorType.URL,
                    value=url_val,
                    threat_type=threat,
                    severity=SeverityLevel.HIGH,
                    confidence=90 if url_status == "online" else 80,
                    description=f"URLhaus CSV {threat} indicator",
                    external_ref=ref,
                    tags=tags,
                    reported_at=row[1].strip() or None,
                    metadata={"url_status": url_status or "unknown"},
                )
            )

        return FeedFetchResult(
            feed_name=self.name,
            indicators=indicators,
            parse_errors=parse_errors,
        )
