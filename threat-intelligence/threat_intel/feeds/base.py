"""Base threat feed provider interface with retry, timeout, and error resilience."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import logging
import time

import httpx

from threat_intel.models import RawFeedIndicator

logger = logging.getLogger(__name__)


class FeedFetchError(RuntimeError):
    """Raised when a feed fetch fails after bounded retries."""


@dataclass(frozen=True)
class FeedFetchResult:
    """Normalized output of a single feed provider fetch + parse pass."""

    feed_name: str
    indicators: list[RawFeedIndicator] = field(default_factory=list)
    skipped_reason: str | None = None
    parse_errors: int = 0


class BaseThreatFeed(ABC):
    """Abstract base class for legitimate external and local threat intelligence feeds."""

    name: str
    provider_type: str
    feed_url: str
    enabled: bool
    reliability_score: int
    default_threat_type: str
    default_ttl_hours: int
    rate_limit_seconds: int

    def __init__(
        self,
        *,
        name: str,
        provider_type: str,
        feed_url: str,
        enabled: bool,
        reliability_score: int,
        default_threat_type: str,
        default_ttl_hours: int,
        rate_limit_seconds: int,
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 1.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.name = name
        self.provider_type = provider_type
        self.feed_url = feed_url
        self.enabled = enabled
        self.reliability_score = max(0, min(100, reliability_score))
        self.default_threat_type = default_threat_type
        self.default_ttl_hours = default_ttl_hours
        self.rate_limit_seconds = rate_limit_seconds
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self._transport = transport

    def _http_get_text(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> str:
        """Perform a bounded HTTP GET request with safe retries and zero secret leakage in logs."""
        req_headers = {"User-Agent": "SentinelX-ThreatIntel/1.0"}
        if headers:
            req_headers.update(headers)

        last_err: Exception | None = None
        attempts = self.max_retries + 1
        for attempt in range(1, attempts + 1):
            try:
                with httpx.Client(
                    timeout=self.timeout_seconds,
                    follow_redirects=True,
                    transport=self._transport,
                ) as client:
                    response = client.get(url, headers=req_headers)

                if response.status_code == 429:
                    raise FeedFetchError(
                        f"Feed '{self.name}' returned HTTP 429 Too Many Requests."
                    )
                if response.status_code in (401, 403):
                    raise FeedFetchError(
                        f"Feed '{self.name}' rejected credentials or access (HTTP {response.status_code})."
                    )
                if response.status_code >= 500:
                    raise FeedFetchError(
                        f"Feed '{self.name}' upstream error (HTTP {response.status_code})."
                    )
                if response.status_code >= 400:
                    raise FeedFetchError(
                        f"Feed '{self.name}' returned HTTP {response.status_code}."
                    )
                return response.text
            except httpx.HTTPError as exc:
                last_err = exc
                logger.warning(
                    "HTTP error fetching feed '%s' (attempt %d/%d): %s",
                    self.name,
                    attempt,
                    attempts,
                    type(exc).__name__,
                )
            except FeedFetchError as exc:
                last_err = exc
                # Do not retry auth or rate-limit rejections
                if "429" in str(exc) or "HTTP 401" in str(exc) or "HTTP 403" in str(exc):
                    raise
                logger.warning(
                    "Fetch error for feed '%s' (attempt %d/%d): %s",
                    self.name,
                    attempt,
                    attempts,
                    exc,
                )

            if attempt < attempts and self.retry_backoff_seconds > 0:
                time.sleep(self.retry_backoff_seconds * attempt)

        raise FeedFetchError(
            f"Failed to fetch feed '{self.name}' after {attempts} attempts: {type(last_err).__name__}"
        ) from last_err

    @abstractmethod
    def fetch(self) -> FeedFetchResult:
        """Fetch and parse raw indicators from the provider."""
