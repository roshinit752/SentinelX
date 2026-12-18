"""Threat intelligence collection orchestrator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging

from threat_intel.config import ThreatIntelSettings
from threat_intel.database import init_threat_intel_db, utc_now_iso
from threat_intel.expiry import parse_iso_utc
from threat_intel.feeds import (
    BaseThreatFeed,
    FeedFetchError,
    LocalJsonThreatFeed,
    OpenPhishThreatFeed,
    URLhausThreatFeed,
)
from threat_intel.models import (
    CollectionSummary,
    FeedRunRecord,
    FeedRunStatus,
    SourceType,
)
from threat_intel.normalization import NormalizationError
from threat_intel.repository import ThreatIntelRepository

logger = logging.getLogger(__name__)


def build_default_feeds(settings: ThreatIntelSettings) -> list[BaseThreatFeed]:
    """Instantiate configured external and local feed providers."""
    return [
        LocalJsonThreatFeed(settings),
        URLhausThreatFeed(settings),
        OpenPhishThreatFeed(settings),
    ]


class ThreatFeedCollector:
    """Orchestrates fetching, cleaning, deduplicating, scoring, and storing feed intelligence."""

    def __init__(
        self,
        repository: ThreatIntelRepository,
        settings: ThreatIntelSettings | None = None,
        feeds: list[BaseThreatFeed] | None = None,
    ) -> None:
        self.repository = repository
        self.settings = settings or repository.settings
        self.feeds = feeds if feeds is not None else build_default_feeds(self.settings)

    def sync_registered_feeds(self) -> None:
        """Ensure all configured providers are registered in `feed_sources`."""
        for feed in self.feeds:
            self.repository.upsert_feed_source(
                name=feed.name,
                provider_type=feed.provider_type,
                url=feed.feed_url,
                enabled=feed.enabled,
                reliability_score=feed.reliability_score,
                default_threat_type=feed.default_threat_type,
                default_ttl_hours=feed.default_ttl_hours,
                rate_limit_seconds=feed.rate_limit_seconds,
            )

    def collect_all(
        self,
        *,
        force: bool = False,
        only_feed: str | None = None,
    ) -> CollectionSummary:
        """Run collection across enabled feeds, expire stale entries, and sync Evidence Book."""
        init_threat_intel_db(self.repository.db_path)
        self.sync_registered_feeds()
        started_at = utc_now_iso()
        runs: list[FeedRunRecord] = []

        for feed in self.feeds:
            if only_feed and feed.name != only_feed:
                continue
            runs.append(self.collect_feed(feed, force=force))

        expired_count = self.repository.expire_stale_indicators()
        synced_count = self.repository.sync_all_to_evidence_book()
        finished_at = utc_now_iso()
        return CollectionSummary(
            started_at=started_at,
            finished_at=finished_at,
            runs=runs,
            expired_count=expired_count,
            synced_evidence_count=synced_count,
        )

    def collect_feed(self, feed: BaseThreatFeed, *, force: bool = False) -> FeedRunRecord:
        """Collect, validate, deduplicate, and store indicators for a single feed."""
        run = self.repository.start_feed_run(feed.name)

        if not feed.enabled:
            return self.repository.finish_feed_run(
                run.id,
                feed_name=feed.name,
                status=FeedRunStatus.SKIPPED,
                error_message="Feed disabled in configuration.",
            )

        # Respect upstream rate-limit windows unless forced manually
        if not force and feed.rate_limit_seconds > 0:
            src_meta = self.repository.get_feed_source(feed.name)
            if src_meta and src_meta.last_success_at:
                last_ok = parse_iso_utc(src_meta.last_success_at)
                if last_ok is not None:
                    next_allowed = last_ok + timedelta(seconds=feed.rate_limit_seconds)
                    if datetime.now(timezone.utc) < next_allowed:
                        return self.repository.finish_feed_run(
                            run.id,
                            feed_name=feed.name,
                            status=FeedRunStatus.SKIPPED,
                            error_message=(
                                f"Skipped to respect {feed.rate_limit_seconds}s feed rate-limit window."
                            ),
                        )

        try:
            fetch_result = feed.fetch()
        except FeedFetchError as exc:
            logger.warning("Feed '%s' fetch failed: %s", feed.name, exc)
            return self.repository.finish_feed_run(
                run.id,
                feed_name=feed.name,
                status=FeedRunStatus.FAILED,
                error_message=str(exc),
            )
        except Exception as exc:
            logger.exception("Unexpected error fetching feed '%s'.", feed.name)
            return self.repository.finish_feed_run(
                run.id,
                feed_name=feed.name,
                status=FeedRunStatus.FAILED,
                error_message=f"Unexpected error ({type(exc).__name__}): {exc}",
            )

        if fetch_result.skipped_reason:
            return self.repository.finish_feed_run(
                run.id,
                feed_name=feed.name,
                status=FeedRunStatus.SKIPPED,
                error_message=fetch_result.skipped_reason,
            )

        fetched_count = len(fetch_result.indicators) + fetch_result.parse_errors
        valid_count = 0
        invalid_count = fetch_result.parse_errors
        duplicate_count = 0
        inserted_count = 0
        updated_count = 0
        skipped_delisted_count = 0

        for item in fetch_result.indicators:
            try:
                _, outcome = self.repository.ingest_indicator(
                    indicator_type=item.indicator_type,
                    raw_value=item.value,
                    source_name=feed.name,
                    source_type=SourceType.FEED,
                    reliability_score=feed.reliability_score,
                    threat_type=item.threat_type or feed.default_threat_type,
                    severity=item.severity,
                    raw_confidence=item.confidence,
                    description=item.description,
                    external_ref=item.external_ref,
                    metadata=item.metadata,
                    ttl_hours=feed.default_ttl_hours,
                    explicit_expires_at=item.expires_at,
                )
                valid_count += 1
                if outcome == "inserted":
                    inserted_count += 1
                elif outcome in ("updated", "corroborated"):
                    updated_count += 1
                elif outcome == "duplicate_same_source":
                    duplicate_count += 1
                elif outcome == "skipped_delisted":
                    skipped_delisted_count += 1
            except NormalizationError:
                invalid_count += 1
            except Exception as exc:
                invalid_count += 1
                logger.warning("Failed ingesting record from feed '%s': %s", feed.name, exc)

        status = (
            FeedRunStatus.PARTIAL
            if (invalid_count > 0 and valid_count > 0)
            else FeedRunStatus.SUCCESS
        )
        return self.repository.finish_feed_run(
            run.id,
            feed_name=feed.name,
            status=status,
            fetched_count=fetched_count,
            valid_count=valid_count,
            invalid_count=invalid_count,
            duplicate_count=duplicate_count,
            inserted_count=inserted_count,
            updated_count=updated_count,
            skipped_delisted_count=skipped_delisted_count,
        )
