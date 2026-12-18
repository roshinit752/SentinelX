"""Tests for automatic feed collection, rate-limit handling, and single-flight scheduler."""

from __future__ import annotations

from pathlib import Path
import threading
import time

import httpx

from threat_intel.collector import ThreatFeedCollector
from threat_intel.config import ThreatIntelSettings
from threat_intel.database import init_threat_intel_db
from threat_intel.feeds.openphish import OpenPhishThreatFeed
from threat_intel.feeds.urlhaus import URLhausThreatFeed
from threat_intel.models import FeedRunStatus
from threat_intel.scheduler import FeedUpdateScheduler
from threat_intel.repository import ThreatIntelRepository


def test_collector_runs_feeds_tracks_metrics_and_respects_rate_limit(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_collect.db")
    settings = ThreatIntelSettings(
        TI_DATABASE_PATH=db_path,
        URLHAUS_AUTH_KEY="mock-key",
        URLHAUS_MIN_INTERVAL_SECONDS=300,
        OPENPHISH_MIN_INTERVAL_SECONDS=43200,
        TI_MAX_RETRIES=0,
    )
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    uh_feed = URLhausThreatFeed(
        settings,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "urls": [
                        {"url": "https://bad-apk.test/app.apk", "url_status": "online", "threat": "malware_download"},
                        {"url": "javascript:alert(1)", "url_status": "online"},
                    ],
                },
            )
        ),
    )
    op_feed = OpenPhishThreatFeed(
        settings,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, text="https://bad-phish.example/login\n")
        ),
    )

    collector = ThreatFeedCollector(repo, settings, feeds=[uh_feed, op_feed])
    summary1 = collector.collect_all(force=False)
    assert len(summary1.runs) == 2
    uh_run = next(r for r in summary1.runs if r.feed_name == "urlhaus")
    assert uh_run.status == FeedRunStatus.PARTIAL
    assert uh_run.inserted_count == 1
    assert uh_run.invalid_count == 1

    op_run = next(r for r in summary1.runs if r.feed_name == "openphish")
    assert op_run.status == FeedRunStatus.SUCCESS
    assert op_run.inserted_count == 1
    assert summary1.synced_evidence_count == 2

    # Immediate second call without force=True respects rate-limit window
    summary2 = collector.collect_all(force=False)
    assert all(r.status == FeedRunStatus.SKIPPED for r in summary2.runs)

    # force=True runs again and detects duplicates
    summary3 = collector.collect_all(force=True)
    op_run3 = next(r for r in summary3.runs if r.feed_name == "openphish")
    assert op_run3.duplicate_count == 1
    assert op_run3.inserted_count == 0


def test_scheduler_prevents_overlapping_runs_and_runs_periodically(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_sched.db")
    settings = ThreatIntelSettings(TI_DATABASE_PATH=db_path, TI_MAX_RETRIES=0)
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    entered = threading.Event()
    release = threading.Event()

    def slow_handler(_r: httpx.Request) -> httpx.Response:
        entered.set()
        release.wait(timeout=3.0)
        return httpx.Response(200, text="https://sched-phish.test/signin\n")

    slow_feed = OpenPhishThreatFeed(settings, transport=httpx.MockTransport(slow_handler))
    collector = ThreatFeedCollector(repo, settings, feeds=[slow_feed])
    scheduler = FeedUpdateScheduler(collector, interval_seconds=60, run_on_start=False)

    t1 = threading.Thread(target=lambda: scheduler.trigger_now(force=True))
    t1.start()
    assert entered.wait(timeout=2.0)

    # Concurrent trigger while first run is in-flight must return None (skipped cleanly)
    overlap_result = scheduler.trigger_now(force=True)
    assert overlap_result is None

    release.set()
    t1.join(timeout=3.0)
    assert scheduler.status()["total_cycles"] == 1

    # Background start/stop lifecycle
    assert scheduler.start() is True
    assert scheduler.start() is False  # Already running
    time.sleep(0.05)
    scheduler.stop()
    assert scheduler.is_running is False
