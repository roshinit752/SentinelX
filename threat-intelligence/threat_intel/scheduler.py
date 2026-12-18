"""Single-flight background scheduler for automatic threat feed collection and expiry."""

from __future__ import annotations

import logging
import threading
from typing import Any

from threat_intel.collector import ThreatFeedCollector
from threat_intel.database import utc_now_iso
from threat_intel.models import CollectionSummary

logger = logging.getLogger(__name__)


class FeedUpdateScheduler:
    """Thread-safe periodic scheduler preventing overlapping duplicate feed runs."""

    def __init__(
        self,
        collector: ThreatFeedCollector,
        *,
        interval_seconds: int = 1800,
        run_on_start: bool = False,
    ) -> None:
        self.collector = collector
        self.interval_seconds = max(1, int(interval_seconds))
        self.run_on_start = run_on_start

        self._stop_event = threading.Event()
        self._run_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_summary: CollectionSummary | None = None
        self._last_error: str | None = None
        self._last_triggered_at: str | None = None
        self._total_cycles = 0

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        """Start the background scheduler thread if not already running."""
        if self.is_running:
            return False
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="sentinelx-threat-feed-scheduler",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Threat feed scheduler started (interval=%ss, run_on_start=%s).",
            self.interval_seconds,
            self.run_on_start,
        )
        return True

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the scheduler to stop and wait cleanly for exit."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        logger.info("Threat feed scheduler stopped.")

    def trigger_now(self, *, force: bool = False) -> CollectionSummary | None:
        """Execute one collection cycle immediately unless another cycle is already running."""
        if not self._run_lock.acquire(blocking=False):
            logger.info("Skipping overlapping threat feed collection run (already in progress).")
            return None
        try:
            self._last_triggered_at = utc_now_iso()
            summary = self.collector.collect_all(force=force)
            self._last_summary = summary
            self._last_error = None
            self._total_cycles += 1
            return summary
        except Exception as exc:
            self._last_error = str(exc)
            logger.exception("Scheduled threat feed collection failed.")
            return None
        finally:
            self._run_lock.release()

    def status(self) -> dict[str, Any]:
        """Return live scheduler diagnostics for monitoring & admin status."""
        return {
            "running": self.is_running,
            "in_flight": self._run_lock.locked(),
            "interval_seconds": self.interval_seconds,
            "total_cycles": self._total_cycles,
            "last_triggered_at": self._last_triggered_at,
            "last_error": self._last_error,
            "last_summary": self._last_summary.model_dump() if self._last_summary else None,
        }

    def _loop(self) -> None:
        if self.run_on_start and not self._stop_event.is_set():
            self.trigger_now(force=False)
        while not self._stop_event.wait(timeout=self.interval_seconds):
            self.trigger_now(force=False)
