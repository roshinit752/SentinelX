"""Bridge loading Person 4's `threat-intelligence` package cleanly for Backend 1."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any


def _ensure_threat_intel_on_path() -> None:
    repo_ti_dir = Path(__file__).resolve().parents[3] / "threat-intelligence"
    ti_str = str(repo_ti_dir)
    if repo_ti_dir.exists() and ti_str not in sys.path:
        sys.path.insert(0, ti_str)


def build_threat_intel_runtime(
    db_path: str,
    *,
    scheduler_enabled: bool = False,
    interval_minutes: int = 30,
    admin_token: str = "",
) -> dict[str, Any] | None:
    """Instantiate Person 4 Threat Intelligence services wired to Backend 1's SQLite DB."""
    _ensure_threat_intel_on_path()
    try:
        from threat_intel.collector import ThreatFeedCollector
        from threat_intel.config import ThreatIntelSettings
        from threat_intel.database import init_threat_intel_db
        from threat_intel.exporter import ThreatIntelExporter
        from threat_intel.repository import ThreatIntelRepository
        from threat_intel.scheduler import FeedUpdateScheduler
    except ImportError:
        return None

    ti_settings = ThreatIntelSettings(
        TI_DATABASE_PATH=db_path,
        TI_SCHEDULER_ENABLED=scheduler_enabled,
        TI_SCHEDULER_INTERVAL_MINUTES=interval_minutes,
        TI_ADMIN_TOKEN=admin_token,
    )
    ti_repo = ThreatIntelRepository(db_path, ti_settings)
    collector = ThreatFeedCollector(ti_repo, ti_settings)
    exporter = ThreatIntelExporter(ti_repo)
    scheduler = FeedUpdateScheduler(
        collector,
        interval_seconds=interval_minutes * 60,
        run_on_start=False,
    )
    return {
        "init_db": lambda: init_threat_intel_db(db_path),
        "settings": ti_settings,
        "repository": ti_repo,
        "collector": collector,
        "exporter": exporter,
        "scheduler": scheduler,
    }
