"""Command-line interface for Person 4 Threat Intelligence operations."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time

from threat_intel.collector import ThreatFeedCollector
from threat_intel.config import get_settings
from threat_intel.database import init_threat_intel_db
from threat_intel.exporter import ThreatIntelExporter
from threat_intel.repository import ThreatIntelRepository
from threat_intel.scheduler import FeedUpdateScheduler


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat_intel.cli",
        description="SentinelX Person 4 Threat Intelligence & Evidence Book CLI",
    )
    parser.add_argument("--db-path", default=None, help="Override SQLite database path.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Initialize Threat Intelligence tables safely.")

    p_collect = sub.add_parser("collect", help="Run threat feed collection now.")
    p_collect.add_argument("--force", action="store_true", help="Ignore feed rate-limit windows.")
    p_collect.add_argument("--feed", default=None, help="Collect only a specific feed name.")

    p_sched = sub.add_parser("scheduler", help="Run continuous scheduled feed updates.")
    p_sched.add_argument(
        "--interval-minutes",
        type=int,
        default=None,
        help="Override collection interval in minutes.",
    )
    p_sched.add_argument(
        "--run-on-start",
        action="store_true",
        help="Run one collection pass immediately on startup.",
    )

    sub.add_parser("expire", help="Expire stale indicators past their TTL.")

    p_verify = sub.add_parser("verify", help="Server-verify an indicator by ID.")
    p_verify.add_argument("indicator_id", type=int)
    p_verify.add_argument("--token", default=None, help="Admin token if TI_ADMIN_TOKEN is set.")
    p_verify.add_argument("--actor", default="cli_admin")

    p_delist = sub.add_parser("delist", help="Delist a false-positive or retired indicator.")
    p_delist.add_argument("indicator_id", type=int)
    p_delist.add_argument("--reason", required=True, help="Reason for delisting.")
    p_delist.add_argument("--token", default=None, help="Admin token if TI_ADMIN_TOKEN is set.")
    p_delist.add_argument("--actor", default="cli_admin")

    p_export = sub.add_parser("export", help="Export Backend 1-compatible threat intelligence.")
    p_export.add_argument("--out", default=None, help="Optional output file path.")
    p_export.add_argument("--format", choices=("json", "csv"), default="json")
    p_export.add_argument(
        "--include-inactive",
        action="store_true",
        help="Include expired/pending/delisted indicators in export.",
    )

    sub.add_parser("status", help="Show Threat Intelligence database and feed summary.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    settings = get_settings()
    if args.db_path:
        settings = settings.model_copy(update={"database_path": args.db_path})

    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        stream=sys.stdout,
    )

    db_path = settings.resolved_database_path()
    init_threat_intel_db(db_path)
    repo = ThreatIntelRepository(db_path, settings)

    if args.command == "init-db":
        collector = ThreatFeedCollector(repo, settings)
        print(json.dumps({"status": "ok", "database": db_path, "feeds": [f.name for f in collector.feeds]}, indent=2))
        return 0

    if args.command == "collect":
        collector = ThreatFeedCollector(repo, settings)
        summary = collector.collect_all(force=args.force, only_feed=args.feed)
        print(json.dumps(summary.model_dump(), indent=2))
        return 0

    if args.command == "expire":
        expired = repo.expire_stale_indicators()
        synced = repo.sync_all_to_evidence_book()
        print(json.dumps({"expired_count": expired, "synced_evidence_count": synced}, indent=2))
        return 0

    if args.command == "verify":
        rec = repo.verify_indicator(
            args.indicator_id,
            actor=args.actor,
            admin_token=args.token,
            server_authorized=True,
        )
        if rec is None:
            print(json.dumps({"error": f"Indicator {args.indicator_id} not found"}))
            return 1
        print(json.dumps(rec.model_dump(), indent=2))
        return 0

    if args.command == "delist":
        rec = repo.delist_indicator(
            args.indicator_id,
            reason=args.reason,
            actor=args.actor,
            admin_token=args.token,
            server_authorized=True,
        )
        if rec is None:
            print(json.dumps({"error": f"Indicator {args.indicator_id} not found"}))
            return 1
        print(json.dumps(rec.model_dump(), indent=2))
        return 0

    if args.command == "export":
        exporter = ThreatIntelExporter(repo)
        active_only = not args.include_inactive
        if args.out:
            if args.format == "csv":
                bundle = exporter.export_csv(args.out, active_only=active_only)
            else:
                bundle = exporter.export_json(args.out, active_only=active_only)
            print(json.dumps({"exported": bundle.total, "path": args.out, "format": args.format}, indent=2))
        else:
            bundle = exporter.build_export_bundle(active_only=active_only)
            print(json.dumps(bundle.model_dump(), indent=2))
        return 0

    if args.command == "status":
        print(json.dumps(repo.get_summary_stats(), indent=2))
        return 0

    if args.command == "scheduler":
        collector = ThreatFeedCollector(repo, settings)
        minutes = args.interval_minutes or settings.scheduler_interval_minutes
        scheduler = FeedUpdateScheduler(
            collector,
            interval_seconds=minutes * 60,
            run_on_start=args.run_on_start,
        )
        stop_requested = False

        def _handle_sig(_sig: int, _frame: object) -> None:
            nonlocal stop_requested
            stop_requested = True

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)
        scheduler.start()
        try:
            while not stop_requested:
                time.sleep(0.5)
        finally:
            scheduler.stop()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
