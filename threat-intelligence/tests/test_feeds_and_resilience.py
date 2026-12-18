"""Tests for external threat feeds (mocked offline) and failure resilience."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from threat_intel.config import ThreatIntelSettings
from threat_intel.feeds.base import FeedFetchError
from threat_intel.feeds.local_json import LocalJsonThreatFeed
from threat_intel.feeds.openphish import OpenPhishThreatFeed
from threat_intel.feeds.urlhaus import URLhausThreatFeed


def test_urlhaus_json_parsing_and_missing_key_skip(tmp_path: Path) -> None:
    # Without Auth-Key, URLhaus skips cleanly instead of crashing
    no_key_cfg = ThreatIntelSettings(TI_DATABASE_PATH=str(tmp_path / "a.db"), URLHAUS_AUTH_KEY="")
    res_skip = URLhausThreatFeed(no_key_cfg).fetch()
    assert res_skip.skipped_reason is not None
    assert res_skip.indicators == []

    # With Auth-Key and mocked HTTP response
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "urls": [
                    {
                        "id": "101",
                        "url": "https://malware-drop.example/loader.apk",
                        "url_status": "online",
                        "threat": "malware_download",
                        "tags": ["android", "apk"],
                        "urlhaus_reference": "https://urlhaus.abuse.ch/url/101/",
                        "date_added": "2026-12-18 08:00:00 UTC",
                        "reporter": "abuse_researcher",
                    },
                    {
                        "id": "102",
                        "url": "https://already-dead.example/old.apk",
                        "url_status": "offline",
                        "threat": "malware_download",
                    },
                    {"id": "103", "url": ""},  # malformed entry
                ],
            },
        )

    cfg = ThreatIntelSettings(
        TI_DATABASE_PATH=str(tmp_path / "b.db"),
        URLHAUS_AUTH_KEY="mock-test-key",
        TI_MAX_RETRIES=0,
    )
    feed = URLhausThreatFeed(cfg, transport=httpx.MockTransport(handler))
    result = feed.fetch()

    assert captured_headers.get("auth-key") == "mock-test-key"
    assert len(result.indicators) == 1
    assert result.indicators[0].value == "https://malware-drop.example/loader.apk"
    assert result.parse_errors == 1


def test_openphish_parsing_and_malformed_handling(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="\n# comment\nhttps://phish-one.test/login\n<html>error</html>\nhttps://phish-two.example/kyc\n",
        )

    cfg = ThreatIntelSettings(TI_DATABASE_PATH=str(tmp_path / "c.db"), TI_MAX_RETRIES=0)
    result = OpenPhishThreatFeed(cfg, transport=httpx.MockTransport(handler)).fetch()
    assert len(result.indicators) == 2
    assert result.parse_errors == 1


def test_feed_resilience_on_network_errors_500_empty_and_bad_json(tmp_path: Path) -> None:
    cfg = ThreatIntelSettings(
        TI_DATABASE_PATH=str(tmp_path / "d.db"),
        URLHAUS_AUTH_KEY="mock-key",
        TI_MAX_RETRIES=1,
        TI_RETRY_BACKOFF_SECONDS=0.0,
    )

    # Empty response -> 0 indicators, no crash
    empty_res = OpenPhishThreatFeed(
        cfg, transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="   "))
    ).fetch()
    assert empty_res.indicators == []

    # HTTP 500 -> raises FeedFetchError cleanly
    try:
        OpenPhishThreatFeed(
            cfg, transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="oops"))
        ).fetch()
        assert False, "Expected FeedFetchError on HTTP 500"
    except FeedFetchError:
        pass

    # Malformed JSON from URLhaus -> raises FeedFetchError cleanly
    try:
        URLhausThreatFeed(
            cfg, transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="{bad-json"))
        ).fetch()
        assert False, "Expected FeedFetchError on malformed JSON"
    except FeedFetchError:
        pass

    # Transport exception -> raises FeedFetchError cleanly
    def fail_transport(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timeout")

    try:
        OpenPhishThreatFeed(cfg, transport=httpx.MockTransport(fail_transport)).fetch()
        assert False, "Expected FeedFetchError on ConnectTimeout"
    except FeedFetchError:
        pass


def test_local_json_feed_loads_sample_fixtures(tmp_path: Path) -> None:
    sample = tmp_path / "feed.json"
    sample.write_text(
        json.dumps(
            {
                "indicators": [
                    {
                        "indicator_type": "domain",
                        "value": "bad-demo.test",
                        "threat_type": "phishing",
                        "confidence": 92,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cfg = ThreatIntelSettings(TI_DATABASE_PATH=str(tmp_path / "e.db"))
    result = LocalJsonThreatFeed(cfg, file_path=sample).fetch()
    assert len(result.indicators) == 1
    assert result.indicators[0].value == "bad-demo.test"
