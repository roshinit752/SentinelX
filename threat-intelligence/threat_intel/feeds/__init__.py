"""External and local threat intelligence feed providers."""

from threat_intel.feeds.base import BaseThreatFeed, FeedFetchError, FeedFetchResult
from threat_intel.feeds.local_json import LocalJsonThreatFeed
from threat_intel.feeds.openphish import OpenPhishThreatFeed
from threat_intel.feeds.urlhaus import URLhausThreatFeed

__all__ = [
    "BaseThreatFeed",
    "FeedFetchError",
    "FeedFetchResult",
    "LocalJsonThreatFeed",
    "OpenPhishThreatFeed",
    "URLhausThreatFeed",
]
