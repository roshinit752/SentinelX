"""URL, domain, and pattern normalization, validation, and safe indicator hashing.

Rules are strictly aligned with Backend 1 (`backend/app/services/url_analyzer.py`) so
Person 4 Threat Intelligence indicators match incoming `/api/scan` lookups deterministically
without accidental collisions across distinct indicators.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from threat_intel.models import IndicatorType

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_PORTS = {"http": 80, "https": 443}
MULTI_PART_TLDS = {
    "co.in",
    "gov.in",
    "ac.in",
    "org.in",
    "net.in",
    "nic.in",
    "co.uk",
    "gov.uk",
    "ac.uk",
    "org.uk",
    "com.au",
    "org.au",
    "net.au",
    "co.jp",
    "com.br",
    "co.za",
}

_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_MAX_PATTERN_LENGTH = 512


class NormalizationError(ValueError):
    """Raised when an indicator fails validation or normalization."""


@dataclass(frozen=True)
class NormalizedIndicator:
    """Validated and canonicalized threat indicator metadata."""

    indicator_type: IndicatorType
    raw_value: str
    normalized_value: str
    indicator_hash: str
    hostname: str
    domain: str
    is_ip_literal: bool = False


def is_ip_address(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _canonicalize_hostname(raw_host: str) -> tuple[str, bool]:
    """Normalize case, trailing dots, and IDN Unicode labels to ASCII punycode."""
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise NormalizationError("Hostname cannot be empty.")
    if _CONTROL_OR_SPACE_RE.search(host):
        raise NormalizationError("Hostname contains whitespace or control characters.")

    # Strip brackets if an IPv6 literal was passed directly
    unbracketed = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if is_ip_address(unbracketed):
        canonical_ip = str(ipaddress.ip_address(unbracketed))
        return canonical_ip, True

    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise NormalizationError(f"Invalid internationalized domain name '{raw_host}': {exc}") from exc

    if not ascii_host or len(ascii_host) > 253:
        raise NormalizationError(f"Hostname length out of bounds: '{raw_host}'.")

    if ascii_host == "localhost":
        return ascii_host, False

    if "." not in ascii_host:
        raise NormalizationError(f"Hostname must contain a valid TLD: '{raw_host}'.")

    labels = ascii_host.split(".")
    if any(not label or not _ASCII_LABEL_RE.match(label) for label in labels):
        raise NormalizationError(f"Invalid hostname label in '{raw_host}'.")
    if labels[-1].isdigit():
        raise NormalizationError(f"Hostname TLD cannot be all-numeric: '{raw_host}'.")

    return ascii_host, False


def extract_registrable_domain(hostname: str) -> str:
    """Extract registrable domain from an already normalized lowercase hostname."""
    if is_ip_address(hostname) or "." not in hostname:
        return hostname
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def compute_indicator_hash(indicator_type: IndicatorType, normalized_value: str) -> str:
    """Compute collision-safe SHA-256 hex digest scoped by indicator_type."""
    payload = f"{indicator_type.value}:{normalized_value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def normalize_url_indicator(raw_url: str, *, max_length: int = 2048) -> NormalizedIndicator:
    """Validate and normalize a URL indicator without ever performing network I/O."""
    if not isinstance(raw_url, str):
        raise NormalizationError("URL must be a string.")
    candidate = raw_url.strip()
    if not candidate:
        raise NormalizationError("URL cannot be empty.")
    if len(candidate) > max_length:
        raise NormalizationError(f"URL exceeds max length of {max_length} characters.")
    if _CONTROL_OR_SPACE_RE.search(candidate):
        raise NormalizationError("URL contains whitespace or control characters.")

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise NormalizationError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http and https are allowed."
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise NormalizationError("URLs containing embedded credentials are not permitted.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise NormalizationError("URL contains an invalid port number.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise NormalizationError("URL port must be between 1 and 65535.")

    if not parsed.hostname:
        raise NormalizationError("URL is missing a hostname.")

    hostname, is_ip = _canonicalize_hostname(parsed.hostname)
    host_formatted = f"[{hostname}]" if (is_ip and ":" in hostname) else hostname
    effective_port = None if (port is None or port == DEFAULT_PORTS[scheme]) else port
    netloc = f"{host_formatted}:{effective_port}" if effective_port is not None else host_formatted

    # Preserve path & query case/content (different URLs must not collapse into one); drop fragment.
    path = parsed.path or "/"
    query = parsed.query
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))
    domain = extract_registrable_domain(hostname)

    return NormalizedIndicator(
        indicator_type=IndicatorType.URL,
        raw_value=raw_url,
        normalized_value=normalized_url,
        indicator_hash=compute_indicator_hash(IndicatorType.URL, normalized_url),
        hostname=hostname,
        domain=domain,
        is_ip_literal=is_ip,
    )


def normalize_domain_indicator(raw_domain: str) -> NormalizedIndicator:
    """Validate and normalize a bare domain or IP indicator."""
    if not isinstance(raw_domain, str):
        raise NormalizationError("Domain must be a string.")
    cleaned = raw_domain.strip()
    if not cleaned:
        raise NormalizationError("Domain indicator cannot be empty.")
    if "://" in cleaned or "/" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned:
        raise NormalizationError(
            "Domain indicator must be a bare hostname without scheme, path, query, or credentials."
        )
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise NormalizationError("Domain indicator contains whitespace or control characters.")

    # Reject accidental host:port unless it's a bare IPv6 literal
    if ":" in cleaned and not is_ip_address(cleaned.strip("[]")):
        raise NormalizationError("Domain indicator must not include a port number.")

    hostname, is_ip = _canonicalize_hostname(cleaned)
    domain = extract_registrable_domain(hostname)
    return NormalizedIndicator(
        indicator_type=IndicatorType.DOMAIN,
        raw_value=raw_domain,
        normalized_value=hostname,
        indicator_hash=compute_indicator_hash(IndicatorType.DOMAIN, hostname),
        hostname=hostname,
        domain=domain,
        is_ip_literal=is_ip,
    )


def normalize_pattern_indicator(raw_pattern: str) -> NormalizedIndicator:
    """Validate and normalize a regex pattern indicator."""
    if not isinstance(raw_pattern, str):
        raise NormalizationError("Pattern must be a string.")
    cleaned = raw_pattern.strip()
    if not cleaned:
        raise NormalizationError("Pattern indicator cannot be empty.")
    if len(cleaned) > _MAX_PATTERN_LENGTH:
        raise NormalizationError(f"Pattern exceeds max length of {_MAX_PATTERN_LENGTH}.")
    try:
        re.compile(cleaned)
    except re.error as exc:
        raise NormalizationError(f"Invalid regex pattern: {exc}") from exc

    return NormalizedIndicator(
        indicator_type=IndicatorType.PATTERN,
        raw_value=raw_pattern,
        normalized_value=cleaned,
        indicator_hash=compute_indicator_hash(IndicatorType.PATTERN, cleaned),
        hostname="",
        domain="",
        is_ip_literal=False,
    )


def normalize_indicator(
    indicator_type: IndicatorType,
    raw_value: str,
    *,
    max_url_length: int = 2048,
) -> NormalizedIndicator:
    """Normalize any supported IndicatorType into its canonical NormalizedIndicator."""
    if indicator_type == IndicatorType.URL:
        return normalize_url_indicator(raw_value, max_length=max_url_length)
    if indicator_type == IndicatorType.DOMAIN:
        return normalize_domain_indicator(raw_value)
    if indicator_type == IndicatorType.PATTERN:
        return normalize_pattern_indicator(raw_value)
    raise NormalizationError(f"Unsupported indicator type: {indicator_type}")
