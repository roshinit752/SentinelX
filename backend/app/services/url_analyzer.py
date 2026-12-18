"""Safe URL validation, normalization, domain extraction, and static structural checks.

SECURITY GUARANTEE:
This module NEVER opens network sockets, performs DNS lookups, or fetches submitted URLs.
All analysis is purely lexical/structural to eliminate SSRF risks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = {"http", "https"}

# Common multi-label public suffixes relevant for domain extraction.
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

DANGEROUS_DOWNLOAD_EXTENSIONS = (
    ".apk",
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".scr",
    ".vbs",
    ".jar",
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")


class URLValidationError(ValueError):
    """Raised when a submitted URL fails strict security/format validation."""


@dataclass(frozen=True)
class AnalyzedURL:
    """Validated and normalized URL metadata plus safe structural heuristics."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    port: int | None
    path: str
    query: str
    is_ip_literal: bool
    structural_risk_bonus: int = 0
    structural_signals: list[str] = field(default_factory=list)


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _validate_hostname(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    if _is_ip_address(hostname):
        return True
    if hostname == "localhost":
        return True
    if "." not in hostname:
        return False
    labels = hostname.split(".")
    if any(not label or not _LABEL_RE.match(label) for label in labels):
        return False
    # TLD must not be all-numeric
    if labels[-1].isdigit():
        return False
    return True


def extract_registrable_domain(hostname: str) -> str:
    """Extract the registrable domain from a normalized lowercase hostname."""
    if _is_ip_address(hostname) or "." not in hostname:
        return hostname
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def domain_hierarchy(hostname: str) -> list[str]:
    """Return exact hostname and all proper parent domains using dot-boundary splitting.

    Example:
        'login.secure.phishing-bank.test' ->
        ['login.secure.phishing-bank.test', 'secure.phishing-bank.test', 'phishing-bank.test']

    This guarantees safe subdomain matching without unsafe substring matching.
    """
    if _is_ip_address(hostname) or "." not in hostname:
        return [hostname]
    labels = hostname.split(".")
    candidates: list[str] = []
    for idx in range(0, len(labels) - 1):
        candidates.append(".".join(labels[idx:]))
    return candidates


def normalize_domain_indicator(raw_domain: str) -> str:
    """Validate and normalize a standalone domain indicator for the Evidence Book."""
    cleaned = raw_domain.strip().lower().rstrip(".")
    if "://" in cleaned or "/" in cleaned or "@" in cleaned or _CONTROL_OR_SPACE_RE.search(cleaned):
        raise URLValidationError("Domain indicator must be a bare hostname without scheme, path, or credentials.")
    if not _validate_hostname(cleaned):
        raise URLValidationError(f"Invalid domain indicator: '{raw_domain}'.")
    return cleaned


def validate_and_normalize_url(raw_url: str, *, max_length: int = 2048) -> AnalyzedURL:
    """Validate a URL strictly and return its normalized form and structural signals."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    candidate = raw_url.strip()
    if not candidate:
        raise URLValidationError("URL cannot be empty.")
    if len(candidate) > max_length:
        raise URLValidationError(f"URL exceeds maximum allowed length of {max_length} characters.")
    if _CONTROL_OR_SPACE_RE.search(candidate):
        raise URLValidationError("URL contains whitespace or control characters.")

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http and https are allowed."
        )

    # Reject embedded username/password credentials (phishing trick & credential leakage).
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise URLValidationError("URLs containing embedded usernames or passwords are not permitted.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("URL port must be between 1 and 65535.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not _validate_hostname(hostname):
        raise URLValidationError(f"URL contains an invalid hostname: '{hostname or 'empty'}'.")

    # Normalize netloc: lowercase host, drop default ports (:80 for http, :443 for https)
    is_ip = _is_ip_address(hostname)
    host_formatted = f"[{hostname}]" if (is_ip and ":" in hostname) else hostname
    effective_port = None if (port is None or port == DEFAULT_PORTS[scheme]) else port
    netloc = f"{host_formatted}:{effective_port}" if effective_port is not None else host_formatted

    # Preserve meaningful path & query; drop fragment (#...)
    path = parsed.path or "/"
    query = parsed.query
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))
    domain = extract_registrable_domain(hostname)

    # Purely static structural signals (supplementary input for Risk Engine)
    signals: list[str] = []
    bonus = 0

    if is_ip:
        signals.append("URL uses a raw IP address instead of a registered domain name")
        bonus += 15
    if "xn--" in hostname:
        signals.append("Hostname contains Punycode (IDN homograph risk)")
        bonus += 12
    if not is_ip and hostname.count(".") >= 4:
        signals.append("Hostname has an unusually deep subdomain hierarchy")
        bonus += 8
    if scheme == "http":
        signals.append("URL uses unencrypted HTTP instead of HTTPS")
        bonus += 5
    lower_path = path.lower()
    if any(lower_path.endswith(ext) for ext in DANGEROUS_DOWNLOAD_EXTENSIONS):
        signals.append("URL points directly to an executable or installable file")
        bonus += 15
    if len(normalized_url) > 160:
        signals.append("URL is unusually long")
        bonus += 5

    return AnalyzedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        domain=domain,
        port=effective_port,
        path=path,
        query=query,
        is_ip_literal=is_ip,
        structural_risk_bonus=min(bonus, 30),
        structural_signals=signals,
    )
