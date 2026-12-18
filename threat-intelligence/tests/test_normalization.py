"""Unit tests for URL, domain, and pattern normalization, validation, and safe hashing."""

from __future__ import annotations

import pytest

from threat_intel.models import IndicatorType
from threat_intel.normalization import (
    NormalizationError,
    extract_registrable_domain,
    normalize_domain_indicator,
    normalize_pattern_indicator,
    normalize_url_indicator,
)


def test_url_normalization_preserves_meaningful_path_and_query() -> None:
    a = normalize_url_indicator("  HTTPS://Login.Example.TEST:443/Auth/Login?id=10#frag ")
    b = normalize_url_indicator("https://login.example.test/auth/login?id=10")

    assert a.normalized_value == "https://login.example.test/Auth/Login?id=10"
    assert a.hostname == "login.example.test"
    assert a.domain == "example.test"
    # Case-sensitive path segments must NOT collapse different URLs
    assert a.normalized_value != b.normalized_value
    assert a.indicator_hash != b.indicator_hash


def test_url_default_port_and_empty_path_normalization() -> None:
    u_http = normalize_url_indicator("HTTP://SUB.PORTAL.CO.IN:80")
    assert u_http.normalized_value == "http://sub.portal.co.in/"
    assert u_http.domain == "portal.co.in"

    u_custom = normalize_url_indicator("https://portal.test:8443/login")
    assert u_custom.normalized_value == "https://portal.test:8443/login"


def test_domain_normalization_trailing_dot_idn_and_ip() -> None:
    d = normalize_domain_indicator("  Phish-Portal.TEST. ")
    assert d.normalized_value == "phish-portal.test"
    assert d.domain == "phish-portal.test"

    idn = normalize_domain_indicator("münchen.de.")
    assert idn.normalized_value == "xn--mnchen-3ya.de"

    ipv4 = normalize_domain_indicator("192.0.2.55")
    assert ipv4.normalized_value == "192.0.2.55"
    assert ipv4.is_ip_literal is True

    ipv6 = normalize_url_indicator("http://[2001:db8::1]:80/test")
    assert ipv6.normalized_value == "http://[2001:db8::1]/test"
    assert ipv6.is_ip_literal is True


def test_url_and_domain_hashes_never_collide() -> None:
    u = normalize_url_indicator("http://evil.test")
    d = normalize_domain_indicator("evil.test")
    assert u.indicator_hash != d.indicator_hash


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not-a-url",
        "ftp://evil.test/file.exe",
        "javascript:alert(1)",
        "https://user:pass@evil.test/login",
        "https://admin@evil.test/panel",
        "https://bad host.test/path",
        "https://evil.test:99999/login",
        "https://123.456/test",
        "https://" + "a" * 2050 + ".test",
    ],
)
def test_invalid_urls_rejected(bad_url: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_url_indicator(bad_url)


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "https://evil.test",
        "evil.test/path",
        "evil.test:8080",
        "singlelabel",
        "123.456",
        "bad host.test",
    ],
)
def test_invalid_domains_rejected(bad_domain: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_domain_indicator(bad_domain)


def test_pattern_validation_and_registrable_domain() -> None:
    pat = normalize_pattern_indicator(r"/free-bonus-\d+\.apk$")
    assert pat.indicator_type == IndicatorType.PATTERN
    with pytest.raises(NormalizationError):
        normalize_pattern_indicator("[unclosed")
    assert extract_registrable_domain("login.bank.co.uk") == "bank.co.uk"
