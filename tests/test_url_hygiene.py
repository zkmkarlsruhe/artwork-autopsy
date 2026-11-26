"""Unit tests for the shared URL/host extraction hygiene (FIX 3).

Drives the real false-positives the artwork runs exposed (a Director projector / a Java-MRJ work): dotted-numeric
VERSION tokens, stray leading bytes glued to a scheme, placeholder/templated hosts, and binary
garbage — while keeping the real endpoints (Macromedia Xtras, findsounds, …).
"""

from __future__ import annotations

import pytest

from autopsy.domain.url_hygiene import (
    clean_host,
    clean_url,
    endpoint_host,
    is_version_dotted,
)


@pytest.mark.parametrize(
    ("url", "expect"),
    [
        ("http://www.x.org/a?q=1", "www.x.org"),
        ("www.apple.com", "www.apple.com"),
        # composite/prose endpoints (analyst-produced) must canonicalise to ONE bucket, not split on
        # the trailing space the '/'-split leaves behind — the live java.com / swscan.apple.com dups.
        ("java.com", "java.com"),
        ("java.com / javadl.oracle.com", "java.com"),
        ("swscan.apple.com / swcdn.apple.com", "swscan.apple.com"),
        ("java.com ", "java.com"),
    ],
)
def test_endpoint_host_canonicalises_for_grouping(url: str, expect: str) -> None:
    assert endpoint_host(url) == expect


@pytest.mark.parametrize(
    "token",
    [
        "5.12.01.701",  # out-of-range octet -> version
        "4.12.01.150",  # leading-zero octet -> version
        "4.12.1.170",  # valid quad but not a private/special host -> version
        "5.13.01.101",
        "1.2.3.4.5",  # 5 groups -> not an IP
    ],
)
def test_version_tokens_rejected(token: str) -> None:
    assert is_version_dotted(token) is True


@pytest.mark.parametrize(
    "token",
    [
        "192.168.122.1",  # private host -> a real bare endpoint
        "10.0.0.5",
        "127.0.0.1",
        "172.16.4.2",
    ],
)
def test_real_private_ips_kept(token: str) -> None:
    assert is_version_dotted(token) is False


def test_strip_stray_leading_byte() -> None:
    # 'Bhttp://...' -> 'http://...'
    assert clean_url("Bhttp://download.macromedia.com/pub/x") == (
        "http://download.macromedia.com/pub/x"
    )
    assert clean_url("Hhttp://download.macromedia.com/pub/y") == (
        "http://download.macromedia.com/pub/y"
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://download.macromedia.com/pub/shockwave10.1/xtras/SWA",
        "http://www.findsounds.com/ISAPI/search.dll?search=Search",
        "http://www.phatdrumloops.com/old_site/listall.asp?Type=Name",
        "https://example.io/keep",  # generic https kept
        "http://192.168.122.1/?query=",  # private IP URL with a path kept
    ],
)
def test_real_urls_kept_verbatim(url: str) -> None:
    assert clean_url(url) == url


@pytest.mark.parametrize(
    "garbage",
    [
        "rbQHC://JsvQG\\hw|",  # binary garbage scheme
        "mailto:someone@x.com",  # not a network endpoint
        "javascript:void(0)",
        "http://URLTOSERVER/id.aif",  # literal template variable (no TLD)
        "http://%1/software",  # templated host token
    ],
)
def test_structural_garbage_urls_dropped(garbage: str) -> None:
    """Only STRUCTURAL invalidity is dropped here (not a well-formed URL/host). Whether a well-formed
    domain is a documentation example is the ANALYST's judgment (origin=placeholder), not hygiene."""
    assert clean_url(garbage) is None


@pytest.mark.parametrize(
    "url",
    [
        "http://www.myserver.com",  # documentation placeholder — WELL-FORMED, kept; analyst judges
        "http://command.com",  # a valid .com domain — kept; the analyst decides it isn't an endpoint
        "http://example.com/page",
    ],
)
def test_well_formed_placeholder_domains_now_kept_for_the_analyst(url: str) -> None:
    """The semantic placeholder deny-list is GONE: extraction surfaces every well-formed domain
    fairly; the analyst judges which are real (origin=placeholder excludes it from revival)."""
    assert clean_url(url) is not None


@pytest.mark.parametrize(
    ("host", "expect"),
    [
        ("www.javasoft.com", "www.javasoft.com"),
        ("www.apple.com", "www.apple.com"),
        ("deepdisc.com", "deepdisc.com"),
        ("highscores.deadgame.net", "highscores.deadgame.net"),
    ],
)
def test_real_hosts_kept(host: str, expect: str) -> None:
    assert clean_host(host) == expect


@pytest.mark.parametrize(
    "host",
    [
        "x.com",  # single-char registrable label (structural: sld < 2)
        "URLTOSERVER",  # literal template variable (no TLD)
        "5.12.01.701",  # numeric, no TLD (version token)
        "foo",  # single label (no TLD)
    ],
)
def test_structurally_invalid_hosts_dropped(host: str) -> None:
    assert clean_host(host) is None


@pytest.mark.parametrize("host", ["command.com", "myserver.com", "example.com"])
def test_well_formed_placeholder_hosts_now_kept(host: str) -> None:
    """No more curated placeholder-domain deny-list — a well-formed domain is kept and the analyst
    judges it (origin=placeholder). Deciding these is AI work, not a hardcoded list."""
    assert clean_host(host) == host


def test_bind_all_and_broadcast_ips_dropped() -> None:
    """0.0.0.0/8 (incl. the bind-all 0.0.0.0:80 a raw scan mistook for an endpoint) and the
    broadcast address are never routable artwork servers (run: web_flash_work mined 0.0.0.0:80)."""
    assert clean_url("http://0.0.0.0:80") is None
    assert clean_url("http://0.12.3.4/") is None  # first octet 0
    assert clean_url("http://255.255.255.255/") is None


def test_trailing_junk_stripped_no_near_dupe() -> None:
    """A raw-string scan glues trailing code punctuation on, producing a near-dupe endpoint
    (…6379804837\\ alongside the clean one). Strip it so both fold to one."""
    assert (
        clean_url("http://www.x.org/a/article.6379804837\\")
        == "http://www.x.org/a/article.6379804837"
    )
    assert clean_url("http://real.example/p)") == "http://real.example/p"


def test_ip_with_explicit_port_kept_over_version_guard() -> None:
    """A dotted-quad with an explicit :port is a SERVER, not a version token — keep it (run:
    194.81.91.114:1626 was wrongly dropped as version-like)."""
    assert clean_url("http://194.81.91.114:1626") == "http://194.81.91.114:1626"
    # …but a bare dotted-quad with no port + version shape stays rejected
    assert clean_url("http://5.12.01.701/") is None


def test_bracketed_garbage_never_raises() -> None:
    """A raw scan glues code syntax into a URL-shaped token; stdlib urlsplit raises
    ValueError("Invalid IPv6 URL") on a bracket in the authority, which crashed the whole
    build-graph phase (run: a Director+Flash net-art work, "build-graph: FAILED (Invalid IPv6 URL)").
    Unparseable -> not a plausible endpoint -> None, never an exception."""
    from autopsy.domain.url_hygiene import safe_urlsplit

    assert clean_url("http://good[13]host/x") is None
    assert clean_url("http://[not-an-ipv6/index.html") is None
    assert safe_urlsplit("//goodUrls[13]") is None
    # a REAL bracketed IPv6 literal still parses
    assert safe_urlsplit("http://[::1]:8080/x") is not None
