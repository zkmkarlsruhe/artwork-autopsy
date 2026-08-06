"""Shared URL / host extraction hygiene (FIX 3) — one validator for every string-mining tool.

``scan_strings`` (broad recon), ``deep_text`` (targeted deep-read) and ``graph._add_network_edges``
(the run-graph network nodes) all mine printable runs for endpoints. Raw regex hits over BINARY
strings are noisy: dotted-numeric VERSION tokens (``5.12.01.701``) look like an IP; a stray byte
glued to a URL (``Bhttp://…``) survives the scheme regex; literal template variables (``URLTOSERVER``,
``%1``) and binary garbage (``rbQHC://JsvQG\\hw|``) are not well-formed hosts.

Hygiene here is purely STRUCTURAL — "is this a well-formed URL/host at all". It does NOT judge whether
a well-formed domain is a documentation EXAMPLE (``example.com``, a help-doc ``www.…``) vs a real
endpoint: that is the analyst's judgment (``origin=placeholder``), not a hand-maintained deny-list
(set-fitting). Extraction surfaces every well-formed domain fairly; the LLM decides what it IS.

This module centralises the cleanup so the THREE call sites agree:

  * :func:`clean_url`   — strip a stray leading byte, validate the scheme + a plausible authority;
  * :func:`clean_host`  — validate a bare host (real TLD, valid labels, not a template variable);
  * :func:`is_version_dotted` — reject ``a.b.c.d``-style version tokens masquerading as an IP.

The URL/host/IP parsing is entirely NATIVE — :mod:`urllib.parse` (scheme/netloc/host/port),
:mod:`ipaddress` (every special-use range) and :mod:`tldextract` (the real public-suffix list). No
hand-rolled scheme/authority regex, no hand-maintained TLD frozenset, no hand-picked IP ranges. The
code-semantics layer has the same authority in :mod:`autopsy.readers.codesem.nethost`; this domain
copy is kept independent so ``domain/`` imports nothing from ``reason/`` (charter: framework-free).

PURE domain logic, no framework import (charter: ``domain/`` stays framework-free — ``tldextract`` is
an ordinary, non-seam library, allowed here alongside the stdlib).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import SplitResult, urlsplit

import tldextract

#: Schemes we accept as a real network endpoint. ``mailto:``/``file:``/``javascript:`` are not
#: dead-backend candidates; anything outside this set is binary garbage (``rbQHC://…``).
_ALLOWED_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "rtsp", "rtmp", "mms", "ws", "wss"})

#: Placeholder / templated / non-endpoint hosts to DROP even though they have a valid-looking TLD.
#: DELIBERATELY NO curated placeholder-domain list. Deciding a WELL-FORMED domain is a documentation
#: example (``example.com``, ``www.domainname.com``) vs a real endpoint is a JUDGMENT — the analyst's
#: job (origin=``placeholder``), not a hand-maintained deny-list (set-fitting). Hygiene here is purely
#: STRUCTURAL: is it a well-formed URL/host at all. The analyst judges what the extracted domains ARE.

#: Whole-token placeholders (templated endpoints) that should never be treated as a real URL/host.
_PLACEHOLDER_TOKENS = frozenset({"urltoserver", "yourserverhere", "servername", "hostname"})

#: A public-suffix extractor pinned to the BUNDLED snapshot (``suffix_list_urls=()``) so validation is
#: deterministic and never touches the network — replaces the old hand-maintained ``_VALID_TLDS``.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def _is_dns_label(label: str) -> bool:
    """A single DNS label: 1..63 ASCII alnum/hyphen chars, not hyphen-anchored (no regex)."""
    if not label or len(label) > 63:
        return False
    if label[0] == "-" or label[-1] == "-":
        return False
    return all((c.isascii() and c.isalnum()) or c == "-" for c in label)


def _ipv4(host: str) -> ipaddress.IPv4Address | None:
    """The host as an IPv4 address, or ``None`` if it is not a valid dotted-quad (:mod:`ipaddress`).

    Rejects out-of-range octets, leading-zero octets and 5+ groups exactly as IPv4 notation demands —
    no ``[\\d.]+`` fullmatch + hand octet guards."""
    try:
        return ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        return None


def _is_numeric_dotted(host: str) -> bool:
    """True for an all-digits-and-dots token (a dotted-numeric that is not a DNS host)."""
    return bool(host) and all(c.isdigit() or c == "." for c in host)


def is_version_dotted(token: str) -> bool:
    """True for a dotted-numeric VERSION token (``5.12.01.701``, ``4.12.1.170``) — NOT an endpoint.

    A real IP endpoint in this corpus carries a port or path (so it is never passed in bare here),
    or is a private/special-use dotted-quad (``192.168.x.x``). A *bare* dotted-numeric token is
    treated as a version when: it has 5+ groups; or an out-of-range octet (>255); or a leading-zero
    octet (``01``/``00`` — invalid in IPv4, common in version strings); or it is a valid quad but
    NOT in a plausible private/special IP range (so ``5.12.01.150`` / ``4.12.1.170`` are versions,
    while ``192.168.122.1`` / ``10.0.0.5`` are kept). The quad validity + special-range membership
    are decided by :mod:`ipaddress`, not hand-picked prefixes."""
    if "/" in token or ":" in token:
        return False
    parts = token.split(".")
    if len(parts) < 4 or not all(p.isdigit() for p in parts):
        return False
    ip = _ipv4(token)
    if ip is None:
        # 5+ groups, an out-of-range octet, or a leading-zero octet — not a dotted-quad → a version.
        return True
    # A valid quad is an ENDPOINT only if it is a plausible private/special-use host; a routable
    # public quad appearing BARE (no port/path) is a software version in this corpus, not a server.
    return not (ip.is_private or ip.is_loopback or ip.is_link_local)


def _strip_to_scheme(url: str) -> str | None:
    """Return ``url`` starting at a known scheme, cutting a stray leading byte glued before it.

    ``http://…`` → unchanged; ``Bhttp://…`` → ``http://…`` (cut at the leftmost known ``scheme://``);
    ``rbQHC://…`` / no scheme at all → ``None``. Native scan, no ``(scheme)://`` regex."""
    sep = url.find("://")
    if sep != -1 and url[:sep].lower() in _ALLOWED_SCHEMES:
        return url
    low = url.lower()
    best = -1
    for sch in _ALLOWED_SCHEMES:
        p = low.find(sch + "://")
        if p != -1 and (best == -1 or p < best):
            best = p
    return url[best:] if best != -1 else None


def safe_urlsplit(url: str) -> SplitResult | None:
    """``urlsplit`` that treats an unparseable string as ``None`` instead of raising.

    Raw-scan candidates routinely contain code syntax glued into what looks like a URL
    (``http://…[13]…``); stdlib ``urlsplit`` raises ``ValueError("Invalid IPv6 URL")`` on a
    bracket in the authority. Not a plausible endpoint -> ``None``, never an exception.
    """
    try:
        return urlsplit(url)
    except ValueError:
        return None


def clean_url(raw: str) -> str | None:
    """Sanitise a candidate URL: strip a stray leading byte, validate scheme + authority.

    Returns the cleaned URL, or ``None`` if it is not a plausible network endpoint (bad scheme,
    no real authority, or binary garbage). KEEPS real URLs verbatim (Macromedia Xtras, findsounds…).
    """
    if not raw or len(raw) > 2048:
        return None
    # Strip surrounding/trailing junk a raw-string scan glues on (a trailing ``\`` produced a
    # near-dupe endpoint ``…6379804837\`` alongside the clean one; quotes/brackets are code syntax).
    url = raw.strip().strip("\\\"'`)]}>,")
    # If the token does not START with a known scheme but CONTAINS one, a stray byte was glued on
    # (``Bhttp://`` -> ``http://``); cut to the known scheme. No known scheme at all -> rejected.
    cut = _strip_to_scheme(url)
    if cut is None:
        return None
    url = cut
    parts = safe_urlsplit(url)
    if parts is None or parts.scheme.lower() not in _ALLOWED_SCHEMES:
        return None
    try:
        host = parts.hostname
        has_port = parts.port is not None
    except ValueError:
        return None
    if not host:
        return None
    if _is_placeholder_label(
        host
    ):  # literal template-variable label (``servername.com``) — structural
        return None
    # Templated host (``%1``, ``URLTOSERVER``) -> not a concrete endpoint.
    if "%" in host or host in _PLACEHOLDER_TOKENS:
        return None
    # A dotted-numeric host is fine ONLY if it is a valid dotted-quad IP (not a version). An explicit
    # ``:port`` is a strong IP signal (a version token never carries one → 194.81.91.114:1626 is a
    # server, not ``1.9.4.81`` version noise), so skip the version guard when a port is present.
    ip = _ipv4(host)
    if ip is not None:
        if not has_port and is_version_dotted(host):
            return None
        # Not a routable DESTINATION: 0.0.0.0/8 (``this host``, incl. the bind-all 0.0.0.0:80 the scan
        # mistook for an endpoint) and 255.255.255.255 (broadcast) are never artwork servers.
        if ip.packed[0] == 0 or ip == ipaddress.IPv4Address("255.255.255.255"):
            return None
        return url
    if _is_numeric_dotted(host):
        # all-digits-and-dots but NOT a valid dotted-quad (``5.12.01.701``) → a version, not a host.
        return None
    # Otherwise require a DNS-SHAPED authority (a dot + valid labels + a non-numeric final label).
    # STRUCTURAL only (no public-suffix list): unlike :func:`clean_host`, a URL with a scheme already
    # signals intent, so a well-formed but non-PSL TLD (``real.example``) is kept for the analyst.
    if not _is_dns_shaped(host):
        return None
    return url


def _is_dns_shaped(host: str) -> bool:
    """A DNS-shaped authority: >= 2 valid labels, the final (TLD) label non-numeric and >= 2 chars.

    Mirrors the dropped ``_AUTHORITY_RE`` structurally (no regex, no TLD list) — the final label must
    start with a letter so ``5.12.01.701`` / ``foo.123`` never pass as a URL host."""
    labels = host.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if len(tld) < 2 or not (tld[0].isascii() and tld[0].isalpha()):
        return False
    return all(_is_dns_label(lbl) for lbl in labels)


def clean_host(raw: str) -> str | None:
    """Validate a BARE host (no scheme): real TLD, valid labels, not a template variable.

    Returns the lowercased host or ``None``. STRUCTURAL only: single-label / single-char registrable
    labels (``x.com``) and literal template tokens (``URLTOSERVER``) are dropped. A well-formed domain
    that is merely a documentation example (``command.com``, ``example.com``) is KEPT — the analyst
    judges whether it is a real endpoint (``origin=placeholder``), not this function. The TLD is
    validated against the public-suffix list (:mod:`tldextract`), not a hand-maintained frozenset.
    """
    if not raw:
        return None
    host = raw.strip().strip(".").lower()
    if not host or "%" in host or " " in host:
        return None
    if host in _PLACEHOLDER_TOKENS or _is_placeholder_label(host):
        return None
    labels = host.split(".")
    if len(labels) < 2:
        return None
    ext = _EXTRACT(host)
    if not ext.suffix or not ext.domain:
        return None
    # The registrable label must be a plausible name (>= 2 chars; ``x.com`` is a placeholder) and a
    # well-formed DNS label; every label must be DNS-shaped.
    if len(ext.domain) < 2 or not _is_dns_label(ext.domain):
        return None
    if not all(_is_dns_label(lbl) for lbl in labels):
        return None
    return host


def _is_placeholder_label(host: str) -> bool:
    """A host whose registrable label is an obvious template/placeholder word."""
    low = host.lower()
    labels = low.split(".")
    if not labels:
        return False
    # e.g. ``URLTOSERVER`` / ``servername.com`` / ``hostname.net``.
    return any(lbl in _PLACEHOLDER_TOKENS for lbl in labels)


def endpoint_host(url: str) -> str:
    """The bare host of an endpoint string, for GROUPING ('http://www.x.org/a?q' → 'www.x.org').

    Deliberately lossless/structural (no TLD validation, unlike :func:`clean_host`) — grouping must
    never drop an endpoint, only bucket it. Falls back to a truncated prefix for an unparseable
    string so every endpoint lands in exactly one bucket."""
    s = str(url).strip()
    s = s.split("://", 1)[-1]
    # Re-strip AFTER the path/query/port splits: a composite endpoint string such as
    # ``java.com / javadl.oracle.com`` splits to the segment ``java.com `` (trailing space), which
    # would otherwise bucket separately from a bare ``java.com`` — the same host in two buckets.
    host = s.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip().lower()
    return host or s[:40].strip().lower()


__all__ = ["clean_host", "clean_url", "endpoint_host", "is_version_dotted"]
