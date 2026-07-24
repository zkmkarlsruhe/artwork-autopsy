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

PURE domain logic, no framework import (charter: ``domain/`` stays framework-free).
"""

from __future__ import annotations

import re

#: Schemes we accept as a real network endpoint. ``mailto:``/``file:``/``javascript:`` are not
#: dead-backend candidates; anything outside this set is binary garbage (``rbQHC://…``).
_ALLOWED_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "rtsp", "rtmp", "mms", "ws", "wss"})

#: Plausible TLDs for a BARE host (no scheme). Kept aligned with the host regexes in the tools.
_VALID_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "io",
        "de",
        "info",
        "biz",
        "tv",
        "fm",
        "co",
        "me",
        "app",
        "xyz",
        "uk",
        "us",
        "ca",
        "fr",
        "nl",
        "jp",
        "ru",
        "ch",
        "at",
        "eu",
        "dev",
        "ai",
        "tech",
        "online",
        "site",
    }
)

#: Placeholder / templated / non-endpoint hosts to DROP even though they have a valid-looking TLD.
#: DELIBERATELY NO curated placeholder-domain list. Deciding a WELL-FORMED domain is a documentation
#: example (``example.com``, ``www.domainname.com``) vs a real endpoint is a JUDGMENT — the analyst's
#: job (origin=``placeholder``), not a hand-maintained deny-list (set-fitting). Hygiene here is purely
#: STRUCTURAL: is it a well-formed URL/host at all. The analyst judges what the extracted domains ARE.

#: Whole-token placeholders (templated endpoints) that should never be treated as a real URL/host.
_PLACEHOLDER_TOKENS = frozenset({"urltoserver", "yourserverhere", "servername", "hostname"})

#: Locate a KNOWN scheme anywhere in the token so a stray leading byte glued to it can be cut:
#: ``Bhttp://…`` / ``Hhttp://…`` -> keep from ``http://`` onward. Schemes are bounded so we cut at
#: the LAST scheme start before ``://`` (``Bhttp`` -> ``http``), never mid-host.
_KNOWN_SCHEME_RE = re.compile(
    r"(?:" + "|".join(sorted(_ALLOWED_SCHEMES, key=len, reverse=True)) + r")://",
    re.IGNORECASE,
)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]*)://(.+)$", re.IGNORECASE)
#: A host label must look like a real DNS label (letters/digits/hyphen), and the authority must
#: contain at least one ``.`` and a non-numeric TLD (so ``5.12.01.701`` never passes as a URL host).
_AUTHORITY_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62}", re.IGNORECASE
)


#: Private / special-use IPv4 first-octet (or prefix) ranges — the realistic case for a BARE
#: hard-coded host (``192.168.x.x``, ``10.x``, loopback, link-local). A bare dotted-quad OUTSIDE
#: these ranges is almost always a software version (``5.12.01.701``), not an endpoint, in this
#: corpus — real public endpoints carry a scheme/path (caught as a URL), never appear bare.
def _is_plausible_bare_ip(octets: list[int]) -> bool:
    a, b = octets[0], octets[1]
    if a == 10 or a == 127:
        return True
    if a == 192 and b == 168:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    return a == 169 and b == 254


def is_version_dotted(token: str) -> bool:
    """True for a dotted-numeric VERSION token (``5.12.01.701``, ``4.12.1.170``) — NOT an endpoint.

    A real IP endpoint in this corpus carries a port or path (so it is never passed in bare here),
    or is a private/special-use dotted-quad (``192.168.x.x``). A *bare* dotted-numeric token is
    treated as a version when: it has 5+ groups; or an out-of-range octet (>255); or a leading-zero
    octet (``01``/``00`` — invalid in IPv4, common in version strings); or it is a valid quad but
    NOT in a plausible private/special IP range (so ``5.12.01.150`` / ``4.12.1.170`` are versions,
    while ``192.168.122.1`` / ``10.0.0.5`` are kept).
    """
    if "/" in token or ":" in token or "://" in token:
        return False
    parts = token.split(".")
    if len(parts) < 4:
        return False
    if not all(p.isdigit() for p in parts):
        return False
    if len(parts) > 4:
        return True
    octets = [int(p) for p in parts]
    if any(o > 255 for o in octets):
        return True
    # Leading-zero octet (``01``, ``00``) is illegal in IPv4 dotted-quad notation -> a version.
    if any(len(p) > 1 and p[0] == "0" for p in parts):
        return True
    # A valid quad that isn't a plausible private/special host is a version, not an endpoint.
    return not _is_plausible_bare_ip(octets)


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
    # (``Bhttp://`` -> ``http://``); cut to the known scheme. If it has no known scheme at all, or
    # an unknown scheme at the very start (``rbQHC://`` binary garbage), it is rejected below.
    m = _SCHEME_RE.match(url)
    if m is None or m.group(1).lower() not in _ALLOWED_SCHEMES:
        found = _KNOWN_SCHEME_RE.search(url)
        if found is None:
            return None
        url = url[found.start() :]
        m = _SCHEME_RE.match(url)
    if m is None:
        return None
    scheme = m.group(1).lower()
    if scheme not in _ALLOWED_SCHEMES:
        return None
    rest = m.group(2)
    # Authority = up to the first / ? # — must look like a real host[:port].
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    hostport = authority.split("@")[-1]
    host = hostport.split(":")[0]
    has_port = ":" in hostport and hostport.rsplit(":", 1)[-1].isdigit()
    if not host:
        return None
    if _is_placeholder_label(host):  # literal template-variable label (``servername.com``) — structural
        return None
    # Templated host (``%1``, ``URLTOSERVER``) -> not a concrete endpoint.
    if "%" in host or host.lower() in _PLACEHOLDER_TOKENS:
        return None
    # A pure dotted-numeric host is fine ONLY if it is a valid dotted-quad IP (not a version). An
    # explicit ``:port`` is a strong IP signal (a version token never carries one → 194.81.91.114:1626
    # is a server, not ``1.9.4.81`` version noise), so skip the version guard when a port is present.
    if re.fullmatch(r"[\d.]+", host):
        if not has_port and is_version_dotted(host):
            return None
        octs = host.split(".")
        # Guard every octet with isdigit() BEFORE int(): a host like ``1..2.3`` passes
        # the [\d.]+ match yet has an empty octet, and int("") would raise ValueError
        # (uncaught, aborting the whole graph build).
        if len(octs) != 4 or any(not o.isdigit() or int(o) > 255 for o in octs):
            return None
        # Not a routable DESTINATION: 0.0.0.0/8 (``this host``, incl. the bind-all 0.0.0.0:80 the
        # scan mistook for an endpoint) and 255.255.255.255 (broadcast) are never artwork servers.
        if int(octs[0]) == 0 or host == "255.255.255.255":
            return None
        return url
    # Otherwise require a DNS-shaped authority (a dot + a non-numeric TLD).
    if _AUTHORITY_RE.match(host) is None:
        return None
    return url


def clean_host(raw: str) -> str | None:
    """Validate a BARE host (no scheme): real TLD, valid labels, not a template variable.

    Returns the lowercased host or ``None``. STRUCTURAL only: single-label / single-char registrable
    labels (``x.com``) and literal template tokens (``URLTOSERVER``) are dropped. A well-formed domain
    that is merely a documentation example (``command.com``, ``example.com``) is KEPT — the analyst
    judges whether it is a real endpoint (``origin=placeholder``), not this function.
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
    tld = labels[-1]
    if tld not in _VALID_TLDS:
        return None
    sld = labels[-2]
    # The registrable label must be a plausible name (>= 2 chars; ``x.com`` is a placeholder).
    if len(sld) < 2:
        return None
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?", sld):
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
