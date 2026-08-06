"""The single URL / host / IP authority for the code-semantics layer — NATIVE, zero regex.

Every URL/host/IP question the causal pass (and its seam validation) asks is answered here by
ESTABLISHED, structural parsers instead of a hand-rolled regex + hand-maintained TLD/IP tables:

  * :mod:`urllib.parse` — scheme / netloc / host / port (``urlsplit().hostname``);
  * :mod:`ipaddress`    — every special-use range (``is_private``/``is_loopback``/``is_link_local``/
    ``is_reserved``/…), not four hand-picked prefixes;
  * :mod:`tldextract`   — the real public-suffix list, replacing a hand-maintained TLD frozenset;
  * :mod:`pathlib`      — file-suffix classification for a bundle file-reference seam.

There is DELIBERATELY no regular expression in this module: a URL is a URL in every language, so a
structural parser is both complete and more correct than an enumerated pattern (it gets userinfo,
ports, IPv6, and the full public-suffix list for free). The causal pass in
:mod:`autopsy.readers.codesem.analyzers` calls into here; the ``domain/`` twin
(:mod:`autopsy.domain.url_hygiene`) keeps its OWN native copy of the same logic to stay
framework-free (charter: ``domain/`` imports nothing from ``reason/``).
"""

from __future__ import annotations

import ipaddress
from pathlib import PurePosixPath
from urllib.parse import urlsplit

import tldextract

#: Schemes we treat as a real network URL when locating one inside a larger blob (a PHP concat
#: expression, a shell command). ``mailto:``/``javascript:``/``file:`` are not network reaches.
_URL_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "rtsp", "rtmp", "mms", "ws", "wss"})

#: Bundle file-reference extensions a scheme-less seam may carry (``index.html``, ``movie.swf``,
#: ``handler.php``) — the crossing is a reference to a bundle member, not a network URL. ``php`` also
#: covers ``php3``/``php4``/… (a single trailing digit) — handled in :func:`looks_like_ref`.
_REF_EXTS = frozenset(
    {
        "html",
        "htm",
        "php",
        "phtml",
        "cgi",
        "pl",
        "pm",
        "jsp",
        "asp",
        "aspx",
        "swf",
        "dcr",
        "dir",
        "dxr",
        "pwc",
        "js",
        "xml",
        "txt",
    }
)

#: A public-suffix extractor pinned to the BUNDLED snapshot (``suffix_list_urls=()``) — never touches
#: the network, so extraction is deterministic offline and in CI.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def host_of(url: str) -> str:
    """The host of a well-formed URL (``urlsplit().hostname``), lowercased, port/userinfo stripped.

    ``""`` when there is no parseable host (a bare scheme, a comparison literal). NEVER a regex —
    ``urlsplit`` owns the scheme/netloc/host/port split, including userinfo (``user@host``) and IPv6
    brackets that a ``https?://([host])`` regex gets wrong."""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def url_in(text: str) -> str:
    """The first network-URL substring inside an arbitrary blob (a shell command / a PHP concat).

    Locates ``<scheme>://`` structurally (walk back over the scheme's own characters), then slices to
    the first whitespace. ``""`` when the blob holds no known-scheme URL. Native — no ``https?://\\S+``.
    """
    i = text.find("://")
    while i != -1:
        j = i
        while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "+-."):
            j -= 1
        if text[j:i].lower() in _URL_SCHEMES:
            k = i + 3
            while k < len(text) and not text[k].isspace():
                k += 1
            return text[j:k]
        i = text.find("://", i + 3)
    return ""


def host_in(text: str) -> str:
    """The host of the first known-scheme URL inside an arbitrary blob (concat expr / command line).

    ``urlsplit`` stops the host at the first ``/``/``?``/``#``, so a trailing PHP concatenation
    (``'http://h/x?ip=' . $_SERVER[…]``) or shell redirection after the URL never leaks into the host.
    ``""`` when no known-scheme URL is present."""
    i = text.find("://")
    while i != -1:
        j = i
        while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "+-."):
            j -= 1
        if text[j:i].lower() in _URL_SCHEMES:
            h = host_of(text[j:])
            if h:
                return h
        i = text.find("://", i + 3)
    return ""


def is_ip(host: str) -> bool:
    """True if ``host`` is a literal IP address (v4 or v6) — :mod:`ipaddress`, no ``[\\d.]+`` regex."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def classify_ip(host: str) -> str:
    """Classify an IP host by :mod:`ipaddress` special-use ranges — every range, not four hand-picked.

    Returns ``loopback`` / ``private`` (incl. link-local) / ``reserved`` (unspecified, multicast,
    broadcast, reserved) / ``routable`` for a real IP, or ``""`` when ``host`` is not an IP at all."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return "reserved"
    return "routable"


def registrable_domain(host: str) -> str:
    """The registrable (public-suffix + 1) domain of ``host`` via the PSL, ``""`` if none.

    ``www.deadgame.net`` → ``deadgame.net``; a bare IP or a suffix-less token → ``""``. Built from the
    extractor's ``domain``/``suffix`` (avoids the deprecated ``registered_domain`` property)."""
    ext = _EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ""


def _is_dns_label(label: str) -> bool:
    """A single DNS label: 1..63 ASCII alnum/hyphen chars, not hyphen-anchored."""
    if not label or len(label) > 63:
        return False
    if label[0] == "-" or label[-1] == "-":
        return False
    return all((c.isascii() and c.isalnum()) or c == "-" for c in label)


def is_valid_host(host: str) -> bool:
    """A well-formed DNS host: a real public suffix + a registrable label + valid labels throughout.

    Uses the PSL (``tldextract``) for the suffix — no hand-maintained TLD frozenset — and a native
    label check (no regex). A bare IP is not a DNS host (``False``); use :func:`is_ip` for those."""
    h = host.strip(".").lower()
    if not h or is_ip(h):
        return False
    ext = _EXTRACT(h)
    if not ext.domain or not ext.suffix:
        return False
    return all(_is_dns_label(lbl) for lbl in h.split("."))


def looks_like_ref(value: str) -> bool:
    """True when a scheme-less seam is a bundle FILE reference (``index.html``/``movie.swf``/…).

    Structural via :class:`pathlib.PurePosixPath` (suffix classification) — no path regex. The
    reference must END with a known extension (optionally trailed by ``?…``/``#…``) and have at least
    one path character immediately before the extension dot."""
    head = value.strip()
    for sep in ("?", "#"):
        cut = head.find(sep)
        if cut != -1:
            head = head[:cut]
    suffix = PurePosixPath(head).suffix  # ".html" / ".php3" / "" (leading-dot names have none)
    if len(suffix) < 2:
        return False
    ext = suffix[1:].lower()
    is_php_n = ext.startswith("php") and len(ext) == 4 and ext[3].isdigit()
    if ext not in _REF_EXTS and not is_php_n:
        return False
    dot = len(head) - len(suffix)  # index of the extension's leading '.'
    if dot <= 0:
        return False
    prev = head[dot - 1]
    return prev.isalnum() or prev in "_./~%-"


__all__ = [
    "classify_ip",
    "host_in",
    "host_of",
    "is_ip",
    "is_valid_host",
    "looks_like_ref",
    "registrable_domain",
    "url_in",
]
