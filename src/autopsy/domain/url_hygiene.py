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

import functools
import ipaddress
import re
from collections.abc import Callable, Iterable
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
_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())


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


#: A bare host candidate for the string miners. Anchored on BOTH sides so it never takes a slice of a
#: longer token: no start right after ``@`` (``user@mail.example.com`` is a mail address, not an
#: endpoint the work reaches — the same reason ``mailto:`` is no endpoint scheme) or inside a label,
#: and no end before a further ``.label`` (``co`` of ``…co.jp`` is no TLD); a two-letter country
#: label after a listed TLD is part of the host (``example.co.jp``). :func:`clean_host` validates.
HOST_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|io|de|info|biz|tv|fm|co|me|app|xyz)(?:\.[a-z]{2})?"
    r"(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)

#: A bare dotted-quad candidate (optional ``:port`` / ``/path``) that is NOT a slice of a longer
#: digit-dot run: ``4.4.5.4.44`` in binary data must not yield ``4.4.5.4``. Shared by every miner.
BARE_IPV4_RE = re.compile(
    r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)(?!\w)(?::\d+)?(?:/[^\s\"'<>)\]]*)?"
)


def clean_bare_ip(token: str) -> str | None:
    """Validate a BARE (scheme-less) IPv4 endpoint candidate from :data:`BARE_IPV4_RE`.

    Digit-dot runs are everywhere in binary data and version strings, so a scheme-less quad needs
    CONTEXT to count: a valid ``:port``, or a private/special-use address (a LAN server). A routable
    quad with only a path (``4.5.4.45/554/54``) has neither. A path made only of digits, dots and
    slashes is a continuation of the same run, never a resource. Returns the token or ``None``."""
    head, sep, path = token.partition("/")
    host, _, port = head.partition(":")
    ip = _ipv4(host)
    if ip is None or ip.packed[0] == 0 or ip == ipaddress.IPv4Address("255.255.255.255"):
        return None
    if sep and path and all(c.isdigit() or c in "./" for c in path):
        return None
    if port:
        return token if len(port) <= 5 and port.isdigit() and 0 < int(port) < 65536 else None
    return None if is_version_dotted(host) else token


def clean_host(raw: str, *, binary: bool = False) -> str | None:
    """Validate a BARE host (no scheme): real TLD, valid labels, not a template variable.

    Returns the lowercased host or ``None``. STRUCTURAL only: single-label / single-char registrable
    labels (``x.com``) and literal template tokens (``URLTOSERVER``) are dropped. A well-formed domain
    that is merely a documentation example (``command.com``, ``example.com``) is KEPT — the analyst
    judges whether it is a real endpoint (``origin=placeholder``), not this function. The TLD is
    validated against the public-suffix list (:mod:`tldextract`), not a hand-maintained frozenset.

    ``binary``: the candidate was mined from printable runs of BINARY data, where a case-insensitive
    regex hits byte noise. There a host must also look written: one letter case across the labels
    (lowercase, ALL-CAPS, or capitalised names before a lowercase TLD — ``reservados.Com``,
    ``wwwE.EAPW.DE``, ``2u.CO`` are not), a letter in the registrable label (``94.ME``), and a
    bare two-letter name needs a subdomain (``FM.FM`` is five bytes of noise; ``www.xy.com`` is
    kept). Text sources skip this: DNS is case-insensitive and short / all-digit names exist.
    """
    if not raw:
        return None
    if binary:
        tld = raw.strip().strip(".").rsplit(".", 1)[-1]
        if not (tld.islower() or tld.isupper()) or (
            tld.isupper() and any(c.islower() for c in raw)
        ):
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
    if binary and (
        not any(c.isalpha() for c in ext.domain) or (len(ext.domain) < 3 and not ext.subdomain)
    ):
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


#: The text right before an address that makes the runtime LOAD it by itself: an embedding/loading
#: attribute (``src=`` ``data=`` ``action=`` ``background=`` ``poster=`` ``codebase=`` ``archive=``;
#: whole attribute names, so ``data-src=`` is not one), CSS ``url(`` / ``@import``, a meta refresh /
#: VRML ``url``, or a script call that fetches or assigns a source. Structural (HTML/CSS/JS/VRML
#: syntax), never a host list.
_LOAD_CTX = re.compile(
    r"(?:(?<![\w-])(?:src|data|action|background|poster|codebase|archive|lowsrc|dynsrc)"
    r"\s*=\s*[\"']?|\burl\s*\(\s*[\"']?|@import\s+(?:url\(\s*)?[\"']?|\burl\s*=\s*[\"']?"
    r"|\burl\s+\[?\s*[\"']|\.open\s*\(\s*[\"']\w+[\"']\s*,\s*[\"']"
    r"|(?:\bfetch|\$\.(?:get|post|ajax|getJSON)|\bimportScripts"
    r"|\bloadMovie\w*|\bloadVariables\w*|\bgetNetText|\bpreloadNetThing|\bdownloadNetThing"
    r"|\.load|new\s+URL(?:Request|Loader)?)\s*\(\s*[\"']|\.src\s*=\s*[\"'])$",
    re.IGNORECASE,
)
#: ``value=`` loads only on a plugin ``<param>`` (``<param name="movie" value="…swf">``); on an
#: ``<input>`` it is displayed text.
_VALUE_CTX = re.compile(r"(?<![\w-])value\s*=\s*[\"']?$", re.IGNORECASE)
#: …and the text before an address the user OPENS by clicking or the page navigates to.
_OPEN_CTX = re.compile(
    r"(?:(?<![\w-])href\s*=\s*[\"']?|(?:\blocation(?:\.href)?\s*=|\blocation\.(?:assign|replace)"
    r"\s*\(|\bwindow\.open\s*\(|\bgetURL\s*\(|\bgotoNetPage\s*\(?|\bnavigateToURL\s*\()\s*[\"'])$",
    re.IGNORECASE,
)
#: Tags whose ``href`` the browser loads itself (a stylesheet, an icon, a base) — not a click.
_HREF_LOAD_TAGS = frozenset({"link", "base"})
_OPEN_TAG = re.compile(r"<\s*([a-z]+)[^<>]*$", re.IGNORECASE)
#: An HTML comment or a script/style block, whichever opens first: a commented-out ``<style>`` is
#: disabled as a whole; the ``<!--`` hide-from-old-browsers wrapper INSIDE a script is no comment.
_HTML_SPAN = re.compile(
    r"(<!--.*?(?:-->|$))|(<(script|style)\b[^>]*>)(.*?)(</\3\s*>|$)", re.IGNORECASE | re.DOTALL
)
_STRING = r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"
#: Script: a quoted string is kept (``"image/*"``, ``" // "`` are data), a ``/* */`` or ``//``
#: comment is blanked — never the ``//`` of an unquoted ``http://``.
_JS_TOKEN = re.compile(_STRING + r"|(/\*.*?(?:\*/|$)|(?<![:\\])//[^\n]*)", re.DOTALL)
#: Style: CSS has only ``/* */`` comments.
_CSS_TOKEN = re.compile(_STRING + r"|(/\*.*?(?:\*/|$))", re.DOTALL)


#: Markup, not a script that compares with ``<``: a tag, a comment or a doctype opener.
_MARKUP = re.compile(r"<(?:!--|!doctype\b|/?[a-z][a-z0-9]*[\s>/])", re.IGNORECASE)


def _blank(m: re.Match[str]) -> str:
    return " " * len(m.group(0))


def _blank_comments(code: str, token: re.Pattern[str]) -> str:
    return token.sub(lambda m: m.group(1) or " " * len(m.group(2)), code)


#: Source languages by comment syntax (the graph's source-member extensions): a string literal
#: is kept, a comment is blanked — so an address in a licence header or a commented-out line is no
#: literal of the code. ``#`` languages, ``--`` languages (Lua, Lingo), the C family (``//`` and
#: ``/* */``); PHP takes both ``//`` and ``#``.
_HASH_TOKEN = re.compile(_STRING + r"|(#[^\n]*)")
_DASH_TOKEN = re.compile(_STRING + r"|(--\[\[.*?(?:\]\]|$)|--[^\n]*)", re.DOTALL)
_PHP_TOKEN = re.compile(_STRING + r"|(/\*.*?(?:\*/|$)|(?<![:\\])//[^\n]*|#[^\n]*)", re.DOTALL)
_SOURCE_TOKENS: dict[str, re.Pattern[str]] = {
    **dict.fromkeys((".sh", ".bash", ".command", ".pl", ".cgi", ".py", ".rb", ".tcl"), _HASH_TOKEN),
    **dict.fromkeys((".lua", ".ls"), _DASH_TOKEN),
    **dict.fromkeys((".js", ".mjs", ".as", ".java", ".cs", ".c", ".cpp"), _JS_TOKEN),
    **dict.fromkeys((".php", ".php3", ".php4", ".php5", ".phtml", ".inc"), _PHP_TOKEN),
}
#: Source members that may be a page template (PHP): with markup in them they are read as a page.
_TEMPLATE_EXTS = frozenset({".php", ".php3", ".php4", ".php5", ".phtml", ".inc"})
#: Shell: a command word is code without quotes (``curl http://h/x``).
_SHELL_EXTS = frozenset({".sh", ".bash", ".command"})
#: The text before a literal that makes it a NAMESPACE / schema identifier, not an address the code
#: reaches: an ``xmlns=`` attribute (also inside a markup string), a JSON-LD ``@context`` /
#: ``@vocab``, a JSON Schema ``$schema`` / ``$id``, or a holder named for a namespace.
_NS_CTX = re.compile(
    r"(?:xmlns(?::[\w-]+)?\s*=\s*\\?|[\"'](?:@context|@vocab|\$schema|\$id)[\"']\s*:\s*"
    r"|\b\w*(?:namespace|xmlns|nsuri)\w*\s*[:=]\s*)[\"']$",
    re.IGNORECASE,
)


def _source_code(ext: str, blob: str) -> bool:
    """Whether ``blob`` (a member with extension ``ext``) is read as SOURCE CODE, not as a page."""
    return ext in _SOURCE_TOKENS and not (ext in _TEMPLATE_EXTS and _MARKUP.search(blob))


@functools.lru_cache(maxsize=8)  # one member's blob is asked about each of its addresses in turn
def _uncommented(blob: str, ext: str = "") -> tuple[str, str]:
    """``blob`` with its comments blanked out (same length, so offsets hold), and its lowercase
    twin. Source code (``ext``): the language's comments. A page: HTML comments, and script/style
    comments inside those blocks; quoted strings and prose are never touched. Any other tag-less
    text: ``/* */`` comments only — a stylesheet's ``url(//cdn…)`` is no comment."""
    if _source_code(ext, blob):
        clean = _blank_comments(blob, _SOURCE_TOKENS[ext])
        return clean, clean.lower()
    if not _MARKUP.search(blob):
        clean = _blank_comments(blob, _CSS_TOKEN)
        return clean, clean.lower()

    def span(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return _blank(m)
        token = _CSS_TOKEN if m.group(3).lower() == "style" else _JS_TOKEN
        return m.group(2) + _blank_comments(m.group(4), token) + m.group(5)

    clean = _HTML_SPAN.sub(span, blob)
    return clean, clean.lower()


#: A call that SHOWS or LOGS its argument (a console / debug / alert message): an address in it is
#: text for a person, never a request (``console.debug("… " + "https://h/devtools")``).
DISPLAY_SINK = re.compile(
    r"^(?:[\w$]+\.)*(?:debug|info|warn|warning|error|log|trace|print|println|printf|puts|echo"
    r"|alert|assert|invariant)$",
    re.IGNORECASE,
)
#: The call whose argument list is still open before a sighting (``console.error("x" + ``).
_OPEN_CALL = re.compile(r"([A-Za-z_$][\w$.]*)\s*\([^()]*$")


def _code_literal(blob: str, before: str, rest: str, end: int, ext: str) -> bool:
    """Whether this sighting of an address is a LITERAL VALUE of the code: the whole string literal
    is the address (``"http://h/x"``, ``'h.org'``), outside a comment and not a namespace
    identifier. Prose that only contains an address (``"see http://h for help"``), a dotted name
    that merely starts like a host (``"java.io.File"``, ``import java.io.*``) and a template value
    are no literal. A shell command word counts unquoted."""
    head = rest[:2]
    if head[:1].isalnum() or head[:1] in ("_", "-") or (head[:1] == "." and head[1:].isalnum()):
        return False  # the address only starts a longer dotted name
    opener, closer = before[-1:], blob[end : end + 1]
    if ext in _SHELL_EXTS and opener in ("", " ", "\t", "=") and closer in ("", " ", "\n", ";"):
        return True
    call = _OPEN_CALL.search(before)
    return (
        opener in ("'", '"', "`")
        and closer == opener
        and not _NS_CTX.search(before)
        and not (call and DISPLAY_SINK.match(call.group(1)))
    )


#: A plug-in's install source: ``pluginspage=`` (where the browser sends a visitor who lacks the
#: plug-in), a plug-in package (an ActiveX ``codebase=…cab#version=``, an .xpi),
#: or a literal handed to the browser's install API (Netscape SmartUpdate / XPInstall). The browser
#: or the visitor downloads the plug-in from it once; the work never fetches content from it.
_INSTALL_CTX = re.compile(
    r"(?:(?<![\w-])pluginspage\s*=\s*[\"']?|\b(?:StartSoftwareUpdate|InstallTrigger\.\w+)\s*\(\s*[\"'])$",
    re.IGNORECASE,
)
#: A browser plug-in package (an ActiveX .cab, a Netscape/Mozilla .xpi) wherever it is named, or
#: an ActiveX ``codebase=`` naming a version (``…#version=5,0``): what the browser installs.
_INSTALLER_URL = re.compile(r"\.(?:cab|xpi)(?![\w.-])", re.IGNORECASE)
_CODEBASE_CTX = re.compile(r"(?<![\w-])codebase\s*=\s*[\"']?$", re.IGNORECASE)
_INSTALL_API = r"(?:StartSoftwareUpdate|InstallTrigger\.\w+)\s*\([^)]*?\b{var}\b"
#: The rest of an address written at a sighting (up to a quote, bracket or space).
_URL_TAIL = re.compile(r"[^\s\"'`<>()]*")
_ASSIGNED_TO = re.compile(r"\b([A-Za-z_$][\w$]*)\s*=\s*[\"']$")


def _install_context(blob: str, before: str, address: str) -> bool:
    """Whether this sighting of ``address`` names where a plug-in is INSTALLED from."""
    if _INSTALL_CTX.search(before) or _INSTALLER_URL.search(address):
        return True
    if _CODEBASE_CTX.search(before) and "#version=" in address.lower():
        return True
    var = _ASSIGNED_TO.search(before)  # path = "http://…/players/"; …StartSoftwareUpdate(path…
    if var is None:
        return False
    return bool(re.search(_INSTALL_API.format(var=re.escape(var.group(1))), blob))


def reference_kind(blob: str, address: str, ext: str = "") -> str:
    """How the text around ``address`` uses it: ``load`` (the runtime fetches it by itself — an
    embedded resource, a stylesheet, a refresh, a script fetch), ``link`` (a hyperlink the user
    opens), ``code`` (a literal value of a SOURCE member's code — ``ext`` names the member's type —
    that no call around it classes; :func:`_code_literal`), ``install`` (where a plug-in is
    installed from — ``pluginspage=``, a plug-in package, the browser's install API: never content
    the work fetches) or ``""`` (it is only written there: prose, a comment, metadata, a
    namespace)."""
    best = ""
    start = 0
    code = _source_code(ext, blob)
    blob, low = _uncommented(blob, ext)
    for _ in range(50):  # bounded: a URL repeated across a page
        at = blob.find(address, start)
        if at < 0:
            break
        start = at + len(address)
        before = blob[max(0, at - 160) : at]
        tag = _OPEN_TAG.search(before)
        tag_name = tag.group(1).lower() if tag else ""
        # the whole address written here (this one may only start a longer one): an installer
        # package is judged by its full name
        tail = _URL_TAIL.match(blob, start)
        end = tail.end() if tail else start
        written = blob[at:end]
        if _install_context(blob, before, written):
            best = best or "install"
            continue
        if _LOAD_CTX.search(before) or (_VALUE_CTX.search(before) and tag_name == "param"):
            return "load"
        if _OPEN_CTX.search(before):
            if tag_name in _HREF_LOAD_TAGS:
                return "load"
            best = "link"
        elif code or (
            # a PHP block inside a page template is code too (ponytail: its comments stay)
            ext in _TEMPLATE_EXTS and low.rfind("<?", 0, at) > low.rfind("?>", 0, at)
        ):
            if REFERENCE_RANK[best] < REFERENCE_RANK["code"] and _code_literal(
                blob, before, written[len(address) :], end, ext
            ):
                best = "code"
        # a string literal in a page's inline <script> is the page's CODE holding the address (a
        # URL table the script navigates through) — the same as a literal in a .js member
        elif before[-1:] in ("'", '"') and low.rfind("<script", 0, at) > low.rfind(
            "</script", 0, at
        ):
            return "load"
    return best


def mechanism_opens(mechanism: str) -> bool:
    """Whether a code-semantics MECHANISM (the call/assignment/markup holding an address:
    ``window.open``, ``top.location.href =``, ``getURL``, a markup ``link``) hands the address to
    the user or browser to OPEN rather than fetching it — the vocabulary :func:`reference_kind`
    reads as ``link``, so a seam-causal finding and a text sighting are classed alike."""
    m = mechanism.strip()
    if m == "link":  # an <a>/<area href> (``readers.codesem`` markup mechanism)
        return True
    return bool(_OPEN_CTX.search(m + ('"' if m.endswith("=") else '("')))


#: load > link > code literal > install source > written-only, when one address is named in
#: several places. (Across MEMBERS a code literal still fetches beside another page's link — the
#: network-use classifier reads each member's own use.)
REFERENCE_RANK = {"": 0, "install": 1, "code": 2, "link": 3, "load": 4}


def member_file_ref(value: str, members: Iterable[str]) -> str:
    """The member of the copy a scheme-less ``value`` names, else ``""``.

    ``eatme.pl`` / ``cgi-bin/count.pl`` look DNS-shaped (``.pl`` is a ccTLD) but name a FILE of the
    copy when a member path equals or ends with them — a relative reference, never a host. A bare
    name a tool prefixed with a scheme (``http://eatme.pl``, no path) is the same reference; a URL
    with a path names a resource on that host and is not matched."""
    s = str(value or "").strip().lower().removeprefix("./")
    if "://" in s:
        s = s.split("://", 1)[1].rstrip("/")
        if "/" in s:
            return ""
    if not s:
        return ""
    for m in members:
        p = str(m).replace("\\", "/").strip("/")
        low = p.lower()
        if low == s or low.endswith("/" + s):
            return p
    return ""


def names_namespace(holder: str) -> bool:
    """True when a field / variable / property NAME says it holds an XML or JSON namespace URI
    (``JsonNamespaceUri``, ``DataContractXsdBaseNamespace``, ``strReservedXmlns``, ``XsdNs``,
    ``nsUri``): the URL it holds is an identifier compared against documents, never fetched. Only a
    HOLDER (``name =``, an assignment or declaration) counts; a call ``fetchNamespace(url)`` is a
    function that may well fetch."""
    if not str(holder or "").rstrip().endswith("="):
        return False
    name = str(holder).split("=", 1)[0].strip().rsplit(".", 1)[-1]
    low = name.lower()
    if "namespace" in low or "xmlns" in low:
        return True
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)
    return any(w.lower() in ("ns", "nsuri") for w in words)


#: Path segments of a documentation page (a manual, an API reference, a help page).
_DOC_SEGMENTS = frozenset({"doc", "docs", "documentation", "manual", "manuals", "help"})
#: The first host label of a documentation site (``docs.``, ``help.``, ``developer.``).
_DOC_HOST = re.compile(r"^(?:docs?|help|manuals?|developers?|learn)\.", re.IGNORECASE)


def is_doc_url(url: str) -> bool:
    """True for a documentation / help page: a path segment naming one (``…/manual/…``, ``…/docs/``,
    ``…/ScriptReference/…``), or a documentation host's page (``docs.<vendor>/…/`` or ``….html``).
    A library holds these as help links for an editor or an error message; nothing fetches them."""
    parts = safe_urlsplit(url if "://" in url else f"http://{url}")
    if parts is None:
        return False
    segs = [x.lower() for x in parts.path.split("/") if x]
    if any(x in _DOC_SEGMENTS or x.endswith("reference") for x in segs):
        return True
    last = parts.path.rsplit("/", 1)[-1].lower()
    return bool(_DOC_HOST.match(parts.hostname or "")) and (
        not last or last.endswith((".html", ".htm"))
    )


def names_doc(holder: str) -> bool:
    """True when a holder NAME says it keeps a documentation link (``kDocUrl``, ``HelpUrl``,
    ``ManualPage``) — a held value (``name =``), never a call."""
    if not str(holder or "").rstrip().endswith("="):
        return False
    name = str(holder).split("=", 1)[0].strip().rsplit(".", 1)[-1]
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)
    return any(w.lower() in ("doc", "docs", "documentation", "help", "manual") for w in words)


def own_site_url(member: str) -> str:
    """``http://<host>/<rest>`` for a member of a web-mirror copy (``www.site.org/cgi/x.pl``: a
    directory named like a real host), else ``""`` — where a relative script reference lives."""
    parts = str(member).replace("\\", "/").strip("/").split("/")
    for i, seg in enumerate(parts[:-1]):
        if clean_host(seg):
            return f"http://{seg.lower()}/" + "/".join(parts[i + 1 :])
    return ""


def is_local_address(host: str) -> bool:
    """The machine itself: ``localhost``, the unspecified bind address ``0.0.0.0`` / ``::``, a
    loopback address (``127.x``, ``::1``) — a local server or loopback channel, not the internet."""
    h = str(host or "").strip().strip("[]").lower()
    if h in ("localhost", "::", "::1") or h.endswith(".localhost"):
        return True
    ip = _ipv4(h)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def is_template_host(host: str) -> bool:
    """A host the code fills in at run time: a template placeholder (``$host``, ``%{host}``,
    ``%s``, ``{server}``) — no fixed address."""
    return any(c in str(host or "") for c in "$%{")


def is_pattern_host(host: str) -> bool:
    """A MATCH PATTERN, not an address: ``*``, ``*.example.com`` — the host part of an extension
    manifest's ``matches`` / permissions or a request filter (``http://*/*``). It selects the
    pages the browser loads anyway; nothing is fetched from it."""
    return "*" in str(host or "")


def is_endpoint_address(value: str, members: Iterable[str] = ()) -> bool:
    """True when ``value`` names a network address at all — a URL, a DNS-shaped host (with or
    without a path), an IPv4 address, ``localhost``, or a templated host of a constructed endpoint
    (``http://%s/x``). False for the words an analyst or a tool writes when there is NO endpoint
    (``none``, ``n/a``, ``-``, ``unknown``, empty): recording those as addresses drew a ``contacts``
    edge to "none" and told the reader an offline work pulls data from the internet.

    ``members``: the copy's member paths — a scheme-less value naming one of them is a file
    reference (:func:`member_file_ref`), not an address."""
    s = str(value or "").strip()
    if not s or member_file_ref(s, members):
        return False
    if clean_url(s) is not None:
        return True
    host = endpoint_host(s)
    if host == "localhost" or _ipv4(host) is not None:
        return True
    return any(c in host for c in "%{$*") or _is_dns_shaped(host)


#: Variable path parts an ENDPOINT TEMPLATE abstracts: a UUID, a hash/id-like hex token (≥8 chars, at
#: least one digit, a whole alphanumeric token), then any remaining digit run.
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX_TOKEN_RE = re.compile(r"(?<![0-9a-z])(?=[0-9a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])", re.I)
_DIGITS_RE = re.compile(r"\d+")
#: The port a scheme implies — an explicit port equal to it names the same service as none at all.
_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}


def endpoint_template(url: str) -> str:
    """The host + PATH TEMPLATE of an endpoint, for clustering a mined URL set by pattern
    (``http://h/map/12-40.html?x=3`` → ``h/map/{n}-{n}.html?x={v}``).

    Hundreds of URLs that differ only in ids/coordinates are ONE thing the work reaches, not hundreds
    of decisions. Structural only: the host stays literal (a different host is a different service),
    the fragment is dropped, query values (not keys) are abstracted. The SERVICE stays literal too:
    an explicit non-default port (``h:8080`` vs ``h:9000`` are separate listeners) and a non-web
    scheme (``ftp://h`` is not ``http://h``) are kept; http/https on their default ports share one
    template (the same site)."""
    host = endpoint_host(url)
    raw = str(url).strip()
    scheme = raw.split("://", 1)[0].lower() if "://" in raw else ""
    rest = raw.split("://", 1)[-1]
    parts = safe_urlsplit("//" + rest)
    port: int | None = None
    if parts is None:  # unparseable authority: everything after the first slash is the "path"
        path, query = (rest.split("/", 1)[1] if "/" in rest else ""), ""
    else:
        path, query = parts.path.lstrip("/"), parts.query
        try:
            port = parts.port
        except ValueError:  # a non-numeric/out-of-range port: no service identity to keep
            port = None
    if port is not None and port != _DEFAULT_PORTS.get(scheme or "http"):
        host = f"{host}:{port}"
    if scheme not in ("", "http", "https"):
        host = f"{scheme}://{host}"
    path = _DIGITS_RE.sub("{n}", _HEX_TOKEN_RE.sub("{hex}", _UUID_RE.sub("{uuid}", path)))
    keys = [kv.split("=", 1)[0] for kv in query.split("&") if kv]
    tpl = f"{host}/{path}" if path else host
    return tpl + ("?" + "&".join(f"{k}={{v}}" for k in keys) if keys else "")


def cluster_by_template[T](
    items: Iterable[T], url: Callable[[T], str]
) -> list[tuple[str, list[T]]]:
    """Group ``items`` by :func:`endpoint_template` of ``url(item)`` — most-populous first, then by
    template (deterministic). A singleton endpoint is a cluster of one; a repeated identical URL
    counts once (first item kept) — every DISTINCT URL lands in exactly one cluster."""
    groups: dict[str, list[T]] = {}
    seen: set[str] = set()
    for it in items:
        u = url(it)
        if u in seen:
            continue
        seen.add(u)
        groups.setdefault(endpoint_template(u), []).append(it)
    return sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))


def registered_domain(host: str) -> str:
    """The registrable domain of ``host`` (``a.b.example.org`` -> ``example.org``; itself if none)."""
    ext = _EXTRACT(host)
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host


def hosts_named_in(blobs: Iterable[bytes], hosts: Iterable[str]) -> set[str]:
    """The ``hosts`` (lowercase) written somewhere in ``blobs`` — whole host names, case-insensitive,
    as bytes or UTF-16LE (a Windows binary's wide strings); a subdomain counts for its domain
    (``www.x.org`` names ``x.org``). Stops reading once every host is found. The test a
    catalog/template address must pass before it is the WORK's endpoint."""
    want = {h.strip().lower() for h in hosts if h and h.strip()}
    narrow = rb"(?<![a-z0-9-])%s(?![a-z0-9-]|\.[a-z0-9])"
    wide = rb"(?<![a-z0-9-]\x00)%s(?![a-z0-9-]\x00|\.\x00[a-z0-9]\x00)"
    rx = {
        h: re.compile(
            narrow % re.escape(h.encode()) + rb"|" + wide % re.escape(h.encode("utf-16-le"))
        )
        for h in want
    }
    found: set[str] = set()
    for blob in blobs:
        if found == want:
            break
        low = blob.lower()
        found |= {h for h in want - found if rx[h].search(low)}
    return found


__all__ = [
    "BARE_IPV4_RE",
    "DISPLAY_SINK",
    "HOST_RE",
    "REFERENCE_RANK",
    "clean_bare_ip",
    "clean_host",
    "clean_url",
    "cluster_by_template",
    "endpoint_host",
    "endpoint_template",
    "hosts_named_in",
    "is_endpoint_address",
    "is_local_address",
    "is_pattern_host",
    "is_template_host",
    "is_version_dotted",
    "mechanism_opens",
    "member_file_ref",
    "names_namespace",
    "own_site_url",
    "reference_kind",
    "registered_domain",
]
