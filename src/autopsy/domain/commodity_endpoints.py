"""Deterministic recognition of COMMODITY infrastructure endpoints — universal runtime plumbing a
work touches incidentally, never the artwork's own backend.

Sits BETWEEN structural hygiene (:mod:`url_hygiene` — "is this a well-formed URL at all") and the
analyst's judgment ("is this well-formed URL the artwork's own or boilerplate"). It answers a THIRD,
narrower question the other two do not: "is this a *definitionally universal* infrastructure endpoint
that is the same for every unrelated work?" — an OS/player auto-update host, a PKI revocation URL, a
time server, an XML/RDF namespace identifier, a crash/telemetry ping.

WHY THIS IS NOT THE FORBIDDEN DENY-LIST. The charter (``url_hygiene`` header, ``autopsy-generic-not-
setfitting``) bans a hand-maintained list that fits ONE artwork's domains — deciding whether a given
well-formed domain is *this* work's backend is the analyst's call. Commodity infra is the opposite of
set-fitting: it is CORPUS-INDEPENDENT. ``crl.microsoft.com`` / ``www.w3.org/1999/02/22-rdf-syntax-ns``
mean exactly the same thing in every work; recognising them is the same move as the known-library-by-
prevalence detector (``autopsy-commodity-vs-authored``), not a per-work exception. Two guard rails keep
it honest:

  * **Structural conventions over vendor names** are the PRIMARY matcher; the explicit host sets are
    ANCHORS for cases with no clean structural tell (OS-update authorities). PKI is ``ocsp.``/``crl.``
    subdomains and ``.crl``/``.crt``/``/CPS`` paths; time is ``time``/``ntp`` numbered hosts; a namespace
    is a versioned-year path on ``w3.org`` or a dedicated namespace authority.
  * **DEMOTE, never DELETE.** :func:`classify` NEVER drops an endpoint. The pipeline still RECORDS every
    commodity endpoint (a conservator wants to know the piece phoned Windows Update); the classification
    only DISCOUNTS it from the cost/decision surfaces — the network-scope gate's threshold count — so a
    handful of update/namespace URLs cannot suppress characterisation of the one genuine backend.

Deliberately EXCLUDED (an analyst decides, not this module): general CDNs (Akamai/CloudFront/Fastly),
file/media/social platforms, library CDNs (jQuery/googleapis), web fonts, ad networks that also serve
creative, map tiles, geo-IP services — any host that can legitimately BE or HOST an artwork's content.

Returns a human-readable ``"category — note"`` string (mirrors the ``url_hints`` advisory format) so a
report and a researcher can always see WHY an endpoint was demoted, and audit it. PURE domain logic,
stdlib only (charter: ``domain/`` stays framework-free)."""

from __future__ import annotations

import re

from autopsy.domain.url_hygiene import safe_urlsplit

# --------------------------------------------------------------------------------------------------
# os-update — OS / runtime / player auto-update + component download. No clean structural tell (they
# are ordinary hostnames), so an explicit set of the universally-known ones. Sub-domain match, so
# ``download.windowsupdate.com`` ⊂ ``windowsupdate.com``. Corpus-independent: the runtime updating
# ITSELF, never any artwork's backend.
# --------------------------------------------------------------------------------------------------
_UPDATE_HOSTS: frozenset[str] = frozenset(
    {
        # Windows Update / Microsoft component download
        "windowsupdate.com",
        "windowsupdate.microsoft.com",
        "update.microsoft.com",
        "download.microsoft.com",
        "delivery.mp.microsoft.com",
        "activation.sls.microsoft.com",
        # Adobe / Macromedia (Flash, Shockwave, AIR, Reader)
        "fpdownload.macromedia.com",
        "fpdownload2.macromedia.com",
        "fpdownload.adobe.com",
        "download.macromedia.com",
        "piinstall.macromedia.com",
        "airdownload.adobe.com",
        "airinstall.adobe.com",
        "ardownload.adobe.com",
        "armmf.adobe.com",
        "swupmf.adobe.com",
        "swupdl.adobe.com",
        "get.adobe.com",
        "ccm.adobe.com",
        "activate.adobe.com",
        # Apple (QuickTime / macOS software update)
        "swscan.apple.com",
        "swquery.apple.com",
        "swdownload.apple.com",
        "swcdn.apple.com",
        "su.itunes.apple.com",
        "configuration.apple.com",
        # Sun / Oracle Java
        "javadl.sun.com",
        "javadl-esd.sun.com",
        "javadl.oracle.com",
        "javadl-esd-secure.oracle.com",
        "sdlc-esd.oracle.com",
        "sjremetrics.java.com",
        # Java consumer-acquisition portals — javasoft.com (Sun's defunct Java site) and java.com
        # (Oracle's "do I have Java / download Java" portal) only ever served the plugin/runtime, never
        # artwork content. Whole-host (unlike the mixed-use www.java.com/update path entry below, which
        # this supersedes for the bare portal).
        "javasoft.com",
        "java.com",
        # RealNetworks / RealPlayer
        "update.real.com",
        "cache-download.real.com",
        "messages.real.com",
        # Mozilla (Firefox / Netscape-era runtimes, plugins)
        "aus2.mozilla.org",
        "aus3.mozilla.org",
        "aus4.mozilla.org",
        "aus5.mozilla.org",
        "download.mozilla.org",
        "versioncheck.addons.mozilla.org",
        "versioncheck-bg.addons.mozilla.org",
        # Google Update (Omaha)
        "dl.google.com",
        "tools.google.com",
        "clients2.google.com",
        "update.googleapis.com",
        "redirector.gvt1.com",
        # StuffIt Expander — universal Mac-era decompression helper (Aladdin → Allume → Smith Micro).
        # A work shipping a .sit/.sitx references its download the same way every other Mac work does.
        "aladdinsys.com",
        "stuffit.com",
        "my.smithmicro.com",
    }
)

#: Mixed-use hosts where ONLY an update PATH is commodity (the host root is a portal that may carry
#: authored links). host -> path-prefixes.
_UPDATE_PATH_HOSTS: dict[str, tuple[str, ...]] = {
    "www.macromedia.com": ("/go/", "/shockwave/download", "/getflashplayer"),
    "macromedia.com": ("/go/",),
    # www.apple.com is a mixed-use root (real content), so ONLY the QuickTime plugin/download paths
    # are commodity — /quicktime covers the plugin product+download page a QT-dependent work links to.
    "www.apple.com": ("/qtactivex/", "/quicktime"),
}

# --------------------------------------------------------------------------------------------------
# telemetry / crash — analytics, crash-report, error-reporting, telemetry ping. Universal runtime
# chatter — the work "phones home" but not to any artwork backend. Sub-domain match.
# --------------------------------------------------------------------------------------------------
_TELEMETRY_HOSTS: frozenset[str] = frozenset(
    {
        # Google Analytics / Urchin (period-critical for net.art) — covers www./ssl. via suffix
        "google-analytics.com",
        "analytics.google.com",
        "googletagmanager.com",
        "urchin.com",
        "stats.g.doubleclick.net",
        # Third-party web-analytics beacons
        "scorecardresearch.com",
        "imrworldwide.com",
        "quantserve.com",
        "statcounter.com",
        "optimizely.com",
        "bat.bing.com",
        # Microsoft crash / error reporting / telemetry (WER, OCA, SQM, CEIP)
        "watson.microsoft.com",
        "oca.microsoft.com",
        "sqm.microsoft.com",
        "telemetry.microsoft.com",
        "data.microsoft.com",
        # Vendor crash / telemetry
        "crash-stats.mozilla.org",
        "crash-reports.mozilla.com",
        "crashlytics.com",
        "sentry.io",
        "metrics.apple.com",
        "metrics.adobe.com",
        "feedback.macromedia.com",
        "omtrdc.net",
        "2o7.net",
    }
)

# --------------------------------------------------------------------------------------------------
# namespace / spec — XML / RDF / XMP namespace + schema AUTHORITIES. A URL under one of these hosts is
# an IDENTIFIER (a namespace, a schema URI dropped in a document header), not a live network call.
# --------------------------------------------------------------------------------------------------
_NAMESPACE_HOSTS: frozenset[str] = frozenset(
    {
        "ns.adobe.com",
        "purl.org",
        "schemas.xmlsoap.org",
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "schemas.android.com",
        "xmlns.com",
        "iptc.org",
        "docs.oasis-open.org",
        "relaxng.org",
        "www.aiim.org",
        "www.color.org",
    }
)

#: Mixed-use hosts where ONLY a namespace/DTD/schema PATH is an identifier (the host also serves real
#: docs). host -> path-prefixes.
_NAMESPACE_PATH_HOSTS: dict[str, tuple[str, ...]] = {
    "java.sun.com": ("/dtd/", "/xml/", "/j2se/", "/jsp/", "/products/plugin/dtd"),
    "www.macromedia.com": ("/xml/dtds/",),
    "www.apple.com": ("/dtds/",),
}

#: PKI: an OCSP/CRL/AIA responder subdomain (``ocsp.``/``crl.``/``crt.``/``aia.`` with optional digits,
#: or an ``-ocsp.``/``-crl.`` infix). Two-label guard (``\.[^.]+\.``) so ``crl.com`` never matches.
_PKI_HOST_RE = re.compile(r"^(?:ocsp|crl|crt|aia)\d*\.[^.]+\.", re.IGNORECASE)
_PKI_INFIX = ("-ocsp.", "-crl.")
#: PKI: a certificate / CRL / policy PATH.
_PKI_PATH_SUFFIXES: tuple[str, ...] = (".crl", ".crt", ".cer", ".der", ".p7c", ".p7b")

#: Time-sync: a ``time``/``ntp``/``tick``/``tock`` (optionally numbered) host, two-label guard so
#: ``time.com`` (a magazine) never matches but ``time.windows.com`` / ``ntp1.example.org`` do.
_TIME_HOST_RE = re.compile(r"^(?:time|ntp|tick|tock)\d*\.[^.]+\.", re.IGNORECASE)


def _host_of(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    parts = safe_urlsplit(u if "://" in u else "//" + u)
    if parts is None:
        return ""
    return (parts.hostname or "").strip().lower()


def _host_in(host: str, authorities: frozenset[str]) -> bool:
    """True if ``host`` equals or is a sub-domain of any authority in the set."""
    return any(host == a or host.endswith("." + a) for a in authorities)


def _path_prefixed(host: str, path: str, mapping: dict[str, tuple[str, ...]]) -> bool:
    """True if ``host`` is a mixed-use key and ``path`` starts with one of its commodity prefixes."""
    prefixes = mapping.get(host)
    return prefixes is not None and any(path.lower().startswith(p.lower()) for p in prefixes)


def _is_w3_namespace(host: str, path: str) -> bool:
    """A ``w3.org`` URL is a namespace IDENTIFIER only for a versioned-year path (``/1999/…``,
    ``/2000/svg``, ``/2001/XMLSchema`` …) — that convention distinguishes the RDF/SVG/XSD namespace
    URIs (noise) from ``w3.org``'s real documentation/validator pages (which the analyst should see)."""
    if host not in ("www.w3.org", "w3.org"):
        return False
    segs = [s for s in path.split("/") if s]
    if segs and segs[0] == "XML":  # the reserved xml: namespace: /XML/1998/namespace
        return True
    return bool(segs) and segs[0].isdigit() and len(segs[0]) == 4


def classify(url: str) -> str | None:
    """Classify a URL as a universal COMMODITY infrastructure endpoint, or return ``None``.

    Returns a ``"category — note"`` string (why it was demoted) for a match; ``None`` when the URL is
    NOT definitionally-universal infra (so it stays a full artwork-candidate endpoint the analyst
    judges). NEVER raises — a URL it cannot parse is simply ``None`` (not commodity)."""
    host = _host_of(url)
    if not host:
        return None
    parts = safe_urlsplit(url if "://" in (url or "") else "//" + (url or ""))
    path = (parts.path if parts is not None else "") or ""
    low_path = path.lower()

    # PKI revocation / policy — structural (subdomain / infix / path convention), vendor-agnostic.
    if _PKI_HOST_RE.match(host) or any(ix in host for ix in _PKI_INFIX):
        return (
            "cert-revocation — PKI OCSP/CRL/AIA host (certificate validation, not an artwork call)"
        )
    if low_path.endswith(_PKI_PATH_SUFFIXES) or "/cps" in low_path:
        return "cert-revocation — PKI certificate/CRL/policy reference (not an artwork call)"

    # Time synchronisation — structural (numbered time/ntp host, or the canonical NTP pool).
    if _TIME_HOST_RE.match(host) or host == "pool.ntp.org" or host.endswith(".pool.ntp.org"):
        return "time-sync — NTP/time server (system clock, not an artwork call)"

    # XML/RDF namespace + spec identifiers (whole-host authorities, w3.org year paths, mixed-use paths).
    if (
        _host_in(host, _NAMESPACE_HOSTS)
        or _is_w3_namespace(host, path)
        or _path_prefixed(host, path, _NAMESPACE_PATH_HOSTS)
    ):
        return "namespace/spec — XML/RDF namespace or schema identifier (not a live call)"

    # OS / runtime / helper auto-update or acquisition.
    if _host_in(host, _UPDATE_HOSTS) or _path_prefixed(host, path, _UPDATE_PATH_HOSTS):
        return (
            "os-update — runtime/OS/helper auto-update or download host "
            "(the player or a helper acquiring itself, not an artwork call)"
        )

    # Telemetry / crash / analytics.
    if _host_in(host, _TELEMETRY_HOSTS):
        return "telemetry/crash — analytics or crash-report ping (not an artwork backend)"

    return None


def is_commodity(url: str) -> bool:
    """True if the URL is a universal commodity infrastructure endpoint (see :func:`classify`)."""
    return classify(url) is not None


__all__ = ["classify", "is_commodity"]
