"""Static tool: ``webext_behavior`` — PARSE-ONLY read of what a browser-EXTENSION work is allowed to
DO, straight from its MANIFEST.

Browser-extension net.art (ad-obfuscator WebExtensions, legacy Firefox XUL overlays) is a real
corpus category: the WORK is not a page you visit, it is a thing the browser installs that then reaches
into every page you visit. ``firefox_ext`` already handles the ``.xpi`` CONTAINER (era, permissions
count, NPAPI deps) and ``web_behavior`` already reads the extension's bundled SCRIPTS (their fetch/DOM
mechanics). This tool reads the MANIFEST itself — the extension-specific behaviour the scripts alone
don't reveal: what hosts it is PERMITTED to reach, which pages it INJECTS code into, whether it runs a
persistent BACKGROUND context, and whether it INTERCEPTS/BLOCKS network traffic (the defining move of an
ad-clicker / tracker-jammer).

It fires on a loose, already-unpacked manifest (``manifest.json`` / ``install.rdf``) — the members
``firefox_ext`` reads from inside the zip, but seen here on disk after unpack. The findings are
``behavior`` kinds that ``domain.behavior._lift_code_semantics`` turns into behavior-map nodes, plus a
``fetch-mechanism`` per concrete host so the network layer names the sites the extension can hit. A
``dom-injection`` finding carries the injected ``.js`` filename in ``detail['ref']`` so the behavior
LINKER welds manifest -> the content script that ``web_behavior`` analysed (one connected chain).

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): the manifest is read as DATA (stdlib ``json`` for
``manifest.json``, ``xml.etree`` for the RDF ``install.rdf``, no DTD/external-entity resolution). We
never load the extension or run a JS engine — a permission the manifest DECLARES is a static claim
about reach, not an observation of a call.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from xml.etree import ElementTree as ET

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "webext_behavior (manifest parse)"
_CAP = (
    4 * 1024 * 1024
)  # manifests are tiny; refuse to read a crafted multi-MiB "manifest" wholesale.
_MAX_FINDINGS = 120  # a manifest with hundreds of host_permissions must not flood the KB.

_EM_NS = "http://www.mozilla.org/2004/em-rdf#"
_RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"

#: API permissions that read/do something the conservator must know about (privacy + capability reach),
#: mapped to a terse gloss of what the extension can then do.
_CAPABILITY_PERMS: dict[str, str] = {
    "tabs": "read the URL/title of every open tab",
    "cookies": "read/write cookies",
    "history": "read the browsing history",
    "downloads": "trigger and inspect file downloads",
    "storage": "persist its own state across sessions",
    "nativeMessaging": "talk to a native host binary outside the browser (a hard extra dependency)",
    "bookmarks": "read/write bookmarks",
    "geolocation": "read the device location",
    "clipboardRead": "read the clipboard",
    "clipboardWrite": "write the clipboard",
    "management": "enumerate/disable other installed extensions",
    "proxy": "reroute all traffic through a proxy it controls",
}
#: Permissions that mean the extension INTERCEPTS/BLOCKS network traffic (the ad-obfuscator behaviour).
_INTERCEPT_PERMS: dict[str, str] = {
    "webRequest": "observes every network request the browser makes",
    "webRequestBlocking": "BLOCKS/rewrites network requests synchronously before they go out",
    "declarativeNetRequest": "blocks/redirects requests by a declared rule set (MV3 blocking)",
    "declarativeNetRequestWithHostAccess": "blocks/redirects requests with host access (MV3)",
    "declarativeNetRequestFeedback": "reads back which requests its block rules matched",
}
#: Match patterns that mean "every site" — broad reach with no single concrete host to name.
_ALL_SITES = frozenset({"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "<all>"})


def _member_host(pattern: str) -> str | None:
    """The concrete host in a match pattern / host permission (``https://tracker.net/*`` -> tracker.net),
    or ``None`` for an all-sites pattern or a wildcard-only host (nothing specific to name)."""
    if pattern in _ALL_SITES:
        return None
    # scheme://host/path — the host is between the '//' and the next '/'.
    m = re.match(r"^[a-z*]+://(?P<host>[^/]+)", pattern, re.I)
    host = (m.group("host") if m else pattern).strip()
    # A bare "*" (or empty) host is all-sites, not a nameable endpoint.
    return None if host in ("", "*") else host


def _as_list(v: object) -> list[object]:
    return list(v) if isinstance(v, list) else []


def _looks_like_manifest_json(raw: str) -> dict[str, object] | None:
    """Return the parsed object IFF it is an extension ``manifest.json`` (has one of the keys that only
    an extension manifest carries), else ``None`` — a plain config/data ``.json`` says nothing here."""
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    if not any(
        k in obj for k in ("manifest_version", "content_scripts", "background", "browser_action")
    ):
        return None
    return obj


# ---------------------------------------------------------------------------
# manifest.json — WebExtensions.
# ---------------------------------------------------------------------------


def _webext_findings(member: str, target: str, obj: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    mv = obj.get("manifest_version")
    ev_base = f"manifest.json (manifest_version={mv})"

    def _behavior(
        kind: str, summary: str, detail: dict[str, object], *, conf: Confidence = Confidence.HIGH
    ) -> Finding:
        return Finding(
            kind="behavior",
            layer=Layer.GUEST,
            target_path=member,
            confidence=conf,
            source_tool=_SRC,
            evidence=ev_base,
            summary=summary,
            detail={"behavior_kind": kind, **detail},
        )

    # 1) Reach — host_permissions (MV3) + host-pattern entries in `permissions` (MV2 mixes them in).
    host_patterns: list[str] = [str(p) for p in _as_list(obj.get("host_permissions"))]
    api_perms: list[str] = []
    for p in _as_list(obj.get("permissions")):
        s = str(p)
        # A permission is a host match pattern if it contains "://" or is an all-sites token.
        if "://" in s or s in _ALL_SITES:
            host_patterns.append(s)
        else:
            api_perms.append(s)
    # optional_permissions / optional_host_permissions are reach the work can request later — note them.
    host_patterns += [str(p) for p in _as_list(obj.get("optional_host_permissions"))]
    for p in _as_list(obj.get("optional_permissions")):
        s = str(p)
        (host_patterns if ("://" in s or s in _ALL_SITES) else api_perms).append(s)

    if host_patterns:
        all_sites = any(p in _ALL_SITES for p in host_patterns)
        hosts = sorted({h for p in host_patterns if (h := _member_host(p))})
        scope = "ALL sites (<all_urls>/*://*/*)" if all_sites else "specific hosts"
        shown = ", ".join(hosts[:8]) if hosts else "; ".join(sorted(set(host_patterns))[:8])
        findings.append(
            _behavior(
                "net-reach",
                f"Permitted to reach {scope}" + (f": {shown}" if shown else ""),
                {
                    "scope": "all-sites" if all_sites else "specific",
                    "hosts": hosts,
                    "patterns": sorted(set(host_patterns))[:64],
                },
            )
        )
        # Each CONCRETE host becomes a fetch-mechanism endpoint the understand doc + rvmc can target.
        for host in hosts:
            findings.append(
                Finding(
                    kind="fetch-mechanism",
                    layer=Layer.NETWORK,
                    target_path=member,
                    confidence=Confidence.HIGH,
                    source_tool=_SRC,
                    evidence=f"host permission for {host} in {ev_base}",
                    summary=f"Permitted to reach {host} (host permission).",
                    detail={
                        "host": host,
                        "mechanism": "host_permission",
                        "tool": "webext_behavior",
                    },
                )
            )

    # 2) Injection — content_scripts[].matches + js: which pages, which scripts. One finding per injected
    #    script so its filename in detail['ref'] lets the linker weld manifest -> that content script.
    for cs in _as_list(obj.get("content_scripts")):
        if not isinstance(cs, dict):
            continue
        matches = [str(m) for m in _as_list(cs.get("matches"))]
        where = (
            "all pages"
            if any(m in _ALL_SITES for m in matches)
            else (", ".join(matches[:6]) if matches else "unspecified pages")
        )
        scripts = [str(j) for j in _as_list(cs.get("js"))]
        run_at = str(cs.get("run_at") or "document_idle")
        if not scripts:
            # A CSS-only content script still injects into pages — record it without a ref.
            css = [str(c) for c in _as_list(cs.get("css"))]
            if css:
                findings.append(
                    _behavior(
                        "dom-injection",
                        f"Injects stylesheet(s) {', '.join(css[:4])} into {where}",
                        {"matches": matches, "css": css, "run_at": run_at},
                        conf=Confidence.MEDIUM,
                    )
                )
            continue
        for js in scripts:
            findings.append(
                _behavior(
                    "dom-injection",
                    f"Injects {js} into {where} (run_at={run_at})",
                    {"ref": js, "matches": matches, "js": scripts, "run_at": run_at},
                )
            )

    # 3) Background — a persistent context that runs even with no page open (event page / service worker).
    bg = obj.get("background")
    if isinstance(bg, dict):
        worker = bg.get("service_worker")
        scripts = [str(s) for s in _as_list(bg.get("scripts"))]
        page = bg.get("page")
        persistent = bg.get("persistent")
        if worker:
            what, ref = f"a service worker ({worker})", str(worker)
        elif scripts:
            kind_lbl = "a persistent background page" if persistent else "an event page"
            what, ref = f"{kind_lbl} ({', '.join(scripts[:4])})", scripts[0]
        elif page:
            what, ref = f"a background page ({page})", str(page)
        else:
            what, ref = "a background context", ""
        findings.append(
            _behavior(
                "background",
                f"Runs {what} — logic that keeps working with no page focused (the extension's engine).",
                {"ref": ref} if ref else {},
            )
        )

    # 4) Interception — the ad-obfuscator move: watch/block/rewrite the browser's own traffic.
    intercept = [p for p in api_perms if p in _INTERCEPT_PERMS]
    if intercept:
        gloss = "; ".join(f"{p} — {_INTERCEPT_PERMS[p]}" for p in intercept)
        findings.append(
            _behavior(
                "net-intercept",
                f"Intercepts network traffic via {', '.join(intercept)}: {gloss}",
                {"apis": intercept},
            )
        )

    # 5) Capability permissions — what it can READ/DO on the machine (privacy-relevant reach).
    caps = [p for p in api_perms if p in _CAPABILITY_PERMS]
    if caps:
        gloss = "; ".join(f"{p} — {_CAPABILITY_PERMS[p]}" for p in caps)
        findings.append(
            _behavior(
                "capability",
                f"Can {'; '.join(_CAPABILITY_PERMS[p] for p in caps)}",
                {"permissions": caps, "gloss": gloss},
                conf=Confidence.MEDIUM,
            )
        )

    return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------------------
# install.rdf — legacy XUL/overlay extensions (Firefox <57).
# ---------------------------------------------------------------------------


def _direct_text(elem: ET.Element, local: str) -> str | None:
    tag = f"{{{_EM_NS}}}{local}"
    for c in elem:
        if c.tag == tag and c.text and c.text.strip():
            return c.text.strip()
    return None


def _looks_like_install_rdf(raw: str) -> ET.Element | None:
    """Return the parsed RDF root IFF it is a Mozilla install manifest (the em-rdf namespace or the
    ``urn:mozilla:install-manifest`` subject), else ``None`` — a plain ``.rdf`` is not ours."""
    if _EM_NS not in raw and "urn:mozilla:install-manifest" not in raw:
        return None
    try:
        return ET.fromstring(raw)  # local file, no DTD/external-entity resolution
    except ET.ParseError:
        return None


def _rdf_findings(member: str, root: ET.Element) -> list[Finding]:
    tag = f"{{{_RDF_NS}}}Description"
    desc: ET.Element | None = None
    for elem in root.iter(tag):
        about = elem.get("about") or elem.get(f"{{{_RDF_NS}}}about")
        if about == "urn:mozilla:install-manifest":
            desc = elem
            break
        if desc is None:
            desc = elem
    if desc is None:
        desc = root

    name = _direct_text(desc, "name")
    # em:targetApplication -> nested rdf:Description -> em:id/minVersion/maxVersion (the period Firefox).
    app_id = min_v = max_v = None
    for ta in (c for c in desc if c.tag == f"{{{_EM_NS}}}targetApplication"):
        nested = ta.find(f".//{{{_RDF_NS}}}Description")
        if nested is not None:
            app_id = _direct_text(nested, "id")
            min_v = _direct_text(nested, "minVersion")
            max_v = _direct_text(nested, "maxVersion")
            break

    pins = f"{min_v or '?'}-{max_v or '?'}"
    summary = "Legacy XUL/overlay extension (pre-Firefox-57): overlays the browser chrome itself"
    if min_v or max_v:
        summary += f", pinned to a period Firefox {pins}"
    return [
        Finding(
            kind="behavior",
            layer=Layer.GUEST,
            target_path=member,
            confidence=Confidence.HIGH,
            source_tool=_SRC,
            evidence="install.rdf em:name + em:targetApplication min/maxVersion",
            summary=summary + (f" — {name!r}" if name else "") + ".",
            detail={
                "behavior_kind": "legacy-overlay",
                "name": name,
                "target_app": app_id,
                "min_version": min_v,
                "max_version": max_v,
            },
        )
    ]


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="webext_behavior",
    phases=(1,),
    handles_ext=(".json", ".rdf"),
    description="Read a browser-extension manifest's declared behaviour — reach, injection, "
    "background, network interception.",
)
def webext_behavior(target: str, context: IntakeReport) -> list[Finding]:
    """Parse an extension manifest (``manifest.json`` / ``install.rdf``) into behaviour findings.

    Guarded: only fires when the file actually IS an extension manifest — a WebExtension
    ``manifest.json`` (carries ``manifest_version`` / ``content_scripts`` / ``background``) or a Mozilla
    ``install.rdf`` (em-rdf namespace). A plain config/data ``.json`` or unrelated ``.rdf`` yields [].
    """
    p = Path(target)
    member = target  # the member path: same-named manifests in two folders stay two facts
    try:
        raw = p.read_text("utf-8", "replace")[:_CAP]
    except OSError:
        return []

    if p.suffix.lower() == ".json":
        obj = _looks_like_manifest_json(raw)
        return _webext_findings(member, target, obj) if obj is not None else []
    # .rdf
    root = _looks_like_install_rdf(raw)
    return _rdf_findings(member, root) if root is not None else []
