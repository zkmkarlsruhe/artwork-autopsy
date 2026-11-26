"""Static tool: ``web_probe`` — net.art HTML/JS probe (runtime-catalog ``web_html`` / ``modern_web``).

Where ``deep_text`` (STRUCTURAL_LOOP.md step 3) is a GENERIC full-text URL/host/filename miner run
over any text/config member, this tool is the net.art-SPECIFIC layer over HTML/JS: it enumerates the
period-browser PLUGIN EMBEDS the catalog's ``web_html`` row calls out (``<applet>``/``<object>``/
``<embed>`` -> Flash/Java/Director/QuickTime/VRML), lightly fingerprints bundled JS LIBRARIES
(retire.js-style, filename/inline-marker based — not a CVE db), tags external endpoints with their
HTML context (which tag pulled them in), and flags a MODERN-web bundle (webpack/ES-modules/framework)
so the dispatcher routes it to ``modern_web`` (pinned-Chromium kiosk) instead of a period browser VM.

Parse-only: HTML/JS text is read and pattern-matched, never executed (parse-never-execute).
Phase 1 + 3 (same static rounds as ``unpack``/``java_fingerprint`` — no deep-read round needed;
the whole member is small enough to read directly, unlike the binary deep-read follow-up).
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.url_hygiene import clean_url, reference_kind
from autopsy.readers import net_probe
from autopsy.static.registry import register_tool

_SRC = "web_probe (python)"

#: Bound the read so a pathological/huge HTML/JS member can't blow memory (never raise).
_MAX_BYTES = 8 * 1024 * 1024

# ---------------------------------------------------------------------------
# 1) Embedded-plugin dependencies — the period-browser runtime surfaces (catalog ``web_html``
#    ``container.plugin_embeds``: applet/flash/director/quicktime/vrml).
# ---------------------------------------------------------------------------

#: Each row: (regex over the raw HTML, embedded_runtime id, human label).
#: Order matters only for readability; every row is tried independently (a page can embed several).
_PLUGIN_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    # Java applet: an <applet> that NAMES its code (code= / archive= / object=), or
    # <object type="application/x-java-applet">. A bare "<APPLET" — a string a parser script
    # matches, or prose about applets — is subject matter, not an applet the page runs.
    (
        re.compile(r"<applet\b[^<>]*?\b(?:code|archive|object)\s*=", re.IGNORECASE),
        "java",
        "<applet code=> tag",
    ),
    (
        re.compile(r'type\s*=\s*["\']application/x-java-applet', re.IGNORECASE),
        "java",
        'type="application/x-java-applet"',
    ),
    # Flash: <embed type="application/x-shockwave-flash">, futuresplash, bare .swf reference.
    (
        re.compile(r'type\s*=\s*["\']application/x-shockwave-flash', re.IGNORECASE),
        "flash",
        'type="application/x-shockwave-flash"',
    ),
    (
        re.compile(r'type\s*=\s*["\']application/futuresplash', re.IGNORECASE),
        "flash",
        'type="application/futuresplash"',
    ),
    (
        re.compile(r"clsid:d27cdb6e-ae6d-11cf-96b8-444553540000", re.IGNORECASE),
        "flash",
        "Flash ActiveX classid",
    ),
    (re.compile(r'src\s*=\s*["\'][^"\']+\.swf\b', re.IGNORECASE), "flash", ".swf reference"),
    # Director/Shockwave: <embed type="application/x-director">, .dcr/.dxr reference.
    (
        re.compile(r'type\s*=\s*["\']application/x-director', re.IGNORECASE),
        "director",
        'type="application/x-director"',
    ),
    (
        re.compile(r'src\s*=\s*["\'][^"\']+\.(?:dcr|dxr)\b', re.IGNORECASE),
        "director",
        ".dcr/.dxr reference",
    ),
    # QuickTime: <embed type="video/quicktime">, ActiveX classid, bare .mov reference.
    (
        re.compile(r'type\s*=\s*["\']video/quicktime', re.IGNORECASE),
        "quicktime",
        'type="video/quicktime"',
    ),
    (
        re.compile(r"clsid:02bf25d5-8c17-4b23-bc80-d3488abddc6b", re.IGNORECASE),
        "quicktime",
        "QuickTime ActiveX classid",
    ),
    (re.compile(r'src\s*=\s*["\'][^"\']+\.mov\b', re.IGNORECASE), "quicktime", ".mov reference"),
    # VRML: x-world/x-vrml MIME, .wrl/.wrz reference.
    (re.compile(r"x-world/x-vrml", re.IGNORECASE), "vrml", "x-world/x-vrml MIME"),
    (
        re.compile(r'(?:src|href)\s*=\s*["\'][^"\']+\.wr[lz]\b', re.IGNORECASE),
        "vrml",
        ".wrl/.wrz reference",
    ),
)


def _find_embedded_runtimes(text: str) -> dict[str, list[str]]:
    """Map ``embedded_runtime`` id -> the distinct evidence tags matched (for one Finding each)."""
    hits: dict[str, list[str]] = {}
    for pattern, runtime, tag in _PLUGIN_PATTERNS:
        if pattern.search(text) and tag not in hits.get(runtime, []):
            hits.setdefault(runtime, []).append(tag)
    return hits


# ---------------------------------------------------------------------------
# 2) JS library fingerprint — lightweight, filename/inline-marker based (NOT a CVE database).
# ---------------------------------------------------------------------------

#: (regex over <script src="...">/inline text, library label). ``{}`` in the label marks a
#: version-capturing group at position 1.
_JS_LIB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.IGNORECASE), "jquery {}"),
    (re.compile(r"jQuery\.fn\.jquery\s*=\s*[\"'](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE), "jquery {}"),
    (re.compile(r"\bjquery(?:\.min)?\.js\b", re.IGNORECASE), "jquery"),
    (
        re.compile(r"prototype(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.IGNORECASE),
        "prototype {}",
    ),
    (re.compile(r"mootools[-.]?(\d+\.\d+(?:\.\d+)?)?.*?\.js\b", re.IGNORECASE), "mootools {}"),
    (
        re.compile(r"swfobject(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.IGNORECASE),
        "swfobject {}",
    ),
    (re.compile(r"flash[_-]?detect(?:\.min)?\.js\b", re.IGNORECASE), "flash-detect"),
    (
        re.compile(r"processing(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.IGNORECASE),
        "processing.js {}",
    ),
    (re.compile(r"three(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.IGNORECASE), "three.js {}"),
    (re.compile(r"p5(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.IGNORECASE), "p5.js {}"),
    (re.compile(r"dojo(?:\.min)?\.js\b", re.IGNORECASE), "dojo"),
    (re.compile(r"scriptaculous\.js\b", re.IGNORECASE), "script.aculo.us"),
)


def _find_js_libs(text: str) -> list[str]:
    """Distinct detected library labels (version filled in where parseable, else the bare name)."""
    libs: list[str] = []
    for pattern, label_tpl in _JS_LIB_PATTERNS:
        m = pattern.search(text)
        if m is None:
            continue
        version = m.group(1) if m.groups() and m.group(1) else None
        label = label_tpl.format(version) if "{}" in label_tpl else label_tpl
        label = label.strip()
        if label not in libs:
            libs.append(label)
    return libs


# ---------------------------------------------------------------------------
# 3) External endpoints — URLs plus tag-context (<script src>/<link href>/<iframe src>/<img src>).
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)

#: (attribute regex, html-context label) — captures the URL in group 1.
_TAG_ATTR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'<script\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE), "script src"),
    (re.compile(r'<link\b[^>]*\bhref\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE), "link href"),
    (re.compile(r'<iframe\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE), "iframe src"),
    (re.compile(r'<img\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE), "img src"),
)


def _find_endpoints(text: str) -> list[tuple[str, str]]:
    """Distinct (url, html-context) pairs. Tag-attributed hits win their context; bare URLs get
    "bare url" so both deep_text-style scanning and net.art tag-context are represented.
    """
    seen: dict[str, str] = {}
    for pattern, context_label in _TAG_ATTR_PATTERNS:
        for raw in pattern.findall(text):
            cleaned = clean_url(raw)
            if cleaned is not None and cleaned not in seen:
                seen[cleaned] = context_label
    for raw in _URL_RE.findall(text):
        cleaned = clean_url(raw)
        if cleaned is not None and cleaned not in seen:
            seen[cleaned] = "bare url"
    return sorted(seen.items())


# ---------------------------------------------------------------------------
# 4) Modern-web signal — webpack/sourceMappingURL/dynamic import/ES-module/framework markers.
# ---------------------------------------------------------------------------

_MODERN_WEB_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bwebpack\b", re.IGNORECASE), "webpack"),
    (re.compile(r"//#\s*sourceMappingURL="), "sourceMappingURL"),
    (re.compile(r"\bimport\s*\("), "dynamic import()"),
    (re.compile(r'<script\b[^>]*\btype\s*=\s*["\']module["\']', re.IGNORECASE), 'type="module"'),
    (re.compile(r"\breact(?:-dom)?\b", re.IGNORECASE), "react"),
    (re.compile(r"\bvue(?:\.js)?\b", re.IGNORECASE), "vue"),
    (re.compile(r"\bangular\b", re.IGNORECASE), "angular"),
)


def _find_modern_web_markers(text: str) -> list[str]:
    return [label for pattern, label in _MODERN_WEB_MARKERS if pattern.search(text)]


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="web_probe",
    phases=(1, 3),
    handles_ext=(".html", ".htm", ".xhtml", ".js", ".mhtml"),
    handles_mime=("text/html", "application/xhtml+xml", "text/javascript"),
    description="net.art HTML/JS probe: embedded-plugin deps + JS lib fingerprint + applets/objects.",
)
def web_probe(target: str, context: IntakeReport) -> list[Finding]:
    """Probe an HTML/JS member for the net.art-specific layer over ``deep_text``'s generic URL mining.

    Never raises: an unreadable/binary/garbage file yields ``[]``. Returns:
      * one ``dependency`` Finding per distinct embedded plugin runtime (java/flash/director/
        quicktime/vrml), layer GUEST, confidence HIGH, ``detail.module_id="web_html"``;
      * one ``dependency`` Finding listing detected JS libraries, layer GUEST, confidence MEDIUM,
        ``detail.module_id="web_html"``;
      * one ``dead-link`` Finding per distinct external endpoint, layer NETWORK, tagged with the
        HTML context it was pulled from (``via="web_probe"``);
      * one ``note`` Finding when modern-web markers are present, ``detail.module_id="modern_web"``.
    """
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if not raw:
        return []
    text = raw.decode("utf-8", errors="replace")
    if not text.strip():
        return []

    name = path.name
    findings: list[Finding] = []

    # -- 1) embedded-plugin dependencies --
    for runtime, tags in _find_embedded_runtimes(text).items():
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: embeds a {runtime} runtime dependency",
                detail={
                    "from": name,
                    "embedded_runtime": runtime,
                    "evidence_tag": tags[0],
                    "evidence_tags": tags,
                    "module_id": "web_html",
                    "via": "web_probe-plugin-embed",
                },
                evidence=f"matched {tags[0]!r} in {name}",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # -- 2) JS library fingerprint --
    libs = _find_js_libs(text)
    if libs:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: {len(libs)} JS librar{'y' if len(libs) == 1 else 'ies'} detected "
                f"({', '.join(libs)})",
                detail={
                    "from": name,
                    "js_libraries": libs,
                    "module_id": "web_html",
                    "via": "web_probe-js-fingerprint",
                },
                evidence=f"filename/inline-marker fingerprint over {name}",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # -- 3) external endpoints --
    for url, html_context in _find_endpoints(text):
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"{name}: external endpoint ({html_context}): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive (pywb/wbc)",
                    "html_context": html_context,
                    "reference": reference_kind(text, url, Path(target).suffix.lower()),
                    "via": "web_probe",
                },
                evidence=f"{html_context} in {name}",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    # -- 4) modern-web signal --
    markers = _find_modern_web_markers(text)
    if markers:
        findings.append(
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{name}: modern-web signal ({', '.join(markers)}) — needs webcrack/de-webpack "
                "+ pinned Chromium kiosk, not a period browser",
                detail={
                    "from": name,
                    "module_id": "modern_web",
                    "markers": markers,
                    "via": "web_probe-modern-web",
                },
                evidence=f"modern-web markers in {name}: {', '.join(markers)}",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # -- 5) network-operation hunt (net_probe, runtime "javascript") --
    # Generic net-op primitives (XHR/fetch/WebSocket/sendBeacon/EventSource/WebRTC/jQuery/axios) with
    # the surrounding JS lifted per call site for the LLM. NO URL/host regex here — the LLM extracts
    # endpoints itself (incl. runtime-built ones). Never raises — degrades to nothing.
    # Gate on a JS-SPECIFIC primitive actually matching: on HTML, ``deep_text``/step-3 above already
    # mine every ``<a href>``/bare URL into dead-link findings, and net_probe's generic URL-scheme
    # fallback would re-fire on those — so require a real JS net op (XHR/fetch/WebSocket/…) before
    # emitting, else a plain link page would be mislabelled "network-active JavaScript".
    try:
        js_specific = any(p.search(text) for p in net_probe.NET_CALL_PATTERNS["javascript"])
        net_blocks = net_probe.find_net_call_blocks(text, "javascript") if js_specific else []
    except Exception:
        net_blocks = []
    if net_blocks:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.NETWORK,
                summary=(
                    f"{name}: network-active JavaScript — {len(net_blocks)} net-operation site(s) "
                    f"(endpoints need LLM interpretation)"
                ),
                detail={
                    "signal": "capability",
                    "identified": "JS net access (XHR/fetch/WebSocket/sendBeacon/WebRTC/jQuery/axios)",
                    "reaches_network": True,
                    "module_id": "web_html",
                    "net_call_blocks": net_blocks,
                    "needs_llm_opinion": True,
                    "via": "web_probe-net_probe",
                },
                evidence=f"net_probe hunt (javascript) over {name}",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    return findings
