"""The ``ContentScanDeepReader`` — a GENERIC, runtime-agnostic "what's inside" pass.

Every RE workflow starts the same way: pull the printable strings out of an unknown binary and read
what they tell you — URLs it talks to, the toolchain that built it, the libraries it links, the
files it references. That first pass is NOT runtime-specific, so it must NOT be gated behind having a
matching decompiler. This reader is the universal fallback in the deep-read router: any artifact
WITHOUT a specialized reader (Ghidra for PE/ELF, JADX for Java, ProjectorRays for Director, FFDec for
Flash) still gets inspected here instead of being dropped to a "needs tool X" flag note.

It answers "what is this and what does it do" as far as bytes allow, always:
  * strings         — printable ASCII + UTF-16LE + Mac-Roman runs (bounded);
  * endpoints       — http/https/ftp/rtmp URLs + bare hostnames → the NETWORK layer (dead-link);
  * toolchain       — a fingerprint table (Director/Shockwave/Flash/Java/.NET/VB/QuickTime/HyperCard,
                      networking stacks, installer toolkits) → the GUEST runtime + the decompiler to
                      reach for next (so the old flag-note guidance survives, now evidence-backed);
  * references      — file paths / asset names the binary embeds.

Pure Python, no side-car, ``available`` is always True (it degrades only in the sense that a file
with no printable content yields little). Never raises into the deterministic pipeline (charter
guard). Lives in ``reason/`` and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.media_payload import media_container_of
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.readers import net_probe

_SRC = "content-scan (generic strings/fingerprint)"

#: Map a detected runtime fingerprint id → the net_probe runtime family to hunt with. Anything not
#: listed (or no runtime detected at all) falls back to "native" (which, like every family, also runs
#: the generic URL-scheme fallback). Director → "lingo" (its net-op vocabulary).
_NET_RUNTIME_BY_HINT: dict[str, str] = {
    "director": "lingo",
    "flash": "flash",
    "java": "java",
    "dotnet": "dotnet",
    "unity": "dotnet",
    "native_pe": "native",
    "quicktime": "native",
    "hypercard": "native",
    "hyperstudio": "native",
}

#: Bounded whole-file read + string caps — an unknown blob can be large or hostile.
_MAX_READ = 32 * 1024 * 1024  # 32 MiB
_MIN_STR = 4
_MAX_STRINGS = 20000  # cap the number of extracted strings we hold/scan
_MAX_URLS = 200
_MAX_REFS = 100

_URL_RE = re.compile(rb"\b[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>)\]\x00]{3,300}", re.IGNORECASE)
#: Bare hostnames (no scheme). Matching these across a whole binary is NOISE-prone (random bytes
#: like "4.uk" match a naive pattern), so we require a real SLD: a label that STARTS WITH A LETTER
#: and is ≥3 chars before the TLD, and the whole host ≥7 chars. Runtime-computed endpoints (classic
#: net-art builds URLs in code) are captured by the networking-capability fingerprints instead.
_HOST_RE = re.compile(
    rb"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)*[a-z][a-z0-9\-]{2,61}"
    rb"\.(?:com|net|org|edu|gov|jp|de|uk|io|art|tv|info|nl)\b",
    re.IGNORECASE,
)
#: Referenced file/asset paths worth surfacing.
_REF_RE = re.compile(
    rb"\b[\w \-./:]{2,120}\.(?:swf|dcr|dir|dxr|cst|mov|mp3|aif|aiff|wav|jpg|jpeg|png|gif|bmp|pct|pict|txt|html?|xml|js|jar|class|dll|xtra)\b",
    re.IGNORECASE,
)


class _Fp:
    """One fingerprint rule: any of ``needles`` (lowercased substrings) → a verdict."""

    __slots__ = ("kind", "label", "needles", "net", "note", "runtime_id", "tool")

    def __init__(self, needles, *, runtime_id, label, kind, tool=None, note=None, net=False):
        self.needles = needles
        self.runtime_id = runtime_id
        self.label = label
        self.kind = kind  # "runtime" | "capability" | "packaging"
        self.tool = tool
        self.note = note
        self.net = net  # True = a NETWORK-reaching capability (opens sockets / fetches URLs)


#: Toolchain / runtime / capability fingerprints. Ordered; ALL matches are reported (a work can be
#: e.g. Director + networking). Needles are matched against the concatenated lowercased strings.
_FINGERPRINTS: tuple[_Fp, ...] = (
    _Fp(
        (
            "director 8",
            "director 7",
            "director 9",
            "director mx",
            "shockwave",
            "lingo",
            " xtra",
            "projectorrays",
        ),
        runtime_id="director",
        label="Macromedia Director / Shockwave",
        kind="runtime",
        tool="ProjectorRays (Lingo decompile) + director-files-extract",
    ),
    _Fp(
        ("shockwaveflash", "macromedia flash", "adobe flash", "actionscript"),
        runtime_id="flash",
        label="Adobe/Macromedia Flash",
        kind="runtime",
        tool="JPEXS FFDec (ActionScript + assets)",
    ),
    _Fp(
        ("java/lang", "jvm", "jni_", "sun/misc", "org.apache", "meta-inf/manifest"),
        runtime_id="java",
        label="Java (JVM)",
        kind="runtime",
        tool="JADX / CFR",
    ),
    _Fp(
        ("mscoree.dll", "system.windows", "system.drawing", ".net framework", "mscorlib"),
        runtime_id="dotnet",
        label=".NET Framework",
        kind="runtime",
        tool="ilspycmd (IL → C#)",
    ),
    _Fp(
        ("msvbvm", "vb5!", "vb6", "visual basic"),
        runtime_id="native_pe",
        label="Visual Basic runtime",
        kind="runtime",
        tool="P-code/VB decompiler (VB Decompiler)",
    ),
    _Fp(
        (
            "qtmlclient",
            "quicktime.qts",
            "\x00moov",
            "qtjava",
            "quicktime/",
            "quicktime/app",
            "com/apple/quicktime",
        ),
        runtime_id="quicktime",
        label="Apple QuickTime (incl. QuickTime-for-Java bridge)",
        kind="runtime",
        tool="MP4Box/GPAC + ffprobe (codec 4cc); QTJava needs native QuickTime 32-bit in the VM",
    ),
    # Finder type+creator run together in a FinderInfo / MacBinary header ("STAKWILD", "StakHSTU")
    # — case-folded here, so the two creators keep HyperCard and HyperStudio apart. A bare "wild"
    # matched any English text and claimed HyperStudio stacks for HyperCard.
    _Fp(
        ("hyperstudio", "stakhstu"),
        runtime_id="hyperstudio",
        label="HyperStudio stack",
        kind="runtime",
        tool="hyperstudio deep-reader (readers/hyperstudio.py)",
    ),
    _Fp(
        ("hypercard", "stakwild"),
        runtime_id="hypercard",
        label="HyperCard / HyperTalk",
        kind="runtime",
        tool="HyperCardPreview",
    ),
    _Fp(
        # NOT a bare "unity": it is a substring of "community"/"opportunity" in any binary's strings.
        ("unityengine", "unityplayer", "monobleedingedge", "il2cpp"),
        runtime_id="unity",
        label="Unity",
        kind="runtime",
        tool="AssetRipper / il2cpp dumper",
    ),
    # --- capabilities (not a runtime, but identity-defining behaviour) ---
    _Fp(
        (
            "opentransport",
            "otinet",
            "wsastartup",
            "gethostbyname",
            "inet_addr",
            "winsock",
            "ws2_32",
            "socket(",
            "connect(",
            "recvfrom",
        ),
        runtime_id=None,
        label="network I/O (BSD sockets / OpenTransport / WinSock)",
        net=True,
        kind="capability",
        note="the work opens network connections at runtime — expect live/dead endpoints (wbc-proxy)",
    ),
    _Fp(
        (
            "ineturl",
            "netlingo",
            "netfile",
            "geturl",
            "gotonetpage",
            "getnettext",
            "preloadnetthing",
        ),
        runtime_id=None,
        label="Director Net-Lingo (InetUrl/NetLingo/NetFile Xtras)",
        net=True,
        kind="capability",
        note="Lingo fetches URLs at runtime — endpoints are computed, likely dead → serve-from-archive",
    ),
    _Fp(
        ("wininet", "internetopen", "urldownloadtofile", "libcurl", "libwww"),
        runtime_id=None,
        label="HTTP client (WinINet / cURL / libwww)",
        net=True,
        kind="capability",
        note="downloads over HTTP at runtime — capture/replay the endpoints",
    ),
    _Fp(
        (
            "netscape/javascript",
            "jsobject",
            "java/applet/applet",
            "getappletcontext",
            "getdocumentbase",
            "getcodebase",
        ),
        runtime_id=None,
        label="Java applet + LiveConnect (browser↔JS bridge)",
        net=True,
        kind="capability",
        note="runs as a browser applet calling into page JS (mayscript/JSObject) — needs a period browser Java plug-in or CheerpJ; also check the host HTML for the <applet> tag",
    ),
    # --- packaging / provenance ---
    _Fp(
        ("installshield", "nullsoft", "wise installation", "inno setup"),
        runtime_id=None,
        label="installer toolkit",
        kind="packaging",
        note="this is an INSTALLER wrapper, not the artwork itself — unpack/run it to reach the payload",
    ),
)


def _iter_strings(data: bytes) -> list[str]:
    """Printable ASCII (≥ _MIN_STR) + UTF-16LE runs from ``data`` (bounded count)."""
    out: list[str] = []
    # ASCII / Mac-Roman printable runs.
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % _MIN_STR, data):
        out.append(m.group().decode("latin-1", "replace"))
        if len(out) >= _MAX_STRINGS:
            return out
    # UTF-16LE runs (common in Windows binaries) — cheap heuristic: printable-ascii, NUL-interleaved.
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % _MIN_STR, data):
        out.append(m.group().decode("utf-16-le", "replace"))
        if len(out) >= _MAX_STRINGS:
            break
    return out


def _dedup_cap(items, cap):
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
            if len(out) >= cap:
                break
    return out


class ContentScanDeepReader:
    """Generic strings/fingerprint deep-read for ANY binary/unknown artifact (the universal fallback)."""

    @property
    def available(self) -> bool:
        return True  # pure python, no side-car

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` — pure-Python, always available (the router's per-runtime map)."""
        return True, "pure-python content scan (no side-car)"

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        name = Path(target).name
        try:
            with open(target, "rb") as fh:
                data = fh.read(_MAX_READ)
        except OSError as exc:
            return [_note(target, f"content-scan could not read {name}: {exc}")]
        if not data:
            return []
        # A media container's payload is compressed samples: chance bytes spell hostnames and
        # filenames there. Its references come from its structural fields (qt_behavior, the
        # metadata tools), never from a strings pass over the payload.
        media = media_container_of(target, analysis=STATIC_ANALYSIS)
        if media:
            return [
                _note(
                    target,
                    f"content-scan skipped {name}: {media} media payload is not "
                    "string-scanned (structural refs come from the media/metadata tools)",
                )
            ]
        try:
            return _scan(target, name, data)
        except Exception as exc:  # charter guard — a scan must never crash the pipeline
            return [_note(target, f"content-scan failed on {name}: {exc}")]


def _scan(target: str, name: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    strings = _iter_strings(data)
    hay = "\n".join(strings).lower()

    # 1) Endpoints — URLs (with scheme) then bare hostnames. → NETWORK layer.
    urls = _dedup_cap(
        (m.group().decode("latin-1", "replace") for m in _URL_RE.finditer(data)), _MAX_URLS
    )
    hosts = _dedup_cap(
        (m.group().decode("latin-1", "replace") for m in _HOST_RE.finditer(data)), _MAX_URLS
    )
    # a hostname already inside a captured URL is not a separate endpoint
    hosts = [h for h in hosts if not any(h in u for u in urls)]
    for ep in urls + hosts:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (content-scan): {ep}",
                detail={
                    "url": ep,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive (wbc)",
                    "via": "strings",
                },
                evidence="printable-string URL/hostname scan of the binary",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 2) Toolchain / runtime / capability fingerprints.
    runtime_hint: str | None = None  # first detected runtime id → picks the net_probe family below
    for fp in _FINGERPRINTS:
        matched = [n for n in fp.needles if n in hay]
        if not matched:
            continue
        if fp.kind == "runtime" and fp.runtime_id and runtime_hint is None:
            runtime_hint = fp.runtime_id
        # CAPABILITY fingerprints are behavioural INFERENCES from often-generic tokens (getURL,
        # socket(, winsock), so a single lone hit is brittle — a coincidental 'getnettext' in a Java
        # applet false-fired "Director Net-Lingo"; a legacy 'WinSock Lib' resource string in a Mac
        # PPC binary false-fired "network I/O". Require CORROBORATION (≥2 distinct needles) for a
        # capability. Runtime/packaging fingerprints use specific tokens, so a single hit stands.
        if fp.kind == "capability" and len(matched) < 2:
            continue
        detail: dict[str, object] = {
            "identified": fp.label,
            "via": "content-scan fingerprint",
            "signal": fp.kind,
            "matched_signals": matched[:6],
        }
        if fp.runtime_id:
            detail["module_id"] = fp.runtime_id
        if fp.tool:
            detail["deep_reader"] = fp.tool
        if fp.note:
            detail["note"] = fp.note
        if fp.net:
            detail["reaches_network"] = True
        findings.append(
            Finding(
                kind="runtime" if fp.kind == "runtime" else "dependency",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: {fp.label}"
                    + (f" — for full decompile use {fp.tool}" if fp.tool else "")
                    + (f" — {fp.note}" if fp.note else "")
                ),
                detail=detail,
                evidence="content-scan matched toolchain/runtime signature strings",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 3) Referenced files / assets the binary embeds.
    refs = _dedup_cap(
        (m.group().decode("latin-1", "replace").strip() for m in _REF_RE.finditer(data)), _MAX_REFS
    )
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(refs)} asset/file name(s) (content-scan)",
                detail={"from": name, "references": refs, "via": "strings"},
                evidence="printable-string filename scan",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        )

    # 3b) Basic network-operation hunt (net_probe) over the strings. Runtime is picked from the
    # module hint (Director→lingo, Flash→flash, Java→java, .NET/Unity→dotnet, …); with no hint it
    # falls back to "native" — and every family also runs the generic URL-scheme fallback. This is a
    # NEUTRAL code-block finding for the LLM (net_call_blocks): NO URL/host regex, the endpoint miners
    # in step 1 are untouched. Uses the ORIGINAL-CASE strings (java/.NET primitives are case-sensitive).
    net_runtime = _NET_RUNTIME_BY_HINT.get(runtime_hint or "", "native")
    try:
        net_blocks = net_probe.find_net_call_blocks("\n".join(strings), net_runtime)
    except Exception:
        net_blocks = []
    if net_blocks:
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.NETWORK,
                summary=(
                    f"{name}: network-active binary ({net_runtime}) — {len(net_blocks)} "
                    f"net-operation site(s) (endpoints need LLM interpretation)"
                ),
                detail={
                    "signal": "capability",
                    "identified": f"network operations ({net_runtime} primitives)",
                    "reaches_network": True,
                    "runtime_probed": net_runtime,
                    "net_call_blocks": net_blocks,
                    "needs_llm_opinion": True,
                    "via": "content-scan net_probe",
                },
                evidence=f"net_probe hunt ({net_runtime}) over content-scan strings",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )

    # 4) Always: a summary so the report shows the pass ran + a human-readable sample.
    sample = _dedup_cap((s for s in strings if len(s) >= 8 and " " in s), 40)
    findings.append(
        Finding(
            kind="content-scan",
            layer=Layer.GUEST,
            summary=(
                f"{name}: content-scan read {len(strings)} strings — "
                f"{len(urls) + len(hosts)} endpoint(s), {len(refs)} asset ref(s)"
            ),
            detail={
                "target": name,
                "string_count": len(strings),
                "endpoints": (urls + hosts)[:30],
                "sample_strings": sample,
            },
            evidence="generic content scan (strings + fingerprints)",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    )
    return findings


def _note(target: str, reason: str) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=reason,
        detail={"target": Path(target).name, "status": "degraded"},
        evidence="content-scan (degraded)",
        source_tool=_SRC,
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_content_scan_deep_reader() -> ContentScanDeepReader:
    """Build the generic content-scan deep reader (no configuration — always available)."""
    return ContentScanDeepReader()


__all__ = ["ContentScanDeepReader", "build_content_scan_deep_reader"]
