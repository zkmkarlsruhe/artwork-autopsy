"""Edge construction + endpoint/dependency classification for the RunGraph builder.

The eight ``_add_*_edges`` passes (page/form/backend/plugin/vrml/file-reference/reads/network),
the reads basename index, the network-node cap, endpoint provenance classification, dependency
resolution, and the member-cruft / scene-document / HTML / VRML predicates they share. Consumed by
:mod:`autopsy.domain.graph.build`; framework-free (``domain/`` charter).
"""

from __future__ import annotations

import re
import zlib
from pathlib import Path

from autopsy.domain.cartography import (
    RefEdge,
    normalize_local_ref,
    resolve_and_link,
)
from autopsy.domain.graph._common import _XREF_MAX_BYTES, _log
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import IntakeReport
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.url_hygiene import (
    BARE_IPV4_RE,
    HOST_RE,
    REFERENCE_RANK,
    clean_bare_ip,
    clean_host,
    clean_url,
    cluster_by_template,
    reference_kind,
)

# ---------------------------------------------------------------------------
# Member cruft filter
# ---------------------------------------------------------------------------

#: OS / filesystem cruft + our OWN pipeline outputs — never real artwork members. Filtered from the
#: member scan so they don't pollute the run graph with spurious component/asset nodes (the source of
#: the ``report.html`` / ``:Zone.Identifier`` contamination). Basename-level unless noted.
_CRUFT_BASENAMES = frozenset(
    {
        ".ds_store",
        "thumbs.db",
        "desktop.ini",
        ".localized",
        ".spotlight-v100",
        ".trashes",
        ".hfs-catalog.json",  # unpack's HFS catalog dump (static/tools/_hfs.py CATALOG_NAME)
    }
)
#: Directory segments that are never artwork: OS metadata trees + OUR OWN output dir. Our pipeline
#: writes report.html/manifest.json/etc. under ``analysis/``, so filtering that segment excludes them
#: WITHOUT touching a bundle's own ``manifest.json`` (e.g. a Chrome-extension / web-app manifest).
_CRUFT_SEGMENTS = frozenset({"__macosx", ".spotlight-v100", ".trashes", ".fseventsd", "analysis"})


def is_cruft_member(rel: str) -> bool:
    """True if ``rel`` is OS/FS cruft, an NTFS ADS stream, or under our own ``analysis/`` output dir —
    i.e. not a real artwork member. GENERIC (patterns, not per-work): keeps the graph clean of noise."""
    posix = rel.replace("\\", "/")
    base = posix.rsplit("/", 1)[-1].lower()
    if ":zone.identifier" in base:  # NTFS Alternate Data Stream (Windows "downloaded from" tag)
        return True
    if base in _CRUFT_BASENAMES:
        return True
    segments = {s.lower() for s in posix.split("/")}
    return bool(segments & _CRUFT_SEGMENTS)


# ---------------------------------------------------------------------------
# Dependency resolution (imports edges)
# ---------------------------------------------------------------------------

# Known runtime/interpreter DLL+library signals -> a coarse runtime label (host/suggestions feed).
_RUNTIME_DLLS: dict[str, str] = {
    "qtmlclient.dll": "QuickTime",
    "quicktime.qts": "QuickTime",
    "mscoree.dll": ".NET Framework",
    "msvbvm60.dll": "Visual Basic 6 runtime",
    "msvbvm50.dll": "Visual Basic 5 runtime",
    "jvm.dll": "Java runtime",
    "python": "Python runtime",
    "lua": "Lua runtime",
    "d3d9.dll": "DirectX 9",
    "d3d11.dll": "DirectX 11",
    "ddraw.dll": "DirectDraw",
    "opengl32.dll": "OpenGL",
    "sdl": "SDL runtime",
}

#: .NET Base Class Library / GAC assembly-name prefixes — provided by the installed CLR/.NET runtime,
#: never a bundled artwork dependency. Without these, every AssemblyRef to ``mscorlib``/``System.*``
#: reads as UNRESOLVED and every .NET work reports spurious open deps. Deliberately CONSERVATIVE: WPF
#: (Presentation*/WindowsBase) ships with the .NET Framework, but third-party frameworks (XNA,
#: MonoGame, SharpDX, OpenTK) are NOT here — they must be bundled or installed, so they stay OPEN.
_MANAGED_SYSTEM_PREFIXES = (
    "mscorlib",
    "netstandard",
    "system",  # System, System.Core, System.Windows.Forms, System.Drawing, System.Xml, …
    "presentationcore",
    "presentationframework",
    "windowsbase",
    "microsoft.csharp",
    "microsoft.visualbasic",
    "microsoft.win32",
)

#: Windows/CRT/system DLL name prefixes provided by the base OS (never shipped in the bundle). A
#: dependency on one of these RESOLVES to "the base VM provides it", so it does not keep the graph
#: open — only a lib that is neither bundled nor a known runtime nor a system DLL is UNRESOLVED.
_SYSTEM_DLL_PREFIXES = (
    "kernel32",
    "user32",
    "gdi32",
    "gdiplus",
    "ntdll",
    "advapi32",
    "msvcrt",
    "msvcr",
    "msvcp",
    "ole32",
    "oleaut32",
    "shell32",
    "shlwapi",
    "ws2_32",
    "wsock32",
    "comctl32",
    "comdlg32",
    "winmm",
    "version",
    "rpcrt4",
    "setupapi",
    "wininet",
    "winspool",
    "imm32",
    "mpr",
    "secur32",
    "crypt32",
    "psapi",
    "dbghelp",
    "uxtheme",
    "dwmapi",
    "api-ms-win",
    "libc.so",
    "ld-linux",
)


def _is_system_dll(name: str) -> bool:
    """Whether ``name`` is a runtime-provided library (base OS DLL/CRT, or a .NET BCL/GAC assembly) —
    resolved by the base VM + its runtime, not bundled."""
    low = Path(name).name.lower()
    return any(low.startswith(p) for p in _SYSTEM_DLL_PREFIXES) or any(
        low.startswith(p) for p in _MANAGED_SYSTEM_PREFIXES
    )


def _dependency_resolution(lib: str, runtime: str | None, index: MemberIndex) -> str:
    """How a needed library is satisfied: ``bundled`` (in the bundle) / ``runtime`` (install the
    runtime) / ``system`` (base OS provides it) / ``unresolved`` (unknown — keeps the dep OPEN)."""
    if index.has_basename(lib):
        return "bundled"
    if runtime:
        return "runtime"
    if _is_system_dll(lib):
        return "system"
    return "unresolved"


def _runtime_label(lib: str) -> str | None:
    low = lib.lower()
    for needle, label in _RUNTIME_DLLS.items():
        if needle in low:
            return label
    return None


# ---------------------------------------------------------------------------
# Scene-document / HTML / VRML predicates (shared by build + edge passes)
# ---------------------------------------------------------------------------

#: HTML members whose reference tree forms the intra-bundle page graph.
_HTML_EXTS = (".html", ".htm", ".xhtml")

#: Extensions of a RUNNABLE SCENE/MOVIE DOCUMENT — a reference to one is a control transfer between
#: scenes (NAVIGATES), not an asset load (READS). Track-agnostic: web pages, Director/Shockwave movies,
#: Flash movies, VRML/X3D worlds. A leaf asset (cast .cst, image, sound, data) is NOT here → stays READS.
_SCENE_DOC_EXTS = (
    ".html",
    ".htm",
    ".xhtml",
    ".shtml",  # web
    ".dir",
    ".dxr",
    ".dcr",  # Director / Shockwave movie
    ".swf",  # Flash movie (loadMovie boot chain)
    ".wrl",
    ".wrz",
    ".x3d",
    ".x3dv",  # VRML / X3D world
    ".stk",  # HyperStudio stack
)


def _is_scene_doc(ref: str) -> bool:
    """True when ``ref`` names another runnable scene/movie document (→ NAVIGATES, not READS)."""
    return ref.split("?", 1)[0].rstrip("/").lower().endswith(_SCENE_DOC_EXTS)


def _is_html_member(member: str) -> bool:
    return member.lower().endswith(_HTML_EXTS)


# ---------------------------------------------------------------------------
# HTML page-reference edges (INCLUDES / LINKS)
# ---------------------------------------------------------------------------

#: HTML reference tags -> the edge relation they imply. INCLUDES = pulled in to RENDER the page
#: (frame/iframe/script/link/img/embed/object -> the work's composition); LINKS = a hyperlink the
#: user can NAVIGATE to (<a href>). Parsed src=/href= are DECLARED facts (confidence tier 1), unlike
#: the tier-3 basename cross-reference below. Deliberately structural — WHICH file references WHICH
#: (the analyst judges what the flow MEANS), never artwork-specific.
_PAGE_REF_PATTERNS: tuple[tuple[re.Pattern[str], EdgeRelation, str], ...] = (
    (
        re.compile(r"""<(?:frame|iframe)\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.INCLUDES,
        "frame src",
    ),
    (
        re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.INCLUDES,
        "script src",
    ),
    (
        re.compile(r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.INCLUDES,
        "link href",
    ),
    (
        re.compile(r"""<img\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.INCLUDES,
        "img src",
    ),
    (
        re.compile(
            r"""<(?:embed|object)\b[^>]*\b(?:src|data)\s*=\s*["']([^"']+)["']""", re.IGNORECASE
        ),
        EdgeRelation.INCLUDES,
        "embed/object",
    ),
    (
        re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.LINKS,
        "a href",
    ),
)


def _add_page_ref_edges(graph: RunGraph, src: str, raw: str, index: MemberIndex) -> None:
    """Build the intra-bundle PAGE GRAPH for one HTML member — the first client of the shared
    cartography engine. Parse the frame/iframe/script/link/img/embed/object and <a> tags into
    INCLUDES/LINKS references and hand them to :func:`cartography.resolve_and_link`, which resolves
    each against ``src``'s directory, links a tier-1 typed edge (marking the target important),
    promotes HTML targets to ``PAGE``, and records any unresolved local reference on the referrer's
    ``detail.missing_local_refs``. External URLs are left to the network pass."""
    refs = [
        RefEdge(
            relation=relation,
            ref=raw_ref,
            evidence=f"{Path(src).name} {tag} -> {raw_ref}",
            tier=1,
        )
        for pattern, relation, tag in _PAGE_REF_PATTERNS
        for raw_ref in pattern.findall(raw)
    ]
    resolve_and_link(
        graph,
        src,
        refs,
        index,
        src_role=NodeRole.PAGE,
        target_role=lambda t: NodeRole.PAGE if _is_html_member(t) else None,
    )


# ---------------------------------------------------------------------------
# Form-action edges (SUBMITS)
# ---------------------------------------------------------------------------

#: An HTML ``<form …>`` open tag — group 1 is its attribute soup (action=/method= extracted from it).
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']?([a-z]+)""", re.IGNORECASE)
#: Extensions whose bundled member is an executable BACKEND (its source is in the bundle → the analyst
#: can characterize what it does; the dead-Perl-backend ``gettext.pl`` case, where the dead server handed
#: back its own Perl source instead of running it).
_BACKEND_SCRIPT_EXTS = (".pl", ".cgi", ".php", ".asp", ".aspx", ".jsp", ".py", ".rb", ".pm")


def _add_form_action_edges(graph: RunGraph, src: str, raw: str, index: MemberIndex) -> None:
    """Flag ACTIONABLE forms — a ``<form action=X>`` that submits to a backend (net.art's dead
    ``gettext.pl``/``guestbook.cgi``/``counter.pl`` layer). When X resolves to a BUNDLED member, link a
    tier-1 ``SUBMITS`` edge and mark the target node ``actionable`` (with its method + whether the
    backend SOURCE is in the bundle). That flag is the hook for the inline analyst: 'here's a thing
    that DOES something — characterize what it does and how to revive it' (deterministic finds it, the
    LLM judges it). External actions are left to the network pass. Purely structural — never hardcoded
    to one work."""
    for tag in _FORM_TAG_RE.finditer(raw):
        attrs = tag.group(1)
        am = _FORM_ACTION_RE.search(attrs)
        if am is None:
            continue
        action = am.group(1)
        method_m = _FORM_METHOD_RE.search(attrs)
        method = method_m.group(1).upper() if method_m is not None else "GET"
        target = normalize_local_ref(src, action)
        if target is None or target not in index.member_set:
            continue  # external / no local target — the network pass owns external form actions
        graph.upsert(src, NodeRole.PAGE, label=Path(src).name)
        graph.link(
            src,
            target,
            EdgeRelation.SUBMITS,
            evidence=f"{Path(src).name} form action -> {action} ({method})",
            confidence_tier=1,
        )
        node = graph.get(target)
        if node is not None:
            node.important = True
            # The shared ACTIONABLE schema (one dict, one lead, one revival contract — see
            # reason/investigate.py): ``actionable`` is the KIND discriminator, ``method`` the verb,
            # ``referrer`` the member whose code acts, ``call_site`` the acting line, ``source_in_bundle``
            # whether the target's SOURCE is a readable member (the gettext.pl gift — a bundled backend).
            node.detail["actionable"] = "form-submit"
            node.detail["method"] = method
            node.detail["referrer"] = src
            node.detail["call_site"] = f"<form action={action} method={method}>"
            node.detail["source_in_bundle"] = True  # target is a member → source readable
            if target.lower().endswith(_BACKEND_SCRIPT_EXTS):
                node.detail["backend_kind"] = Path(target).suffix.lower().lstrip(".")


# ---------------------------------------------------------------------------
# Backend-call + plugin-invocation edges
# ---------------------------------------------------------------------------

#: Plugin CONTENT files a work invokes (the Pulse3D scene, the Flash movie, the Director cast) —
#: opaque data loaded BY a plugin, not source. Owned by the plugin-invocation scan (Type E), so the
#: backend-call scan (Type C) skips them.
_PLUGIN_CONTENT_EXTS = (".pwc", ".pws", ".swf", ".dcr", ".dxr", ".dir", ".cst", ".cxt")

#: Type C — a CODE net-op whose literal string argument is the thing it reaches: JS fetch/XHR, Lingo
#: getNetText/gotoNetPage/postNetText, AS getURL/loadVars/navigateToURL, or a ``location=`` navigation.
#: Group 1/2 is the literal; resolved against the bundle to catch a code-invoked in-bundle backend.
_BACKEND_CALL_RE = re.compile(
    r"""\b(?:fetch|getURL|getNetText|gotoNetPage|postNetText|preloadNetThing|loadVars|loadVariables|navigateToURL|XMLHttpRequest)\b[^"';]{0,40}?["']([^"']+)["']"""
    r"""|\blocation(?:\s*\.\s*(?:href|replace))?\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

#: Type E — a plugin CONTENT target the work invokes: an ``<embed src>``/``<object data>``/``<param
#: value>`` naming plugin content, or a ``DoCmd('load pkg=X')``/``loadMovie("X")`` plugin command.
_PLUGIN_TARGET_RE = re.compile(
    r"""(?:<param\b[^>]*\bvalue|<(?:embed|object)\b[^>]*?\b(?:src|data)|\bpkg)\s*=\s*["']?([A-Za-z0-9_./-]+\.(?:pwc|pws|swf|dcr|dxr|dir|cst|cxt))["']?"""
    r"""|\bload(?:Movie(?:Num)?|Package)\b[^"';]{0,40}?["']([A-Za-z0-9_./-]+\.(?:swf|pwc|pws|dcr))["']""",
    re.IGNORECASE,
)


def _flag_actionable(
    graph: RunGraph, src: str, target: str, kind: str, method: str, ref: str
) -> None:
    """Set the shared ACTIONABLE schema on a resolved target node, SET-ONCE (a node already flagged by
    a more-specific kind — a form-submit — is not overwritten by a broader one)."""
    node = graph.get(target)
    if node is None or "actionable" in node.detail:
        return
    node.important = True
    node.detail["actionable"] = kind
    node.detail["referrer"] = src
    node.detail["method"] = method
    node.detail["call_site"] = ref[:200]
    is_script = target.lower().endswith(_BACKEND_SCRIPT_EXTS)
    node.detail["source_in_bundle"] = is_script or not target.lower().endswith(_PLUGIN_CONTENT_EXTS)
    if is_script:
        node.detail["backend_kind"] = Path(target).suffix.lower().lstrip(".")


def _add_backend_call_edges(graph: RunGraph, src: str, text: str, index: MemberIndex) -> None:
    """Type C: a code net-op whose literal argument resolves to a bundled BACKEND member → flag it
    ``actionable='backend-call'`` (generalising the gettext.pl form case to code-invoked backends).
    Plugin-content targets are left to the plugin scan; external URLs to the network pass."""
    for m in _BACKEND_CALL_RE.finditer(text):
        ref = m.group(1) or m.group(2)
        if not ref:
            continue
        target = normalize_local_ref(src, ref)
        if target is None or target not in index.member_set or target == src:
            continue
        if target.lower().endswith(_PLUGIN_CONTENT_EXTS):
            continue  # plugin content — the plugin-invocation scan owns it
        graph.link(
            src,
            target,
            EdgeRelation.SUBMITS,
            evidence=f"{Path(src).name} calls {ref}",
            confidence_tier=1,
        )
        _flag_actionable(graph, src, target, "backend-call", "call", ref)


def _add_plugin_invocation_edges(graph: RunGraph, src: str, text: str, index: MemberIndex) -> None:
    """Type E: a plugin CONTENT file the work invokes — an ``<embed>``/``<object>``/``<param>`` plugin
    target or a ``DoCmd('load pkg=X')``/``loadMovie("X")`` command → flag it
    ``actionable='plugin-invocation'``. This is the JS->Pulse3D / JS->Flash spine no single static pass
    sees (a Flash net-art case: parser.js DoCmds .pwc packages into Pulse3D and LoadMovies .swf audio).
    The analyst judges which runtime, and which loads are load-bearing."""
    for m in _PLUGIN_TARGET_RE.finditer(text):
        ref = m.group(1) or m.group(2)
        if not ref:
            continue
        target = normalize_local_ref(src, ref)
        if target is None or target not in index.member_set or target == src:
            continue
        graph.link(
            src,
            target,
            EdgeRelation.READS,
            evidence=f"{Path(src).name} plugin-load {ref}",
            confidence_tier=1,
        )
        _flag_actionable(graph, src, target, "plugin-invocation", "plugin-load", ref)


# ---------------------------------------------------------------------------
# VRML / X3D scene-reference edges
# ---------------------------------------------------------------------------

#: VRML/X3D members whose Inline/Anchor/texture reference tree forms the intra-bundle SCENE GRAPH.
_VRML_EXTS = (".wrl", ".wrz", ".x3d", ".x3dv", ".x3db")

#: VRML/X3D node keyword -> the edge relation its ``url`` field implies. Inline pulls a sub-scene in
#: to RENDER this one and textures/audio pull an asset in (INCLUDES); Anchor is a hyperlink the user
#: NAVIGATES to (LINKS when local, a network node when external — the engine routes it).
_VRML_NODE_RELATION: dict[str, EdgeRelation] = {
    "inline": EdgeRelation.INCLUDES,
    "anchor": EdgeRelation.LINKS,
    "imagetexture": EdgeRelation.INCLUDES,
    "movietexture": EdgeRelation.INCLUDES,
    "pixeltexture": EdgeRelation.INCLUDES,
    "audioclip": EdgeRelation.INCLUDES,
}

#: A node keyword followed by its ``url`` field (classic ``Inline { url <MFString> }`` OR X3D XML
#: ``<Inline url=<MFString>>``). ``[^}<]*?`` keeps the match inside one node. Group 2 is the MFString.
_VRML_URL_NODE_RE = re.compile(
    r"\b(Inline|Anchor|ImageTexture|MovieTexture|PixelTexture|AudioClip)\b"
    r"[^}<]*?\burl\b\s*(?:=\s*)?(\[[^\]]*\]|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE | re.DOTALL,
)
#: ``EXTERNPROTO name [ interface ] <MFString-of-proto-lib-urls>`` — the proto library is INCLUDEd.
_EXTERNPROTO_URL_RE = re.compile(
    r"\bEXTERNPROTO\b\s+\S+\s*\[[^\]]*\]\s*(\[[^\]]*\]|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE | re.DOTALL,
)
#: One quoted item of an MFString ``url`` field (``"a.wrl"`` or every entry of ``["a.wrl" "b.wrl"]``).
_MFSTRING_ITEM_RE = re.compile(r"""["']([^"']+)["']""")


def _is_vrml_member(member: str) -> bool:
    return member.lower().endswith(_VRML_EXTS)


def _vrml_text(data: bytes) -> str:
    """Decode a VRML/X3D member to text, gunzipping a ``.wrz`` / gzip stream first (bounded)."""
    if data[:2] == b"\x1f\x8b":
        try:
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, _XREF_MAX_BYTES)
        except (zlib.error, OSError):
            return ""
    return data.decode("utf-8", "replace")


def _add_vrml_ref_edges(graph: RunGraph, src: str, text: str, index: MemberIndex) -> None:
    """Build the intra-bundle SCENE GRAPH for one VRML/X3D member — the second client of the shared
    cartography engine. ``Inline``/texture/``AudioClip``/``EXTERNPROTO`` -> INCLUDES, ``Anchor`` ->
    LINKS, each ``url`` resolved against ``src``'s directory. ``url`` fields are MFString lists
    (``url ["local.wrl" "http://fallback"]``): every entry is emitted, and the engine links the local
    one while leaving the external fallback to the network pass. Scene (.wrl/.x3d) targets become
    ``PAGE`` nodes; a missing ``Inline``'d scene is flagged on the referrer."""
    refs: list[RefEdge] = []
    for match in _VRML_URL_NODE_RE.finditer(text):
        node = match.group(1).lower()
        relation = _VRML_NODE_RELATION.get(node, EdgeRelation.INCLUDES)
        for url in _MFSTRING_ITEM_RE.findall(match.group(2)):
            refs.append(
                RefEdge(
                    relation=relation, ref=url, evidence=f"{Path(src).name} {node} url -> {url}"
                )
            )
    for match in _EXTERNPROTO_URL_RE.finditer(text):
        for url in _MFSTRING_ITEM_RE.findall(match.group(1)):
            refs.append(
                RefEdge(
                    relation=EdgeRelation.INCLUDES,
                    ref=url,
                    evidence=f"{Path(src).name} EXTERNPROTO -> {url}",
                )
            )
    resolve_and_link(
        graph,
        src,
        refs,
        index,
        src_role=NodeRole.PAGE,
        target_role=lambda t: NodeRole.PAGE if _is_vrml_member(t) else None,
    )


# ---------------------------------------------------------------------------
# File-reference edges (deep-reader findings fold)
# ---------------------------------------------------------------------------


def _add_file_reference_edges(graph: RunGraph, kb: IntakeReport, index: MemberIndex) -> None:
    """Fold the deep-readers' ``file-reference`` findings into ``reads`` edges.

    Six readers — Director external-cast + Lingo (``reason/director.py``), Java classpath/JADX
    (``reason/java.py``), Ghidra strings (``reason/ghidra.py``), content-scan + deep_text, java
    fingerprint — emit ``kind="file-reference"``, ``detail={from, references, via}``: a member and the
    file names it references, RECOVERED FROM DECOMPILED OUTPUT the raw byte-scan cross-reference can't
    see (the ``analysis/`` tree is excluded from the member scan). Each reference that resolves to a
    bundle member becomes a tier-1 ``reads`` edge (path-resolved against the referrer's dir, else
    basename-matched — decompiled strings are often bare filenames), so a Director external cast, a
    classpath jar, a loaded data file all enter reachability/orphans. Runs on the re-graph AFTER
    deep-read (the findings do not exist on the first build); a no-op until then.

    Only RESOLVED references are linked — an unresolved decompiled string (a format string, a partial
    or constructed name) is NOT flagged missing here: that noisy call is left to the LLM cartographer.
    """
    for f in kb.findings:
        if f.kind != "file-reference":
            continue
        frm = str(f.detail.get("from") or f.target_path or "")
        refs = f.detail.get("references")
        if not frm or not isinstance(refs, list):
            continue
        src = index.resolve(frm)
        if src is None:
            continue  # referrer is not a real bundle member — do not invent a node
        via = str(f.detail.get("via", "") or "reader")
        # A reader that KNOWS a target is a scene document without an extension saying so (a
        # HyperStudio stack on a Mac disc) lists it under ``navigates``.
        navigates = f.detail.get("navigates")
        scene_refs = {str(r) for r in navigates} if isinstance(navigates, list) else set()
        # ...and one that KNOWS a scene-looking target is not a scene (a Director cast library carved
        # under a ``.dir`` name) lists it under ``reads`` — the reader's classification wins.
        reads = f.detail.get("reads")
        read_refs = {str(r) for r in reads} if isinstance(reads, list) else set()
        # Per-reference provenance (e.g. the text cast member a data-driven link was read from).
        prov = f.detail.get("provenance")
        prov_of = {str(k): str(v) for k, v in prov.items()} if isinstance(prov, dict) else {}
        ref_edges = [
            RefEdge(
                # a reference to ANOTHER scene/movie document is a control transfer (NAVIGATES — the
                # authoring-track analogue of a hyperlink: Director ``go to movie``, Flash ``loadMovie``);
                # a reference to a leaf asset/cast/data file is a READS. The edge carries the semantics.
                relation=EdgeRelation.NAVIGATES
                if (_is_scene_doc(str(ref)) or str(ref) in scene_refs) and str(ref) not in read_refs
                else EdgeRelation.READS,
                ref=str(ref),
                evidence=f"{Path(src).name} references {ref!s} ({via}"
                + (f": {prov_of[str(ref)]})" if str(ref) in prov_of else ")"),
                tier=1,
            )
            for ref in refs
        ]
        # basename fallback ON (decompiled strings are often bare names); missing NOT flagged —
        # an unresolved decompiled string is noise, left to the LLM cartographer, not a broken ref.
        resolve_and_link(
            graph,
            src,
            ref_edges,
            index,
            basename_fallback=True,
            flag_missing=False,
        )


# ---------------------------------------------------------------------------
# Reads edges (basename cross-reference)
# ---------------------------------------------------------------------------

#: A maximal run of filename characters (word chars + dot). One ``finditer`` pass over a member's
#: printable text yields every candidate filename token; the token-anchored decomposition below then
#: matches it against the pre-built basename index. This is the second ref source (no decompile).
_READS_TOKEN_RE = re.compile(r"[\w.]+")


def _build_reads_basename_index(members: list[str]) -> dict[str, list[str]]:
    """Map lowercased basename -> members carrying it (basename len >= 5; shorter is too weak a
    filename reference). Built ONCE per graph and reused for every source member's cross-reference
    scan, so the reads pass is O(members x text) instead of O(members^2 x text)."""
    idx: dict[str, list[str]] = {}
    for m in members:
        base = Path(m).name
        if len(base) < 5:  # too short to be a confident filename reference
            continue
        idx.setdefault(base.lower(), []).append(m)
    return idx


def _add_reads_edges(
    graph: RunGraph, src: str, blob: str, base_index: dict[str, list[str]]
) -> None:
    """Add ``reads`` edges from ``src`` to any OTHER member whose basename appears in ``src``'s text.

    This is the cross-reference that links ``rec208…exe`` -> ``params208.txt``: the exe's strings
    contain the literal filename ``params208.txt`` which matches a real sibling member.

    Routes by target kind (same rule as the findings fold): a matched SCENE/MOVIE document (a Director
    projector's ``front.dir`` boot movie, a movie's sibling ``.dir``/``.swf``) is a control transfer
    (NAVIGATES); a matched data/config/asset is a READS. This is the second ref source (no decompile),
    so a Director boot chain gets typed even when ProjectorRays never ran.

    Implementation: instead of running one boundaried ``re.search`` PER candidate member (which made the
    whole pass O(members^2 x text) and stalled a Java work's 2154-member bundle for >30 min), scan
    the blob ONCE into filename tokens and look each up in ``base_index``. Each maximal ``[\\w.]`` token
    is decomposed into the whole token PLUS every dot-terminated prefix, exactly reproducing the old
    ``(?<![\\w.])BASE(?![\\w])`` boundary rule (a basename may match as a token, or as a prefix of a
    longer dotted token — e.g. ``config.txt`` inside ``config.txt.bak``)."""
    src_base = Path(src).name.lower()
    linked: set[str] = set()
    for tok in _READS_TOKEN_RE.finditer(blob):
        region = tok.group(0)
        # Candidate basenames at this anchor: the whole token + each dot-terminated prefix.
        candidates = [region]
        for i, ch in enumerate(region):
            if ch == "." and i >= 5:
                candidates.append(region[:i])
        for cand in candidates:
            key = cand.lower()
            if key == src_base:
                continue  # a reference to the source's own basename is not a cross-reference
            for m in base_index.get(key, ()):
                if m == src or m in linked:
                    continue
                linked.add(m)
                base = Path(m).name
                relation = EdgeRelation.NAVIGATES if _is_scene_doc(m) else EdgeRelation.READS
                graph.link(
                    src,
                    m,
                    relation,
                    evidence=f"{Path(src).name} references filename {base}",
                )
                node = graph.get(m)
                if node is not None:
                    node.important = True  # a referenced config/data member is a must-read


# ---------------------------------------------------------------------------
# Network edges + endpoint provenance classification
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
#: An SGML/XML ``<!DOCTYPE …>`` declaration up to its close or internal subset. Its system identifier
#: (``http://www.apple.com/DTDs/PropertyList-1.0.dtd``, a W3C XHTML DTD) names the document type;
#: no player or parser of the work fetches it, so it is not an endpoint the work reaches.
_DOCTYPE_RE = re.compile(r"<!DOCTYPE[^>\[]*", re.IGNORECASE)

#: Member extensions whose URLs are CODE-DECLARED (a literal in source == a real dependency).
_SOURCE_MEMBER_EXTS = frozenset(
    {
        ".php",
        ".php3",
        ".php4",
        ".php5",
        ".phtml",
        ".inc",
        ".sh",
        ".bash",
        ".command",
        ".pl",
        ".cgi",
        ".py",
        ".rb",
        ".js",
        ".mjs",
        ".as",
        ".ls",
        ".lasm",
        ".java",
        ".cs",
        ".c",
        ".cpp",
        ".lua",
        ".tcl",
    }
)
#: DTD / namespace / schema / plugin-download hosts — never the artwork's own dependency.
_BOILERPLATE_URL_RE = re.compile(
    r"(?://|\.)(?:w3\.org|purl\.(?:[a-z]+\.)?org|xml\.org|oasis-open\.org|apache\.org/xml|"
    r"schemas\.(?:xmlsoap|android|microsoft)\.com|java\.sun\.com|sun\.com/(?:xml|j2se)|"
    r"macromedia\.com/(?:go|xml)|adobe\.com/(?:xml|go|products)|ns\.adobe\.com|"
    r"schema\.org|xmlns|/dtd/|/tr/xhtml)",
    re.IGNORECASE,
)


def _classify_all_endpoints(graph: RunGraph) -> None:
    """Ensure EVERY surviving network node carries an ``endpoint_class`` — a final pass over the
    built graph. ``_add_network_edges`` stamps the class for endpoints it mines from member bytes,
    but network nodes also arrive via deep-read dead-link findings and other folds with no referrer
    in hand (the ``unclassified`` tail). This derives the class from each node's incoming CONNECTS
    edges: a referrer that is a SOURCE member => ``code-declared`` (a real dependency); only
    data/asset referrers => ``data-scraped`` (content that appeared in results, not a dependency);
    a DTD/namespace/plugin-download URL => ``boilerplate``. Deterministic; never downgrades an
    already code-declared node."""
    referrers: dict[str, list[str]] = {}
    for e in graph.edges:
        if e.relation is EdgeRelation.CONNECTS:
            referrers.setdefault(e.dst, []).append(e.src)
    for n in graph.nodes:
        if n.role is not NodeRole.NETWORK:
            continue
        if n.detail.get("endpoint_class") == "code-declared":
            continue  # strongest class already assigned — keep it
        if is_boilerplate_url(n.id):
            n.detail["endpoint_class"] = "boilerplate"
            continue
        srcs = referrers.get(n.id, [])
        code = any(Path(str(x)).suffix.lower() in _SOURCE_MEMBER_EXTS for x in srcs)
        n.detail["endpoint_class"] = "code-declared" if code else "data-scraped"


def is_boilerplate_url(url: str) -> bool:
    """A DTD/namespace/schema/plugin-download URL — boilerplate, never a code-declared dependency."""
    return bool(_BOILERPLATE_URL_RE.search(url))


def _classify_endpoint(url: str, src: str) -> str:
    """Provenance class of ``url`` as referenced by member ``src``: ``code-declared`` (a literal in
    a source member — a real dependency) / ``data-scraped`` (a URL sitting in a data/cache/output
    member — content, not a dependency) / ``boilerplate`` (DTD/namespace/plugin-download noise)."""
    if is_boilerplate_url(url):
        return "boilerplate"
    return "code-declared" if Path(src).suffix.lower() in _SOURCE_MEMBER_EXTS else "data-scraped"


def _add_network_edges(graph: RunGraph, src: str, blob: str, *, binary: bool = False) -> None:
    """Add ``network`` nodes + ``connects`` edges for URLs / hosts / IPs found inside ``src``.

    Every candidate is run through the shared URL hygiene (FIX 3): a stray leading byte is stripped
    (``Bhttp://`` -> ``http://``), the scheme + authority are validated, dotted-numeric VERSION
    tokens (``5.12.01.701``) and literal template variables (``URLTOSERVER``) are rejected — STRUCTURAL
    only. Whether a well-formed domain is a real endpoint or a documentation example is the analyst's
    judgment (``origin=placeholder``), not hygiene; real endpoints (Macromedia Xtras, …) are kept.
    ``binary``: ``blob`` is printable runs of binary data — bare hosts get :func:`clean_host`'s
    byte-noise checks.
    """
    blob = _DOCTYPE_RE.sub(" ", blob)
    endpoints: list[str] = []
    for raw in _URL_RE.findall(blob):
        cleaned = clean_url(raw)
        if cleaned is not None:
            endpoints.append(cleaned)
    # "inside an endpoint already captured" = a substring of their newline-joined text (no host or
    # IP holds a newline). A scan of the list per candidate was quadratic: 845M comparisons, ~5 min
    # of one graph build on a work naming ~1,000 addresses.
    captured = "\n".join(endpoints)
    # Bare IPs not already inside a captured URL, with endpoint context (port / private range).
    for raw_ip in BARE_IPV4_RE.findall(blob):
        ip = clean_bare_ip(raw_ip)
        if ip is not None and ip not in captured:
            endpoints.append(ip)
            captured += "\n" + ip
    # Bare hosts not already inside a captured URL, validated (real TLD, not a placeholder).
    for raw_host in HOST_RE.findall(blob):
        host = clean_host(raw_host, binary=binary)
        if host is not None and host not in captured:
            endpoints.append(host)
            captured += "\n" + host
    seen: set[str] = set()
    for ep in endpoints:
        if ep in seen:
            continue
        seen.add(ep)
        graph.upsert(ep, NodeRole.NETWORK, label=ep, detail={"status": "likely-dead"})
        graph.link(src, ep, EdgeRelation.CONNECTS, evidence=f"endpoint string in {Path(src).name}")
        net = graph.get(ep)
        if net is not None:
            net.important = True
            # ACTIONABLE (kind=external-link): an endpoint the work REACHES OUT to. Flag it with the
            # referring member + the line it was named on, so the inline analyst characterises WHAT the
            # work does with it (an input corpus? a credit link? a plugin download?) — not just that a
            # URL exists. Deterministic flags + context; the LLM judges load-bearing + revival. (The
            # per-node characterise lead is suppressed by the network-scope gate when there are too many
            # endpoints — the researcher scopes them — exactly as today.)
            # load > link > written-only across every member that names it (text blobs only: an
            # attribute context in printable runs of binary data is chance)
            ref = "" if binary else reference_kind(blob, ep, Path(src).suffix.lower())
            # per referring member, so a Read Me's hyperlink never lends the work its "link"
            refs = net.detail.setdefault("references", {}) if ref else None
            if isinstance(refs, dict) and REFERENCE_RANK.get(ref, 0) > REFERENCE_RANK.get(
                str(refs.get(src) or ""), 0
            ):
                refs[src] = ref
            cls = _classify_endpoint(ep, src)
            prev = net.detail.get("endpoint_class")
            # code-declared upgrades data-scraped across members; a boilerplate URL is terminal.
            if (
                prev is None
                or cls == "boilerplate"
                or (prev != "code-declared" and cls == "code-declared")
            ):
                net.detail["endpoint_class"] = cls
            if "actionable" not in net.detail:
                net.detail["actionable"] = "external-link"
                net.detail["referrer"] = src
                net.detail["method"] = "reach-out"
                net.detail["source_in_bundle"] = False  # external — no local source to read
                site = _first_line_with(blob, ep)
                if site:
                    net.detail["call_site"] = site[:200]


def _first_line_with(blob: str, needle: str) -> str:
    """The first line of ``blob`` containing ``needle`` (stripped), or ``""``."""
    at = blob.find(needle)
    if at < 0:
        return ""
    end = blob.find("\n", at)
    return blob[blob.rfind("\n", 0, at) + 1 : end if end >= 0 else None].strip()


def _cap_network_nodes(graph: RunGraph, budget: int) -> None:
    """Bound the mined NETWORK endpoints to the most-referenced ``budget``.

    A kept web-archive's URL mining explodes to thousands of endpoints (web-java: 2982 from 1580
    archived pages), each flagged ``important`` — flooding the graph and the analyst's must-read
    list. Keep the ``budget`` most-referenced (by in-degree — the endpoints many members point at
    are the load-bearing ones), drop the tail together with its edges, and LOG the count (no silent
    truncation, per the coverage doctrine). Runs BEFORE pagerank so rank reflects the kept set.

    CLUSTER-REPRESENTATIVE: endpoints are first grouped by host+path template
    (``url_hygiene.endpoint_template``); the best-referenced member of EACH cluster is kept before
    the remaining budget fills by in-degree, so a 700-URL grid on one host cannot crowd out every
    other endpoint, and each kept member carries ``cluster`` / ``cluster_size`` so the graph shows
    the pattern it stands for.
    """
    if budget <= 0:
        return
    net = [n for n in graph.nodes if n.role is NodeRole.NETWORK]
    if len(net) <= budget:
        return
    indeg: dict[str, int] = {}
    for e in graph.edges:
        indeg[e.dst] = indeg.get(e.dst, 0) + 1
    ranked = sorted(net, key=lambda n: (-indeg.get(n.id, 0), n.id))
    clusters = cluster_by_template(ranked, lambda n: n.id)
    for tpl, members in clusters:
        if len(members) > 1:
            for n in members:
                n.detail["cluster"] = tpl
                n.detail["cluster_size"] = len(members)
    reps = [members[0] for _, members in clusters]  # ranked order preserved inside each cluster
    rep_ids = {n.id for n in reps}
    reps.sort(key=lambda n: (-indeg.get(n.id, 0), n.id))
    order = reps + [n for n in ranked if n.id not in rep_ids]
    keep = {n.id for n in order[:budget]}
    drop = {n.id for n in net if n.id not in keep}
    graph.nodes = [n for n in graph.nodes if n.id not in drop]
    graph.edges = [e for e in graph.edges if e.src not in drop and e.dst not in drop]
    _log.info(
        "run-graph: capped NETWORK nodes at %d (kept most-referenced, dropped %d of %d mined)",
        budget,
        len(drop),
        len(net),
    )
