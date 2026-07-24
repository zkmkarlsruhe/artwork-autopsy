"""Deterministic RunGraph builder + graph->manifest synthesis (STRUCTURAL_LOOP.md, step 2 + 5).

PURE domain logic: reads the accumulated ``IntakeReport`` (its findings + workspace tree) and
constructs the :class:`~autopsy.domain.runtime_graph.RunGraph`, then PROJECTS that graph back into
the currently-empty manifest fields (``layers``, ``suggestions`` inputs, ``verdict``/``work_kind``).
NO framework import (charter: ``domain/`` stays framework-free); the filesystem is read read-only
for cross-reference scanning (a workspace path is passed in, never a queue/HTTP/boto3).

The build is fully deterministic — it does NOT need the LLM. The Reasoner only RANKS nodes on top
of this (``rank_nodes`` accepts a ranked id list and degrades gracefully when absent).

Build (STRUCTURAL_LOOP.md):
  1. entry node + ``entry-of`` from the resolved entry point;
  2. ``imports`` edges -> ``dll``/``runtime`` nodes from ``binary_parse`` dependency findings;
  3. ``reads`` edges from CROSS-REFERENCES — member filenames/paths that appear inside another
     member (this is what links ``rec208…exe`` -> ``params208.txt``);
  4. ``connects`` edges -> ``network`` nodes from URLs/hosts found inside members;
  5. ``contains`` edges from archive unpack.
"""

from __future__ import annotations

import logging
import re
import zlib
from pathlib import Path
from typing import Any

from autopsy.domain.cartography import (
    RefEdge,
    match_member,
    normalize_local_ref,
    resolve_and_link,
)
from autopsy.domain.model import (
    Dependency,
    FidelityRisk,
    IntakeReport,
    Layer,
    NetworkEndpoint,
)
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.scoping import detect_opaque_subtrees, is_library_artifact_name
from autopsy.domain.url_hygiene import clean_host, clean_url, is_version_dotted

_log = logging.getLogger(__name__)


def _under_any(member: str, roots: list[str]) -> bool:
    """Whether ``member`` sits at or under any of ``roots`` (POSIX prefix)."""
    return any(member == r or member.startswith(r + "/") for r in roots)


def _resolve_opaque(kb: IntakeReport, members: list[str]) -> list[Any]:
    """The RESOLVED opaque subtrees for the graph: the scoping phase's records
    (``kb.opaque_subtrees`` where ``opaque``) if it ran, else the deterministic detector's
    high-confidence ``auto`` runtimes (the no-scope-phase / direct-call fallback). Both element
    types expose ``root``/``label``/``kind``/``member_count``/``reason``."""
    records = [r for r in kb.opaque_subtrees if r.opaque]
    if records:
        return records
    return [s for s in detect_opaque_subtrees(members) if s.auto]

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

# A member basename that looks like config/params/data vs an asset (for node-role classification).
_CONFIG_EXTS = (".txt", ".ini", ".cfg", ".conf", ".json", ".xml", ".yaml", ".yml", ".params")
_ASSET_EXTS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".tga",
    ".dir",
    ".dxr",
    ".dcr",
    ".swf",
    ".mov",
    ".mp4",
    ".avi",
    ".wav",
    ".mp3",
    ".ogg",
    ".ttf",
    ".otf",
)
_ARCHIVE_EXTS = (".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".tgz")

#: Runtime-specific decompilable CONTAINER extensions (Director casts, Java/Flash bundles) — the
#: RuntimeDeepReader's real targets (ProjectorRays/JADX/ffdec). These are roled ASSET but are marked
#: important so the deep-read phase routes them to their decompiler (analysis-arsenal §2). Mirrors
#: ``pipeline._DECOMPILE_EXTS`` (kept here too so ``domain/`` stays self-contained).
_DECOMPILE_CONTAINER_EXTS = frozenset(
    {".dir", ".dcr", ".dxr", ".cst", ".cxt", ".jar", ".class", ".swf"}
)

#: Binary container formats whose ``dependency`` findings are REAL linkage (PE/ELF/Mach-O imports,
#: .NET AssemblyRef). A ``dependency`` finding without one of these (e.g. ``media_info``'s codec list)
#: is a content-type fact, not a graph dependency, and is NOT folded into the dependency_graph (FIX 2).
#: ``managed-pe`` = the .NET reader's AssemblyRef/framework deps (``reason/dotnet.py``) — folding it
#: wires the whole managed assembly-reference graph into reachability/orphan/graph_closed.
_BINARY_FORMATS = frozenset(
    {"pe", "elf", "macho", "mach-o", "mach_o", "coff", "pe32", "pe32+", "managed-pe"}
)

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


def _dependency_resolution(
    lib: str, runtime: str | None, basename_index: dict[str, list[str]]
) -> str:
    """How a needed library is satisfied: ``bundled`` (in the bundle) / ``runtime`` (install the
    runtime) / ``system`` (base OS provides it) / ``unresolved`` (unknown — keeps the dep OPEN)."""
    if Path(lib).name.lower() in basename_index:
        return "bundled"
    if runtime:
        return "runtime"
    if _is_system_dll(lib):
        return "system"
    return "unresolved"


def _needs_unresolved(graph: RunGraph, dst: str) -> bool:
    """Whether the needed lib node ``dst`` was classified UNRESOLVED at build time (see
    :func:`_dependency_resolution`). A missing node is treated as unresolved (defensive)."""
    node = graph.get(dst)
    return node is None or node.detail.get("resolution") == "unresolved"


#: Cap bytes read per member when scanning for cross-references (recon, not exhaustive).
_XREF_MAX_BYTES = 4 * 1024 * 1024
_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|io|de|info|biz|tv|fm|co|me|app|xyz)\b",
    re.IGNORECASE,
)
# A bare IPv4 (with optional :port and path) — covers 192.168.122.1 endpoints.
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s\"'<>)\]]*)?")


# ---------------------------------------------------------------------------
# Node-role classification (deterministic, by extension/magic)
# ---------------------------------------------------------------------------


def _role_for_member(rel: str) -> NodeRole:
    suffix = Path(rel).suffix.lower()
    if suffix in (".exe", ".dll", ".so", ".dylib", ".ocx", ".sys", ".com"):
        return NodeRole.BINARY if suffix in (".exe", ".com") else NodeRole.DLL
    if suffix in _ARCHIVE_EXTS:
        return NodeRole.ARCHIVE
    if suffix in _CONFIG_EXTS:
        return NodeRole.CONFIG
    if suffix in _ASSET_EXTS:
        return NodeRole.ASSET
    return NodeRole.DATA


#: OS / filesystem cruft + our OWN pipeline outputs — never real artwork members. Filtered from the
#: member scan so they don't pollute the run graph with spurious component/asset nodes (the source of
#: the ``report.html`` / ``:Zone.Identifier`` contamination). Basename-level unless noted.
_CRUFT_BASENAMES = frozenset(
    {".ds_store", "thumbs.db", "desktop.ini", ".localized", ".spotlight-v100", ".trashes"}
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


def _member_paths(workspace: Path) -> list[str]:
    """Workspace-relative POSIX paths of every real member, minus OS/FS cruft + our own pipeline
    outputs (:func:`is_cruft_member` drops ``analysis/`` docs, ``report.html``/``manifest.json``,
    NTFS ADS, ``.DS_Store`` …) — so those never pollute the run graph with spurious nodes."""
    members: list[str] = []
    if not workspace.exists():
        return members
    for f in workspace.rglob("*"):
        if not f.is_file():
            continue
        rel = f.relative_to(workspace).as_posix()
        if is_cruft_member(rel):
            continue
        members.append(rel)
    return members


def _resolve_member_path(workspace: Path, rel: str) -> Path | None:
    p = workspace / rel
    return p if p.is_file() else None


def _budget_members(members: list[str], budget: int, kb: IntakeReport) -> list[str]:
    """Trim ``members`` to ``budget`` for the graph seeding backstop, ALWAYS keeping the entry point
    and every decompilable container, then filling with the SHALLOWEST remaining members (closest to
    the bundle root — most likely the artwork's own files, not buried dependency leaves)."""
    keep: set[str] = set()
    if kb.entry_point is not None:
        keep.add(kb.entry_point.path)
    keep |= {m for m in members if Path(m).suffix.lower() in _DECOMPILE_CONTAINER_EXTS}
    for m in sorted(members, key=lambda x: (x.count("/"), x)):
        if len(keep) >= budget:
            break
        keep.add(m)
    return [m for m in members if m in keep]


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


#: Backstop cap on mined NETWORK endpoint nodes. A kept web-archive's URL mining explodes to
#: thousands (web-java: 2982 endpoints from 1580 archived HTML files) — the most-referenced N are
#: the load-bearing ones; the long tail is dropped so it can't drown the graph or the analyst's
#: important-node list. 0 / negative = uncapped. Config: ``budgets.max_network_nodes``.
_DEFAULT_NETWORK_BUDGET = 200


def build_run_graph(
    kb: IntakeReport,
    workspace: str | Path | None = None,
    *,
    node_budget: int | None = None,
    network_budget: int | None = None,
) -> RunGraph:
    """Construct the RunGraph deterministically from ``kb`` + the unpacked ``workspace``.

    Reads:
      * ``kb.entry_point`` -> the entry node (STRUCTURAL_LOOP.md step 1);
      * ``binary_parse`` dependency findings -> ``imports`` edges + dll/runtime nodes (step 2);
      * the workspace members + their bytes -> CROSS-REFERENCES: a member naming another member
        becomes a ``reads`` edge (exe -> params208.txt); a URL/host/IP becomes a ``network`` node
        + ``connects`` edge (steps 3-4);
      * ``unpack`` tree findings + archive members -> ``contains`` edges (step 5).

    Idempotent: re-running on the same KB yields the same graph (``upsert``/``link`` dedup), so the
    build-graph phase can run every round without accreting duplicates.
    """
    graph = RunGraph()
    ws = Path(workspace) if workspace is not None else None
    # When the workspace holds a single ``*.unpacked`` tree (the unpack tool's output), descend so
    # member ids match the entry-point tool's relative paths.
    scan_root = _unpacked_root(ws) if ws is not None else None

    members = _member_paths(scan_root) if scan_root is not None else []
    # Collapse OPAQUE dependency subtrees (a bundled runtime/installer/vendored libs) to ONE node
    # each: a work often ships its whole runtime beside the artwork, and graphing every member
    # explodes the graph into thousands of nodes + mis-ranks importance. The scoping phase RESOLVES
    # which subtrees are opaque (the scoping specialist judges; kb.opaque_subtrees) — falling back to
    # the deterministic detector's high-confidence `auto` runtimes when the specialist never ran.
    opaque = _resolve_opaque(kb, members)
    if opaque:
        roots = [o.root for o in opaque]
        kept = [m for m in members if not _under_any(m, roots)]
        _log.info(
            "run-graph: collapsed %d member(s) into %d opaque node(s): %s",
            len(members) - len(kept),
            len(opaque),
            ", ".join(roots),
        )
        members = kept
    # Backstop cap: even after scoping, an un-confirmed huge tree can exceed the budget; seed at most
    # node_budget member nodes, ALWAYS keeping the entry point + decompilable containers, and log it.
    if node_budget and node_budget > 0 and len(members) > node_budget:
        dropped = len(members)
        members = _budget_members(members, node_budget, kb)
        _log.warning(
            "run-graph: member nodes capped at %d of %d (node_budget) — large tree not fully graphed",
            node_budget,
            dropped,
        )
    member_set = {m for m in members}
    basename_index: dict[str, list[str]] = {}
    for m in members:
        basename_index.setdefault(Path(m).name.lower(), []).append(m)

    # --- 1. entry node + entry-of ---
    entry_id: str | None = None
    if kb.entry_point is not None:
        # Reconcile the entry-point path to the REAL member id: the entry_point tool and the member
        # scan can root their relative paths differently when a bundle wraps content in a top-level
        # dir (entry='index.html' vs member='sub/index.html'). Without this the entry node is a
        # phantom disconnected from its edges, so reachability roots at nothing and EVERYTHING is an
        # orphan (eden.garden: entry resolved but 93/110 still orphaned). Match by exact-then-basename.
        entry_id = match_member(kb.entry_point.path, basename_index, member_set) or kb.entry_point.path
        entry_node = graph.upsert(
            entry_id,
            NodeRole.ENTRY,
            label=Path(entry_id).name,
            detail={"kind": kb.entry_point.kind, "authority": kb.entry_point.authority.value},
        )
        graph.upsert("__work__", NodeRole.ARCHIVE, label="(the work)")
        graph.link(entry_id, "__work__", EdgeRelation.ENTRY_OF, evidence=kb.entry_point.evidence)
        entry_node.important = True

    # --- seed nodes for every member (so reads/contains can target them) ---
    for m in members:
        node = graph.upsert(m, _role_for_member(m), label=Path(m).name)
        # Runtime-specific decompilable containers (Director casts, Java/Flash bundles) are
        # deep-read TARGETS even though their role is ASSET (a ``.dir`` is not a PE) — mark them
        # important so the deep-read phase routes them to ProjectorRays/JADX (analysis-arsenal §2).
        if Path(m).suffix.lower() in _DECOMPILE_CONTAINER_EXTS:
            node.important = True

    # --- seed ONE opaque node per collapsed vendored-runtime subtree (not important — a dependency
    # to provision in the VM, not artwork logic to read) ---
    for sub in opaque:
        graph.upsert(
            sub.root,
            NodeRole.RUNTIME,
            label=f"{sub.label} (opaque dependency — {sub.member_count} files)",
            detail={
                "opaque": True,
                "kind": sub.kind,
                "member_count": sub.member_count,
                "reason": sub.reason,
            },
        )

    # --- 2. imports edges -> dll / runtime nodes (from binary_parse dependency findings) ---
    for f in kb.findings:
        if f.kind != "dependency":
            continue
        # ONLY real linkage deps (PE/ELF/Mach-O imports) become ``imports`` edges. ``media_info``
        # also emits ``dependency`` findings, but its ``needs`` are CODEC labels (qdm2, mjpeg) —
        # those are content-type facts, not graph dependencies, and must not leak into the
        # dependency_graph (e.g. ``bass1.mov needs [qdm2]``). binary_parse tags its deps with a
        # binary ``format``; media_info does not — so the format key is the discriminator.
        if str(f.detail.get("format", "")).lower() not in _BINARY_FORMATS:
            continue
        frm = str(f.detail.get("from") or f.target_path or "")
        needs = f.detail.get("needs")
        if not frm or not isinstance(needs, list):
            continue
        src = match_member(frm, basename_index, member_set) or frm
        graph.upsert(src, NodeRole.BINARY, label=Path(src).name)
        for lib in needs:
            lib_s = str(lib)
            runtime = _runtime_label(lib_s)
            role = NodeRole.RUNTIME if runtime else NodeRole.DLL
            # Stamp how the lib resolves so ``project`` can mark unresolved deps OPEN (else every
            # imports edge is unconditionally "closed" and the done-gate's graph_closed is vacuous).
            detail: dict[str, object] = {
                "resolution": _dependency_resolution(lib_s, runtime, basename_index)
            }
            if runtime:
                detail["runtime"] = runtime
            graph.upsert(lib_s, role, label=lib_s, detail=detail)
            graph.link(src, lib_s, EdgeRelation.IMPORTS, evidence=f.evidence)

    # --- 2b. reads edges from the deep-readers' file-reference findings (Director cast, Java
    # classpath, Ghidra strings…) — decompiled references the raw byte-scan cannot see. No-op until
    # the re-graph after deep-read populates them. ---
    _add_file_reference_edges(graph, kb, basename_index, member_set)

    # --- 5. contains edges (archive -> member) from the unpack tree finding ---
    for f in kb.findings:
        if f.kind == "tree" and f.target_path:
            arc = Path(str(f.target_path)).name
            graph.upsert(arc, NodeRole.ARCHIVE, label=arc)
            for m in members:
                graph.link(arc, m, EdgeRelation.CONTAINS, evidence=f"unpacked from {arc}")
            for sub in opaque:  # the collapsed runtime is contained too (as a single opaque node)
                graph.link(
                    arc,
                    sub.root,
                    EdgeRelation.CONTAINS,
                    evidence=f"bundled {sub.kind} — collapsed to one opaque node ({sub.reason})",
                )

    # --- 3 + 4. cross-references: scan each member's bytes for other members + endpoints ---
    if scan_root is not None:
        for m in members:
            mpath = _resolve_member_path(scan_root, m)
            if mpath is None:
                continue
            try:
                data = mpath.read_bytes()[:_XREF_MAX_BYTES]
            except OSError:
                continue
            # HTML members: parse the actual reference tags into the typed, path-resolved PAGE graph
            # (frame/script/link/<a> → INCLUDES/LINKS) INSTEAD of the coarse basename scan — a
            # declared, path-resolved <frame src> is a stronger, more precise edge than a basename
            # appearing anywhere in the text (which also collides across dirs and false-fires on
            # comments). Non-HTML members keep the basename cross-reference. Network extraction runs
            # for both (an HTML page's external URLs still surface as network nodes).
            is_html = _is_html_member(m)
            is_vrml = _is_vrml_member(m)
            is_js = m.lower().endswith(".js")
            if is_html:
                html_text = data.decode("utf-8", "replace")
                _add_page_ref_edges(graph, m, html_text, member_set)
                _add_form_action_edges(graph, m, html_text, member_set)
                # Actionable code triggers also live in an HTML page's inline <script> and its
                # document.write'd plugin embeds (eden's world.html writes the Pulse3D <object>).
                _add_backend_call_edges(graph, m, html_text, member_set)
                _add_plugin_invocation_edges(graph, m, html_text, member_set)
            elif is_js:
                # A .js member (eden's parser.js) is the brain: it net-calls backends and DoCmd/
                # loadMovie-invokes the plugins — the actionable triggers no static tag scan sees.
                js_text = data.decode("utf-8", "replace")
                _add_backend_call_edges(graph, m, js_text, member_set)
                _add_plugin_invocation_edges(graph, m, js_text, member_set)
            vtext = _vrml_text(data) if is_vrml else ""
            if is_vrml:
                _add_vrml_ref_edges(graph, m, vtext, member_set)
            blob = b"\n".join(_PRINTABLE.findall(data)).decode("ascii", "replace")
            if not blob and not vtext:
                continue
            if not (is_html or is_vrml):
                _add_reads_edges(graph, m, blob, members, member_set)
            # VRML external Anchor/texture URLs live in the DECODED scene text (critical for a gzip
            # .wrz, whose printable blob is compression garbage); every other member mines the blob.
            _add_network_edges(graph, m, vtext or blob)

    # Cap the mined endpoints BEFORE ranking — a kept web-archive can seed thousands (web-java).
    _cap_network_nodes(
        graph, network_budget if network_budget is not None else _DEFAULT_NETWORK_BUDGET
    )

    # --- 6. importance ranking (Aider-style PageRank) + confidence tiers (run-graph-spec) ---
    _pagerank(graph)
    if entry_id is not None:
        en = graph.get(entry_id)
        if en is not None:
            en.confidence_tier = 1  # a resolved header/manifest entry is a formal fact
            en.provenance.append(
                {"tool": "entry_point", "technique": "header/manifest", "location": entry_id}
            )
    for n in graph.nodes:
        if n.role is NodeRole.NETWORK:
            n.confidence_tier = 3  # endpoints from string cross-refs are heuristic

    # Reachability from the entry: the launch closure vs. the orphans (bow-tie characterisation).
    _mark_reachability(graph, entry_id)

    return graph


def _mark_reachability(graph: RunGraph, entry_id: str | None) -> None:
    """Broder-bow-tie reachability over the artifact graph (``cartographer-prior-art.md`` §B).

    Marks every node reachable from the ENTRY — the LAUNCH CLOSURE, the components that actually
    participate when the work is opened — and flags the ORPHANS: file members the closure never
    reaches. An orphan is unused weight (a leftover backup page, an unreferenced asset) OR a component
    pulled in only by a dynamic means the static graph missed (a JS-built ``frame.src``, a runtime
    ``LoadMovie``) — either way it is exactly what a conservator should eyeball, so we surface it
    rather than hide it. Deterministic; sets ``detail`` flags in place, no LLM.

    Direction is forward from the entry over every directed edge — a page INCLUDES a frame, a binary
    IMPORTS a dll, a member CONNECTS to an endpoint all point downstream from the referrer, so the
    entry's forward closure is precisely 'what running the work touches'."""
    if entry_id is None or graph.get(entry_id) is None:
        return
    adj: dict[str, list[str]] = {}
    for e in graph.edges:
        adj.setdefault(e.src, []).append(e.dst)
    reached: set[str] = set()
    stack = [entry_id]
    while stack:
        cur = stack.pop()
        if cur in reached:
            continue
        reached.add(cur)
        stack.extend(adj.get(cur, []))
    for n in graph.nodes:
        if n.id.startswith("__"):
            continue  # synthetic (__work__) — not a real component
        n.detail["reachable_from_entry"] = n.id in reached
        # An ORPHAN is a FILE member the launch closure never reaches. Network nodes are EXITS
        # (dead external deps), not orphans — they are handled by the network layer, so exclude them.
        if n.id not in reached and n.role is not NodeRole.NETWORK:
            n.detail["orphan"] = True


def remark_reachability(graph: RunGraph) -> None:
    """Recompute reachability/orphans — call AFTER edges are added post-build (the analyst cartographer
    overlay), so the flags reflect the MERGED flow, not the pre-overlay skeleton. Derives the entry from
    the graph itself (the ENTRY-role node, else the ``entry-of`` edge source) and clears stale orphan
    flags first (a member the overlay now reaches is no longer an orphan). Deterministic, no LLM."""
    entry_id = next((n.id for n in graph.nodes if n.role is NodeRole.ENTRY), None)
    if entry_id is None:
        entry_id = next((e.src for e in graph.edges if e.relation is EdgeRelation.ENTRY_OF), None)
    for n in graph.nodes:
        n.detail.pop("orphan", None)
    _mark_reachability(graph, entry_id)


def _pagerank(graph: RunGraph, d: float = 0.85, iters: int = 40) -> None:
    """Weighted PageRank over the reference graph → ``GraphNode.rank`` (Aider repo-map engine).

    Down-weights ubiquitous targets (>5 referrers — a system DLL every binary imports, like a common
    identifier) x0.1, and personalizes the teleport toward IMPORTANT nodes (the entry + its reads
    closure) so importance flows out from the entry point. Deterministic; sets ``rank`` in place."""
    nodes = graph.nodes
    n = len(nodes)
    if n == 0:
        return
    idx = {nd.id: i for i, nd in enumerate(nodes)}
    indeg: dict[str, int] = {}
    for e in graph.edges:
        indeg[e.dst] = indeg.get(e.dst, 0) + 1
    out: dict[int, list[tuple[int, float]]] = {i: [] for i in range(n)}
    for e in graph.edges:
        if e.src in idx and e.dst in idx:
            w = 0.1 if indeg.get(e.dst, 0) > 5 else 1.0
            out[idx[e.src]].append((idx[e.dst], w))
    seeds = [i for i, nd in enumerate(nodes) if nd.important] or list(range(n))
    pv = {i: (1.0 / len(seeds) if i in seeds else 0.0) for i in range(n)}
    r = {i: 1.0 / n for i in range(n)}
    for _ in range(iters):
        nr = {i: (1 - d) * pv[i] for i in range(n)}
        for i in range(n):
            links = out[i]
            tot = sum(w for _j, w in links)
            if tot > 0:
                for j, w in links:
                    nr[j] += d * r[i] * w / tot
            else:  # dangling → spread to the personalization seeds
                for j in seeds:
                    nr[j] += d * r[i] / len(seeds)
        r = nr
    for i, nd in enumerate(nodes):
        nd.rank = r[i]


def _unpacked_root(workspace: Path | None) -> Path | None:
    """Prefer a single ``*.unpacked/`` subtree (the unpack tool's output) as the member root.

    Mirrors ``entry_point._workspace_root`` so member ids line up with the entry-point path.
    """
    if workspace is None or not workspace.exists():
        return workspace
    unpacked = sorted(p for p in workspace.glob("*.unpacked") if p.is_dir())
    if unpacked:
        return unpacked[0]
    return workspace


def _runtime_label(lib: str) -> str | None:
    low = lib.lower()
    for needle, label in _RUNTIME_DLLS.items():
        if needle in low:
            return label
    return None


#: HTML members whose reference tree forms the intra-bundle page graph.
_HTML_EXTS = (".html", ".htm", ".xhtml")

#: Extensions of a RUNNABLE SCENE/MOVIE DOCUMENT — a reference to one is a control transfer between
#: scenes (NAVIGATES), not an asset load (READS). Track-agnostic: web pages, Director/Shockwave movies,
#: Flash movies, VRML/X3D worlds. A leaf asset (cast .cst, image, sound, data) is NOT here → stays READS.
_SCENE_DOC_EXTS = (
    ".html", ".htm", ".xhtml", ".shtml",  # web
    ".dir", ".dxr", ".dcr",               # Director / Shockwave movie
    ".swf",                               # Flash movie (loadMovie boot chain)
    ".wrl", ".wrz", ".x3d", ".x3dv",      # VRML / X3D world
)


def _is_scene_doc(ref: str) -> bool:
    """True when ``ref`` names another runnable scene/movie document (→ NAVIGATES, not READS)."""
    return ref.split("?", 1)[0].rstrip("/").lower().endswith(_SCENE_DOC_EXTS)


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
        re.compile(r"""<(?:embed|object)\b[^>]*\b(?:src|data)\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.INCLUDES,
        "embed/object",
    ),
    (
        re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
        EdgeRelation.LINKS,
        "a href",
    ),
)


def _is_html_member(member: str) -> bool:
    return member.lower().endswith(_HTML_EXTS)


def _add_page_ref_edges(graph: RunGraph, src: str, raw: str, member_set: set[str]) -> None:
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
        member_set,
        src_role=NodeRole.PAGE,
        target_role=lambda t: NodeRole.PAGE if _is_html_member(t) else None,
    )


#: An HTML ``<form …>`` open tag — group 1 is its attribute soup (action=/method= extracted from it).
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']?([a-z]+)""", re.IGNORECASE)
#: Extensions whose bundled member is an executable BACKEND (its source is in the bundle → the analyst
#: can characterize what it does; the eden.garden ``gettext.pl`` case, where the dead server handed
#: back its own Perl source instead of running it).
_BACKEND_SCRIPT_EXTS = (".pl", ".cgi", ".php", ".asp", ".aspx", ".jsp", ".py", ".rb", ".pm")


def _add_form_action_edges(graph: RunGraph, src: str, raw: str, member_set: set[str]) -> None:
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
        if target is None or target not in member_set:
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


def _flag_actionable(graph: RunGraph, src: str, target: str, kind: str, method: str, ref: str) -> None:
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


def _add_backend_call_edges(graph: RunGraph, src: str, text: str, member_set: set[str]) -> None:
    """Type C: a code net-op whose literal argument resolves to a bundled BACKEND member → flag it
    ``actionable='backend-call'`` (generalising the gettext.pl form case to code-invoked backends).
    Plugin-content targets are left to the plugin scan; external URLs to the network pass."""
    for m in _BACKEND_CALL_RE.finditer(text):
        ref = m.group(1) or m.group(2)
        if not ref:
            continue
        target = normalize_local_ref(src, ref)
        if target is None or target not in member_set or target == src:
            continue
        if target.lower().endswith(_PLUGIN_CONTENT_EXTS):
            continue  # plugin content — the plugin-invocation scan owns it
        graph.link(
            src, target, EdgeRelation.SUBMITS, evidence=f"{Path(src).name} calls {ref}", confidence_tier=1
        )
        _flag_actionable(graph, src, target, "backend-call", "call", ref)


def _add_plugin_invocation_edges(graph: RunGraph, src: str, text: str, member_set: set[str]) -> None:
    """Type E: a plugin CONTENT file the work invokes — an ``<embed>``/``<object>``/``<param>`` plugin
    target or a ``DoCmd('load pkg=X')``/``loadMovie("X")`` command → flag it
    ``actionable='plugin-invocation'``. This is the JS->Pulse3D / JS->Flash spine no single static pass
    sees (the eden.garden case: parser.js DoCmds .pwc packages into Pulse3D and LoadMovies .swf audio).
    The analyst judges which runtime, and which loads are load-bearing."""
    for m in _PLUGIN_TARGET_RE.finditer(text):
        ref = m.group(1) or m.group(2)
        if not ref:
            continue
        target = normalize_local_ref(src, ref)
        if target is None or target not in member_set or target == src:
            continue
        graph.link(
            src,
            target,
            EdgeRelation.READS,
            evidence=f"{Path(src).name} plugin-load {ref}",
            confidence_tier=1,
        )
        _flag_actionable(graph, src, target, "plugin-invocation", "plugin-load", ref)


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


def _add_vrml_ref_edges(graph: RunGraph, src: str, text: str, member_set: set[str]) -> None:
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
                RefEdge(relation=relation, ref=url, evidence=f"{Path(src).name} {node} url -> {url}")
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
        member_set,
        src_role=NodeRole.PAGE,
        target_role=lambda t: NodeRole.PAGE if _is_vrml_member(t) else None,
    )


def _add_file_reference_edges(
    graph: RunGraph, kb: IntakeReport, basename_index: dict[str, list[str]], member_set: set[str]
) -> None:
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
        src = match_member(frm, basename_index, member_set)
        if src is None:
            continue  # referrer is not a real bundle member — do not invent a node
        via = str(f.detail.get("via", "") or "reader")
        ref_edges = [
            RefEdge(
                # a reference to ANOTHER scene/movie document is a control transfer (NAVIGATES — the
                # authoring-track analogue of a hyperlink: Director ``go to movie``, Flash ``loadMovie``);
                # a reference to a leaf asset/cast/data file is a READS. The edge carries the semantics.
                relation=EdgeRelation.NAVIGATES if _is_scene_doc(str(ref)) else EdgeRelation.READS,
                ref=str(ref),
                evidence=f"{Path(src).name} references {ref!s} ({via})",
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
            member_set,
            basename_index=basename_index,
            flag_missing=False,
        )


def _add_reads_edges(
    graph: RunGraph, src: str, blob: str, members: list[str], member_set: set[str]
) -> None:
    """Add ``reads`` edges from ``src`` to any OTHER member whose basename appears in ``src``'s text.

    This is the cross-reference that links ``rec208…exe`` -> ``params208.txt``: the exe's strings
    contain the literal filename ``params208.txt`` which matches a real sibling member.

    Routes by target kind (same rule as the findings fold): a matched SCENE/MOVIE document (a Director
    projector's ``front.dir`` boot movie, a movie's sibling ``.dir``/``.swf``) is a control transfer
    (NAVIGATES); a matched data/config/asset is a READS. This is the second ref source (no decompile),
    so a Director boot chain gets typed even when ProjectorRays never ran.
    """
    src_base = Path(src).name.lower()
    for m in members:
        if m == src:
            continue
        base = Path(m).name
        if len(base) < 5:  # too short to be a confident filename reference
            continue
        # Word-boundaried, case-insensitive basename match inside the source's printable text.
        if re.search(r"(?<![\w.])" + re.escape(base) + r"(?![\w])", blob, re.IGNORECASE):
            if base.lower() == src_base:
                continue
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


def _add_network_edges(graph: RunGraph, src: str, blob: str) -> None:
    """Add ``network`` nodes + ``connects`` edges for URLs / hosts / IPs found inside ``src``.

    Every candidate is run through the shared URL hygiene (FIX 3): a stray leading byte is stripped
    (``Bhttp://`` -> ``http://``), the scheme + authority are validated, dotted-numeric VERSION
    tokens (``5.12.01.701``) and literal template variables (``URLTOSERVER``) are rejected — STRUCTURAL
    only. Whether a well-formed domain is a real endpoint or a documentation example is the analyst's
    judgment (``origin=placeholder``), not hygiene; real endpoints (Macromedia Xtras, …) are kept.
    """
    endpoints: list[str] = []
    for raw in _URL_RE.findall(blob):
        cleaned = clean_url(raw)
        if cleaned is not None:
            endpoints.append(cleaned)
    # IPs that are not already inside a captured URL and are not a version token.
    for ip in _IPV4_RE.findall(blob):
        if any(ip in u for u in endpoints) or is_version_dotted(ip) or _looks_like_version(ip):
            continue
        endpoints.append(ip)
    # Bare hosts not already inside a captured URL, validated (real TLD, not a placeholder).
    for raw_host in _HOST_RE.findall(blob):
        host = clean_host(raw_host)
        if host is not None and not any(host in u for u in endpoints):
            endpoints.append(host)
    lines = blob.split("\n")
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
            if "actionable" not in net.detail:
                net.detail["actionable"] = "external-link"
                net.detail["referrer"] = src
                net.detail["method"] = "reach-out"
                net.detail["source_in_bundle"] = False  # external — no local source to read
                site = next((ln.strip() for ln in lines if ep in ln), "")
                if site:
                    net.detail["call_site"] = site[:200]


def _cap_network_nodes(graph: RunGraph, budget: int) -> None:
    """Bound the mined NETWORK endpoints to the most-referenced ``budget``.

    A kept web-archive's URL mining explodes to thousands of endpoints (web-java: 2982 from 1580
    archived pages), each flagged ``important`` — flooding the graph and the analyst's must-read
    list. Keep the ``budget`` most-referenced (by in-degree — the endpoints many members point at
    are the load-bearing ones), drop the tail together with its edges, and LOG the count (no silent
    truncation, per the coverage doctrine). Runs BEFORE pagerank so rank reflects the kept set.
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
    keep = {n.id for n in ranked[:budget]}
    drop = {n.id for n in net if n.id not in keep}
    graph.nodes = [n for n in graph.nodes if n.id not in drop]
    graph.edges = [e for e in graph.edges if e.src not in drop and e.dst not in drop]
    _log.info(
        "run-graph: capped NETWORK nodes at %d (kept most-referenced, dropped %d of %d mined)",
        budget,
        len(drop),
        len(net),
    )


def _looks_like_version(token: str) -> bool:
    """A dotted-quad like ``1.2.3.4`` with no port/path AND all octets < 256 could be a version.

    We keep real endpoints (with a port or path, or a private/routable look) and drop bare
    ``a.b.c.d`` tokens that are obviously version numbers. The native-GL-exe endpoint carries a path
    (``192.168.122.1/?query=``) so it is always kept.
    """
    if "/" in token or ":" in token:
        return False
    parts = token.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    # If any octet exceeds 255 it cannot be an IP; if it is a plausible IP keep it (not a version).
    return all(o <= 9 for o in octets[1:])  # e.g. 1.2.3.4 (tiny) -> probably a version


# ---------------------------------------------------------------------------
# Synthesis: graph -> manifest projection (STRUCTURAL_LOOP.md step 5)
# ---------------------------------------------------------------------------


def project(kb: IntakeReport) -> None:
    """Project ``kb.run_graph`` into the currently-empty manifest fields (DESIGN §6.1). MUTATES kb.

    Populates:
      * ``layers.guest.dependency_graph`` <- ``imports`` + ``reads`` edges;
      * ``layers.guest.runtime``          <- ``runtime`` nodes;
      * ``layers.guest.entry_point``      <- the entry node;
      * ``layers.network.endpoints``      <- ``network`` nodes;
      * ``layers.host.*``                 <- PE/toolchain facts (arch, .NET);
      * ``suggestions`` inputs (runtime nodes feed ``build_suggestions``);
      * ``verdict`` / ``work_kind``       <- a concise deterministic synthesis;
      * dedups ``fidelity_risks``.

    Idempotent: rebuilds the projected fields from the graph each call (so re-projecting after a
    round does not duplicate edges/endpoints).
    """
    graph = kb.run_graph

    # -- guest: entry point + dependency graph (imports + reads) --
    if kb.entry_point is not None:
        kb.layers.guest.entry_point = kb.entry_point.path

    deps: list[Dependency] = []
    by_src: dict[str, list[str]] = {}
    reads_by_src: dict[str, list[str]] = {}
    for e in graph.edges:
        if e.relation is EdgeRelation.IMPORTS:
            by_src.setdefault(e.src, []).append(e.dst)
        elif e.relation is EdgeRelation.READS:
            reads_by_src.setdefault(e.src, []).append(e.dst)
    for src, needs in sorted(by_src.items()):
        # A dependency is CLOSED only when every needed lib actually resolves (bundled / a known
        # runtime / an OS-provided system DLL). An UNKNOWN lib that is none of those is unaccounted
        # for -> the dep stays OPEN, so the done-gate's graph_closed check is no longer vacuous.
        unresolved = any(_needs_unresolved(graph, dst) for dst in needs)
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(needs),
                status="open" if unresolved else "closed",
                evidence="PE/ELF imports (binary_parse)",
            )
        )
    for src, reads in sorted(reads_by_src.items()):
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(reads),
                status="closed",
                evidence="reads referenced member (cross-reference)",
            )
        )
    kb.layers.guest.dependency_graph = deps

    # -- guest: runtime list from runtime nodes + detect_runtime findings --
    # RUNTIME-role graph nodes come from PE-import signals (qtmlclient.dll -> QuickTime, jvm.dll ->
    # Java, …). But the format/extension/magic-byte runtimes named by ``detect_runtime`` (Director
    # from a .dir/RIFX, Java from a .jar/MANIFEST, QuickTime from a .mov/moov) never link to a PE
    # import, so they must be folded in here too — otherwise a Director projector or a Java+
    # QuickTime bundle reports an EMPTY runtime list (FIX 1).
    # REQUIRES-GATE (commodity subtraction). Two structural exclusions, both generic:
    #  (a) a runtime evidenced from a member INSIDE a wrapper/opaque subtree is provided BY the
    #      wrapper (Wine's Mono/.NET, GStreamer, Firefox inside a Wineskin .app) — it is already
    #      represented by the wrapper's single opaque runtime node, not the artwork's own engine.
    #      The wrapper's OWN opaque node (detail['opaque']) is kept.
    #  (b) a runtime whose name is itself a bundled LIBRARY artifact filename (``antlr-2.7.7.jar``)
    #      is a dependency shipped WITH the work — present, not an engine to provision.
    _opaque_roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    runtimes = {
        canon_runtime(str(n.detail.get("runtime") or n.label))
        for n in graph.nodes
        if n.role is NodeRole.RUNTIME
        and (bool(n.detail.get("opaque")) or not _under_any(n.id, _opaque_roots))
    }
    runtimes |= _runtimes_from_findings(kb, _opaque_roots)
    runtimes = {r for r in runtimes if not is_library_artifact_name(r)}
    kb.layers.guest.runtime = sorted(runtimes)

    # -- host: arch / .NET from PE toolchain findings (guest-binary facts inform the host pick) --
    _project_host(kb)

    # -- host: refine the base-VM class from the runtime/host nodes (e.g. Windows + OpenGL -> XP) --
    _project_base_vm(kb)

    # -- network: endpoints from network nodes + endpoint-shaped findings --
    endpoints: list[NetworkEndpoint] = []
    for n in graph.network_nodes():
        endpoints.append(
            NetworkEndpoint(
                url=n.id,
                status=str(n.detail.get("status") or "likely-dead"),
                handling="proxy/serve-from-archive",
            )
        )
    # Judged endpoint findings (the investigator's dead-links, runtime-known phone-homes) carry
    # URLs the graph's content-mining never sees — constructed-at-runtime or catalog-known
    # endpoints have no verbatim string inside any member (live run).
    seen_urls = {e.url for e in endpoints}
    for f in kb.findings:
        if f.layer is not Layer.NETWORK or f.kind != "dead-link":
            continue
        url = str(f.detail.get("url") or "").strip()
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)
        origin = str(f.detail.get("origin") or "")
        if f.detail.get("constructed"):
            origin = (origin + " constructed-at-runtime").strip()
        endpoints.append(
            NetworkEndpoint(
                url=url,
                status=str(f.detail.get("status") or "likely-dead"),
                handling=str(f.detail.get("handling") or "proxy/serve-from-archive"),
                origin=origin,
            )
        )
    kb.layers.network.endpoints = endpoints

    # -- verdict / work_kind: concise deterministic synthesis --
    _project_verdict(kb)

    # -- fidelity risks: seed deterministic heuristics + the runtime-module fidelity_notes, dedup --
    _seed_deterministic_fidelity_risks(kb)
    _seed_catalog_fidelity_risks(kb)
    kb.fidelity_risks = _dedup_fidelity(kb)


#: Substring (lowercased) in a ``detect_runtime`` label -> the canonical runtime name surfaced in
#: ``layers.guest.runtime``. First match wins; an unmatched label is passed through verbatim.
_RUNTIME_CANON: tuple[tuple[str, str], ...] = (
    ("director", "Director/Shockwave"),
    ("shockwave", "Director/Shockwave"),
    ("authorware", "Authorware"),
    ("flash", "Flash"),
    ("quicktime", "QuickTime"),
    ("java", "Java"),
    ("vrml", "VRML/Cosmo"),
    ("cosmo", "VRML/Cosmo"),
    ("x3d", "X3D"),
    ("unity", "Unity Web Player"),
    # "Classic Mac OS" must precede "hypercard": the classic_mac module's label is
    # "Classic Mac OS (forks / HyperCard / carriers)", so a bare "hypercard" substring match would
    # mislabel EVERY classic-Mac work (a PPC APPL application, not a stack) as "HyperCard". A genuine
    # HyperCard stack (.hc → "HyperCard stack", no "mac os" substring) still canonicalizes below.
    ("classic mac", "Classic Mac OS"),
    ("mac os", "Classic Mac OS"),
    ("hypercard", "HyperCard"),
    ("palm os", "Palm OS"),
    (".net", ".NET Framework"),
)


def canon_runtime(label: str) -> str:
    """Map a runtime label OR module_id to its canonical short runtime name — the ONE canonicaliser
    shared by the projection and the behavior-map lift, so a runtime never splits into several
    ``depends-on`` nodes ("director" / "Macromedia/Adobe Director & Shockwave" / "classic_mac" /
    "Classic Mac OS (forks / HyperCard / carriers)" all collapse). Underscores are treated as spaces
    so a module_id (``classic_mac``) matches the same needle as its display name. Unmatched → verbatim.
    """
    low = label.lower().replace("_", " ")
    for needle, canon in _RUNTIME_CANON:
        if needle in low:
            return canon
    return label


#: Backwards-compatible private alias (older call sites).
_canon_runtime = canon_runtime


def _runtimes_from_findings(kb: IntakeReport, opaque_roots: list[str] | None = None) -> set[str]:
    """Canonical runtime names from ``detect_runtime`` ``runtime`` findings (extension/magic/applet).

    These are the legacy-art runtimes that are named by FORMAT, not by a PE import — Director
    (.dir/RIFX), Java (.jar/MANIFEST/CAFEBABE), QuickTime (.mov/moov), Flash, Authorware, VRML —
    so they never appear as a RUNTIME graph node and would otherwise be lost (FIX 1).

    ``opaque_roots`` (requires-gate): a runtime finding whose source member sits inside a wrapper/
    opaque subtree is the wrapper's internal engine (provided by the wrapper), not the artwork's —
    skip it so a Wineskin prefix's Mono/GStreamer/Firefox don't inflate the "requiring …" list.
    """
    roots = opaque_roots or []
    out: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        if f.target_path and _under_any(f.target_path, roots):
            continue
        label = str(f.detail.get("runtime") or "")
        if label:
            out.add(_canon_runtime(label))
    return out


def _project_host(kb: IntakeReport) -> None:
    host = kb.layers.host
    is_pe = False
    is_dotnet = False
    machine: object = None
    for f in kb.findings:
        if f.kind == "toolchain" and f.detail.get("format") == "pe":
            is_pe = True
            is_dotnet = is_dotnet or bool(f.detail.get("is_dotnet"))
            machine = f.detail.get("machine") or machine
    if is_pe:
        if host.base_os is None:
            host.base_os = "windows"
        if host.arch is None:
            # PE machine 0x14c = i386, 0x8664 = x64.
            if machine in (0x14C, 332):
                host.arch = "x86"
            elif machine in (0x8664, 34404):
                host.arch = "x64"
    if is_dotnet and ".NET Framework" not in kb.layers.guest.runtime:
        kb.layers.guest.runtime = sorted({*kb.layers.guest.runtime, ".NET Framework"})


def _imported_dlls(kb: IntakeReport) -> set[str]:
    """All DLL/library names (lowercased basenames) imported by the work's binaries."""
    dlls: set[str] = set()
    for f in kb.findings:
        if f.kind != "dependency":
            continue
        needs = f.detail.get("needs")
        if isinstance(needs, list):
            dlls.update(Path(str(n)).name.lower() for n in needs)
    return dlls


def _imported_functions(kb: IntakeReport) -> set[str]:
    """All imported function names (lowercased) across the work's PE binaries (from binary_parse)."""
    funcs: set[str] = set()
    for f in kb.findings:
        imports = f.detail.get("imports")
        if isinstance(imports, dict):
            for fn_list in imports.values():
                if isinstance(fn_list, list):
                    funcs.update(str(fn).lower() for fn in fn_list)
    return funcs


#: Runtime module id → PLATFORM family (the axis the MODULE owns; the ERA comes from metadata). A
#: browser/plugin runtime replays in a period (or modern) browser; a native/engine runtime replays
#: on a period Windows; classic-Mac/HyperCard on Mac; DOS in DOSBox. Kept separate from the era so
#: ``platform x year`` composes the base VM (DESIGN §9.1 — the conservator's period prior).
_MODULE_FAMILY: dict[str, str] = {
    "modern_web": "browser",
    "web_html": "browser",
    "firefox_extension": "browser",
    "flash": "browser",
    "pulse3d": "browser",
    "vrml_x3d": "browser",
    "quicktime": "browser",
    "java": "browser",  # applet/web-era default; a bare desktop JAR falls through to the era bands
    "safari_extension": "osx",
    "native_pe": "windows",
    "dotnet": "windows",
    "director": "windows",
    "authorware": "windows",
    "scummvm_engine": "windows",
    "unity": "windows",
    "dos": "dos",
    "classic_mac": "mac",
    "hypercard": "mac",
}

#: When a work spans families (e.g. a browser+Safari extension), the era is banded off the PRIMARY
#: (most-modern-capable) family; the composition conflict flag already records the multi-target nature.
_FAMILY_PRIORITY: tuple[str, ...] = ("browser", "windows", "osx", "mac", "dos")


def _platform_family(kb: IntakeReport) -> str | None:
    """The PLATFORM family across the dispatched runtime modules (era-agnostic), or None."""
    fams = {
        _MODULE_FAMILY[mid]
        for f in kb.findings
        if f.kind == "runtime"
        and isinstance((mid := str(f.detail.get("module_id") or "")), str)
        and mid in _MODULE_FAMILY
    }
    for fam in _FAMILY_PRIORITY:
        if fam in fams:
            return fam
    return None


def _context_year(kb: IntakeReport) -> int | None:
    """The conservator's period prior: the earliest 4-digit year in the HUMAN ``year`` finding.

    Accepts a bare year, a range ('2011-2012'), or free text ('c. 2010'); the EARLIEST year is the
    authoring era. Returns None when no year context was supplied.
    """
    for f in kb.findings:
        if f.kind != "year":
            continue
        raw = str(f.detail.get("year") or f.summary or "")
        years = [int(y) for y in re.findall(r"(?:19|20)\d{2}", raw)]
        if years:
            return min(years)
    return None


def _era_base_vm(family: str, year: int) -> str | None:
    """Combine PLATFORM family x ERA (year) → a base-VM class. The period prior, made concrete."""
    if family == "dos":
        return "dosbox"
    if family in ("mac", "osx"):
        return "mac-os-9" if year < 2001 else "osx-legacy"
    if family == "browser":
        # A period browser replays on its era's desktop OS; only a contemporary work wants modern.
        if year >= 2017:
            return "modern-browser"
        if year >= 2009:
            return "windows-7"
        if year >= 2001:
            return "windows-xp"
        return "windows-98"
    if family == "windows":
        if year < 1996:
            return "windows-3.1"
        if year < 2001:
            return "windows-98"
        if year <= 2008:
            return "windows-xp"
        return "windows-7"
    return None


def _project_base_vm(kb: IntakeReport) -> None:
    """Refine ``layers.host.base_os`` into a base-VM CLASS from the runtime/host nodes (DESIGN §6.3).

    A bare ``windows`` from the PE header is sharpened to a concrete base-VM class using the
    deterministic runtime evidence — e.g. Windows + OpenGL/DirectX-era graphics (a classic
    late-90s/2000s native GL artwork) -> ``windows-xp`` (the Win-XP-class base VM rvmc would pick).
    Only refines a generic/empty value; a HUMAN-supplied or already-specific ``base_os`` is kept.
    """
    host = kb.layers.host
    # A specific pick (already a class, e.g. 'windows-xp', or a human prior) is left untouched.
    if host.base_os and host.base_os not in ("windows", "windows-nt"):
        return

    # PERIOD METADATA drives the ERA (DESIGN §9.1). The runtime module knows the PLATFORM (browser /
    # Windows / Mac / DOS); the conservator usually knows the YEAR from the artwork description — and
    # that period, NOT the module's era_os_hint default, decides which VM the work runs in. A 2011
    # Chrome extension is a period-2011 browser, not "modern". The human year beats the catalog era
    # default here; an explicit human base_os (the guard above) still outranks the year.
    year = _context_year(kb)
    if year is not None:
        family = _platform_family(kb)
        era_pick = _era_base_vm(family, year) if family else None
        if era_pick is not None:
            host.base_os = era_pick
            host.base_vm_rationale = (
                f"conservator year {year} + {family} platform → {era_pick} "
                "(period metadata beats the module era default; DESIGN §9.1)"
            )
            return

    # When the PE header gave no base_os (e.g. a Java/QuickTime/Director bundle with no own PE), take
    # the most-specific base_vm the runtime-module dispatcher computed from its era_os_hint — so a
    # Director/QuickTime/Java work still gets a concrete base-VM class (catalog-driven, no LLM).
    if host.base_os is None:
        catalog_pick = _catalog_base_vm(kb)
        if catalog_pick is not None:
            host.base_os = catalog_pick
            host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)
        return

    dlls = _imported_dlls(kb)
    runtimes = {r.lower() for r in kb.layers.guest.runtime}
    gl = "opengl32.dll" in dlls or any("opengl" in r for r in runtimes)
    directx = any(d.startswith("d3d") or d == "ddraw.dll" for d in dlls) or any(
        "directx" in r or "directdraw" in r for r in runtimes
    )
    director_flash = any(
        k in r for r in runtimes for k in ("director", "shockwave", "flash", "quicktime")
    )
    if gl or directx or director_flash:
        # Native GL/DirectX or Director/Flash-era Windows work -> the Win-XP-class base VM.
        host.base_os = "windows-xp"
        host.base_vm_rationale = (
            "Windows + "
            + ", ".join(
                t
                for t, on in (
                    ("OpenGL", gl),
                    ("DirectX/DirectDraw", directx),
                    ("Director/Flash/QuickTime-era runtime", director_flash),
                )
                if on
            )
            + " -> Win-XP-class base VM (peak compatibility for the era)"
        )
        return

    # No graphics-era DLL/runtime sharpened the bare ``windows`` (e.g. pefile couldn't read the
    # import table of a packed/corrupt PE, or it degraded) — fall back to the concrete base-VM class
    # the runtime-module dispatcher already computed from each module's ``era_os_hint`` (native_pe ->
    # windows-xp). This keeps base_vm populated end-to-end even when the DLL evidence is unavailable,
    # so a Windows work never silently reports a bare ``windows`` when the catalog knows the class.
    catalog_pick = _catalog_base_vm(kb)
    if catalog_pick is not None:
        host.base_os = catalog_pick
        host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)


def _catalog_base_vm_rationale(kb: IntakeReport, pick: str) -> str:
    """The rationale line for a catalog-driven base-VM pick — names the platform evidence when the
    pick came from the classic-Mac override rather than a module's era default."""
    if pick.startswith("mac"):
        mac_evidence = _classic_mac_evidence(kb)
        if mac_evidence is not None:
            return (
                f"classic-Mac platform evidence ({mac_evidence}) → {pick} "
                "(platform overrides the runtime module's era_os_hint default)"
            )
    return f"runtime-module era_os_hint → {pick} (supply-the-engine base VM)"


#: Base-VM specificity rank (latest/most-specific wins) — mirrors the dispatcher's composition rule.
_BASE_VM_RANK: dict[str, int] = {
    "dosbox": 1,
    "windows-3.1": 1,
    "mac-os-9": 2,
    "windows-98": 2,
    "windows-xp": 3,
    "windows-7": 4,
    # MODERN tier — a modern web / Electron work (modern_web → modern-browser) or a legacy Safari
    # extension (safari_extension → osx-legacy, period OS X, NOT classic Mac) outranks the period
    # Windows defaults, so a co-firing web_html hub can't drag it back to windows-xp.
    "osx-legacy": 5,
    "modern-browser": 6,
}


#: A generic (OS-agnostic) catalog ``base_vm`` → the concrete replay base VM a deterministic run
#: should still suggest. The JVM / Flash / VRML are OS-agnostic by design (catalog ``any`` /
#: ``any-browser``), so when NOTHING more specific co-occurs the projection must NOT collapse to
#: None (the P0 regression: a pure-Java work reported ``base_vm = None``). The Win-XP-class VM is
#: the dominant period replay host for desktop JREs / browser-plugin runtimes of this art's era.
_GENERIC_BASE_VM_FALLBACK: dict[str, str] = {
    "any": "windows-xp",  # desktop JRE era — the JRE-era base for a Java-bundled work's launcher.jar
    "any-browser": "windows-xp",  # period browser + plug-in (Flash/applet/VRML) replay host
}


def _catalog_base_vm(kb: IntakeReport) -> str | None:
    """The most-specific ``base_vm`` across the dispatcher's ``runtime`` findings (DESIGN §6.3).

    Each runtime Finding carries ``detail.base_vm`` from its catalog ``era_os_hint``. A concrete
    class is preferred and the latest-required wins (Java+QuickTime → windows-xp; native_pe XP +
    dotnet Win7 → windows-7). When the ONLY picks are generic/OS-agnostic (``any``/``any-browser``,
    e.g. a pure-Java or pure-Flash work) we DO NOT return None — that was the P0 regression that left
    ``suggestions.base_vm`` empty for a pure-Java work. Instead a generic pick resolves to its concrete
    period replay base (the JRE-era / browser-era Win-XP-class VM) so every dispatched runtime lands
    a base VM.
    """
    concrete: list[str] = []
    generic: list[str] = []
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        bv = f.detail.get("base_vm")
        if not (isinstance(bv, str) and bv):
            continue
        if bv in _GENERIC_BASE_VM_FALLBACK:
            generic.append(_GENERIC_BASE_VM_FALLBACK[bv])
        else:
            concrete.append(bv)
    # PLATFORM overrides ERA (live run): a module's ``era_os_hint`` default is a
    # per-runtime era guess (director → windows-xp), but the CARRIER evidence knows the platform.
    # When the bundle carries classic-Mac evidence (resource forks / Mac wrappers / 68k-PPC
    # binaries / STAK stacks), the mac-era base wins over any Windows-default era hint — otherwise
    # a Mac-projector Director work is suggested a Windows XP VM it never ran on.
    mac_evidence = _classic_mac_evidence(kb)
    if mac_evidence is not None:
        mac_picks = [p for p in concrete if p.startswith("mac")]
        return max(mac_picks, key=lambda p: _BASE_VM_RANK.get(p, 0)) if mac_picks else _MAC_ERA_BASE
    picks = concrete or generic
    if not picks:
        return None
    return max(picks, key=lambda p: _BASE_VM_RANK.get(p, 0))


#: The classic-Mac-era replay base VM (SheepShaver/QEMU class — catalog ``classic_mac``/
#: ``hypercard`` ``era_os_hint.base_vm``).
_MAC_ERA_BASE = "mac-os-9"

#: Classic-Mac CARRIER labels as emitted by the deterministic parsers (``mac_resource`` /
#: the hypercard deep reader): a wrapper/fork format only a classic-Mac work ships in.
_MAC_CARRIER_LABELS = frozenset({"appledouble", "applesingle", "macbinary", "binhex", "rsrc"})

#: Classic-Mac CPU architectures (``mac_resource`` ``detail.arch``).
_MAC_ARCHES = frozenset({"68k", "ppc"})


def _classic_mac_evidence(kb: IntakeReport) -> str | None:
    """Deterministic evidence that the work is a classic-Mac PLATFORM work — or ``None``.

    Evidence-driven and runtime-agnostic (works for a Director Mac projector, a HyperCard stack, a
    bare fork carrier — never keyed to one module): structure-level ``fork_carriers``,
    ``fork-carrier`` findings, a finding whose ``detail.carrier``/``detail.arch`` names a mac
    wrapper or 68k/PPC binary, or any dispatched runtime whose own catalog ``base_vm`` is mac-era.
    Returns a short evidence string (for the base-VM rationale) when the signal exists.
    """
    if kb.structure.fork_carriers:
        return f"{len(kb.structure.fork_carriers)} resource-fork carrier(s) in structure"
    for f in kb.findings:
        if f.kind == "fork-carrier":
            return f"fork-carrier finding: {f.summary[:100]}"
        carrier = str(f.detail.get("carrier") or "").lower()
        if carrier in _MAC_CARRIER_LABELS:
            return f"classic-Mac carrier '{carrier}' ({f.source_tool})"
        arch = str(f.detail.get("arch") or "").lower()
        if arch in _MAC_ARCHES:
            return f"classic-Mac {arch} binary ({f.source_tool})"
        if f.kind == "runtime" and str(f.detail.get("base_vm") or "").startswith("mac"):
            return f"mac-era runtime module '{f.detail.get('module_id')}'"
    return None


def _seed_deterministic_fidelity_risks(kb: IntakeReport) -> None:
    """Seed ``fidelity_risks`` where a DETERMINISTIC heuristic clearly applies (DESIGN §6.1 / §3A).

    So identity-defining risks exist even in ``--no-llm`` mode (the static rounds are the verifier):
      * full-screen OpenGL/DirectX  -> CRT-vs-LCD display risk (host) — an LCD flattens the look;
      * WINMM ``timeGetTime`` + a GUI loop -> timing/frame-rate risk (guest) — modern HW runs too
        fast (the documented Flanagan ``[phage]`` failure mode).
    Idempotent: ``project`` dedups by (layer, property), so re-seeding each round never duplicates.
    """
    dlls = _imported_dlls(kb)
    funcs = _imported_functions(kb)
    runtimes = {r.lower() for r in kb.layers.guest.runtime}
    ep = kb.entry_point
    ep_name = Path(ep.path).name.lower() if ep is not None else ""
    is_gui = ep is not None and "gui" in ep.kind
    gl = "opengl32.dll" in dlls or any("opengl" in r for r in runtimes)
    directx = any(d.startswith("d3d") or d == "ddraw.dll" for d in dlls)
    full_screen = "full_screen" in ep_name or "fullscreen" in ep_name

    # Display risk: full-screen GL/DirectX rendering was designed for a CRT; LCD flattens it.
    if (gl or directx) and (full_screen or is_gui):
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.HOST,
                property="display (CRT vs LCD)",
                note=(
                    "full-screen "
                    + ("OpenGL" if gl else "DirectX")
                    + " rendering was designed for a CRT; an LCD flattens the intended look"
                ),
                evidence=(
                    f"imports {'opengl32.dll' if gl else 'd3d/ddraw'}"
                    + (f"; entry point {ep_name} (full-screen)" if full_screen else "")
                ),
            )
        )

    # Timing risk: WINMM timeGetTime + a GUI loop -> playback speed is identity-defining.
    has_winmm = "winmm.dll" in dlls
    has_timing_fn = any("timegettime" in fn or "timebeginperiod" in fn for fn in funcs)
    if (has_winmm or has_timing_fn) and is_gui:
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.GUEST,
                property="frame-rate/timing",
                note=(
                    "WINMM high-resolution timer drives a GUI loop; playback speed is "
                    "identity-defining — modern HW may run it too fast (cf. Flanagan [phage])"
                ),
                evidence="imports WINMM.dll"
                + (" (timeGetTime/timeBeginPeriod)" if has_timing_fn else ""),
            )
        )


def _seed_catalog_fidelity_risks(kb: IntakeReport) -> None:
    """Fold the dispatcher's ``fidelity_risk`` Findings (from module ``fidelity_notes``) into the
    manifest's ``fidelity_risks`` (DESIGN §6.1). Idempotent: ``project`` dedups by (layer, property).
    """
    for f in kb.findings:
        if f.kind != "fidelity_risk":
            continue
        risk = str(f.detail.get("risk") or f.summary)
        prop = str(f.detail.get("property") or risk)[:80]
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=f.layer,
                property=prop,
                note=risk,
                evidence=f.evidence,
            )
        )


#: Entry-kind → work_kind: the broadened controlled conservation vocabulary (2026-07-23). Keyed on the
#: deterministic entry-point ``kind`` (see the entry_point resolvers). The native branch below splits
#: further on whether a runtime must be provisioned. Keep in sync with the resolvers' emitted kinds.
_WORK_KIND: dict[str, str] = {
    "browser-extension": "browser-extension",
    "flash-movie": "flash-interactive",
    "director-movie": "director-shockwave",
    "hypercard-stack": "hypercard-stack",
    "classic-mac-app": "classic-mac-application",
    "jar": "java-application",
    "web-applet-host": "java-applet",
    "web-page": "web/interactive",
    "node-package": "web/interactive",
    "html": "web/interactive",
}
#: Entry kinds that are a launchable NATIVE binary (or a launcher pointing at one): mapped to
#: ``native-executable`` when self-contained, ``runtime-dependent-application`` when a runtime bundles.
_NATIVE_ENTRY_KINDS: tuple[str, ...] = (
    "windows-gui", "windows-exe", "windows-autorun", "desktop-exec", "executable-guess",
)


def _work_kind_for(kind: str, runtimes: list[str]) -> str:
    """Broadened controlled work_kind from the entry-point ``kind`` (+ whether a runtime is bundled).
    Generic taxonomy, not set-fit to one work: an unmapped kind falls to ``interactive-multimedia``."""
    mapped = _WORK_KIND.get(kind)
    if mapped is not None:
        return mapped
    if kind in _NATIVE_ENTRY_KINDS or kind.startswith("elf") or "windows" in kind or "exe" in kind:
        return "runtime-dependent-application" if runtimes else "native-executable"
    return "interactive-multimedia"


def _project_verdict(kb: IntakeReport) -> None:
    ep = kb.entry_point
    runtimes = kb.layers.guest.runtime
    n_net = len(kb.layers.network.endpoints)
    if ep is None:
        if not kb.verdict:
            kb.verdict = "Unresolved bundle — no deterministic entry point found"
        return
    kind = ep.kind
    rt = f" requiring {', '.join(runtimes)}" if runtimes else ""
    net = f"; reaches {n_net} network endpoint(s)" if n_net else ""
    kb.verdict = f"{kind} launched by {Path(ep.path).name}{rt}{net}".strip()
    if not kb.work_kind:
        kb.work_kind = _work_kind_for(kind, runtimes)


def _dedup_fidelity(kb: IntakeReport) -> list:  # type: ignore[type-arg]
    seen: set[tuple[Layer, str]] = set()
    out = []
    for fr in kb.fidelity_risks:
        key = (fr.layer, fr.property)
        if key in seen:
            continue
        seen.add(key)
        out.append(fr)
    return out


# ---------------------------------------------------------------------------
# Reasoner ranking hook (degrades gracefully — STRUCTURAL_LOOP.md step 3)
# ---------------------------------------------------------------------------


def rank_nodes(graph: RunGraph, ranked_ids: list[str] | None) -> None:
    """Mark the Reasoner's prioritized node ids ``important`` (MUTATES graph).

    Deterministic ranking (entry node + ``reads``/``connects`` targets) already set ``important``
    in :func:`build_run_graph`; this LAYERS the model's prioritization on top. When ``ranked_ids``
    is ``None`` / empty (no model, or a stub), the deterministic ranking stands alone — graceful
    degradation (STRUCTURAL_LOOP.md: "degrade gracefully if the model is unavailable").
    """
    if not ranked_ids:
        return
    for node_id in ranked_ids:
        node = graph.get(node_id)
        if node is not None:
            node.important = True


def deep_read_targets(graph: RunGraph, top_n: int) -> list[str]:
    """The top-N important, not-yet-deep-read node ids to run deep tools over (the read-list).

    Ranks config/data/network ahead of binaries for the TEXT deep-read (the Ghidra binary deep-read
    is the follow-up seam). Excludes nodes already ``deep_read`` (dedup — a node is read once).
    """
    text_first = {NodeRole.CONFIG: 0, NodeRole.DATA: 1, NodeRole.NETWORK: 2}
    candidates = [
        n for n in graph.important_nodes() if not n.deep_read and not n.id.startswith("__")
    ]
    candidates.sort(key=lambda n: (text_first.get(n.role, 9), n.id))
    return [n.id for n in candidates[:top_n]]


def network_edges_resolved_or_flagged(graph: RunGraph) -> bool:
    """Graph-completeness sub-check (STRUCTURAL_LOOP.md done-gate): every ``network`` node has a
    status (resolved or explicitly flagged ``likely-dead``). Always true once nodes carry a status.
    """
    return all(n.detail.get("status") for n in graph.network_nodes())


__all__ = [
    "build_run_graph",
    "deep_read_targets",
    "network_edges_resolved_or_flagged",
    "project",
    "rank_nodes",
]
