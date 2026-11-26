"""Deterministic RunGraph builder (STRUCTURAL_LOOP.md step 2).

PURE domain logic: reads the accumulated ``IntakeReport`` (its findings + workspace tree) and
constructs the :class:`~autopsy.domain.runtime_graph.RunGraph`. NO framework import (charter:
``domain/`` stays framework-free); the filesystem is read read-only for cross-reference scanning (a
workspace path is passed in, never a queue/HTTP/boto3).

The build is fully deterministic — it does NOT need the LLM. The Reasoner only RANKS nodes on top of
this (``rank_nodes`` accepts a ranked id list and degrades gracefully when absent).

Build (STRUCTURAL_LOOP.md):
  1. entry node + ``entry-of`` from the resolved entry point;
  2. ``imports`` edges -> ``dll``/``runtime`` nodes from ``binary_parse`` dependency findings;
  3. ``reads`` edges from CROSS-REFERENCES — member filenames/paths that appear inside another
     member (this is what links ``rec208…exe`` -> ``params208.txt``);
  4. ``connects`` edges -> ``network`` nodes from URLs/hosts found inside members;
  5. ``contains`` edges from archive unpack.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from autopsy.domain.graph._common import _XREF_MAX_BYTES, _log, _under_any
from autopsy.domain.graph.edges import (
    _add_backend_call_edges,
    _add_file_reference_edges,
    _add_form_action_edges,
    _add_network_edges,
    _add_page_ref_edges,
    _add_plugin_invocation_edges,
    _add_reads_edges,
    _add_vrml_ref_edges,
    _build_reads_basename_index,
    _cap_network_nodes,
    _classify_all_endpoints,
    _dependency_resolution,
    _is_html_member,
    _is_vrml_member,
    _runtime_label,
    _vrml_text,
    is_cruft_member,
)
from autopsy.domain.graph.metrics import _mark_reachability, _pagerank
from autopsy.domain.macho import macho_kind
from autopsy.domain.media_payload import media_container_of, media_text_chunks
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import IntakeReport
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.scoping import WORK_PROVIDED_KINDS, detect_opaque_subtrees


def _resolve_opaque(kb: IntakeReport, members: list[str]) -> list[Any]:
    """The RESOLVED opaque subtrees for the graph: the scoping phase's records
    (``kb.opaque_subtrees`` where ``opaque``) if it ran, else the deterministic detector's
    high-confidence ``auto`` runtimes (the no-scope-phase / direct-call fallback). Both element
    types expose ``root``/``label``/``kind``/``member_count``/``reason``."""
    records = [r for r in kb.opaque_subtrees if r.opaque]
    if records:
        return records
    return [s for s in detect_opaque_subtrees(members) if s.auto]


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


def _is_decompile_container(member: str) -> bool:
    """A decompilable container by extension — never an AppleDouble ``._name`` sidecar, which
    inherits its data fork's extension but holds only Finder info + the resource fork."""
    p = Path(member)
    return p.suffix.lower() in _DECOMPILE_CONTAINER_EXTS and not p.name.startswith("._")


#: Binary container formats whose ``dependency`` findings are REAL linkage (PE/ELF/Mach-O imports,
#: .NET AssemblyRef). A ``dependency`` finding without one of these (e.g. ``media_info``'s codec list)
#: is a content-type fact, not a graph dependency, and is NOT folded into the dependency_graph (FIX 2).
#: ``managed-pe`` = the .NET reader's AssemblyRef/framework deps (``reason/dotnet.py``) — folding it
#: wires the whole managed assembly-reference graph into reachability/orphan/graph_closed.
_BINARY_FORMATS = frozenset(
    {"pe", "elf", "macho", "mach-o", "mach_o", "coff", "pe32", "pe32+", "managed-pe"}
)

_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")


# ---------------------------------------------------------------------------
# Node-role classification (deterministic, by extension/magic)
# ---------------------------------------------------------------------------


def _role_for_member(rel: str) -> NodeRole:
    suffix = Path(rel).suffix.lower()
    if suffix in (".exe", ".dll", ".so", ".dylib", ".ocx", ".sys", ".com", ".scr"):
        return NodeRole.BINARY if suffix in (".exe", ".com", ".scr") else NodeRole.DLL
    if suffix in _ARCHIVE_EXTS:
        return NodeRole.ARCHIVE
    if suffix in _CONFIG_EXTS:
        return NodeRole.CONFIG
    if suffix in _ASSET_EXTS:
        return NodeRole.ASSET
    return NodeRole.DATA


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


def _head(path: Path, n: int) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _digest_member(path: Path, sidecar: Path | None = None) -> str:
    """sha256 of a member's bytes (streamed, so a large asset never loads whole), or '' on error.

    Content identity: byte-identical copies of a file (the same patch shipped in several folders)
    share a digest, so the report graph can fold them into one node; a same-named file with different
    bytes gets a different digest and stays a distinct node (a different version, not a copy). A
    folded AppleDouble ``sidecar`` (resource fork + Finder info) is part of the file, so it is hashed
    too: two same-named files with one data fork but different resource forks are not copies."""
    h = hashlib.sha256()
    try:
        for part in (path, sidecar):
            if part is None:
                continue
            if part is sidecar:
                h.update(b"\0appledouble\0")
            with part.open("rb") as fh:
                while chunk := fh.read(1 << 20):
                    h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _sidecar_fork(member: str, present: set[str]) -> str | None:
    """The data fork ``member`` is the AppleDouble ``._name`` sidecar of, if that fork is a member."""
    head, _, name = member.rpartition("/")
    if not name.startswith("._") or len(name) <= 2:
        return None
    fork = f"{head}/{name[2:]}" if head else name[2:]
    return fork if fork in present else None


def _fold_sidecars(members: list[str]) -> tuple[list[str], dict[str, str]]:
    """Fold every AppleDouble ``._name`` sidecar whose data fork is a member INTO that member: it IS
    the file's resource fork + Finder info, not a file of its own, and as its own node a classic-Mac
    disc doubles its node count (1,178 of 2,363 members on one disc, 1,739 of 3,767 on another).
    Lossless: the standing node lists it under ``detail["folded"]`` and its strings are scanned as
    that member's references. Returns ``(members without folded sidecars, data fork -> sidecar)``."""
    present = set(members)
    sidecar = {fork: m for m in members if (fork := _sidecar_fork(m, present)) is not None}
    folded = set(sidecar.values())
    return [m for m in members if m not in folded], sidecar


def _budget_members(members: list[str], budget: int, kb: IntakeReport) -> list[str]:
    """Trim ``members`` to ``budget`` for the graph seeding backstop, ALWAYS keeping the entry point
    and every decompilable container, then filling with the SHALLOWEST remaining members (closest to
    the bundle root — most likely the artwork's own files, not buried dependency leaves)."""
    keep: set[str] = set()
    if kb.entry_point is not None:
        keep.add(kb.entry_point.path)
    keep |= {m for m in members if _is_decompile_container(m)}
    for m in sorted(members, key=lambda x: (x.count("/"), x)):
        if len(keep) >= budget:
            break
        keep.add(m)
    return [m for m in members if m in keep]


def _ext_kind(member: str) -> str:
    """The coverage-ledger kind of a member: its lower-cased extension, or ``(none)``."""
    return Path(member).suffix.lower() or "(none)"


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
    # Fold AppleDouble sidecars into their data fork BEFORE the budget, so it is spent on files.
    members, sidecar_of = _fold_sidecars(members)
    if sidecar_of:
        _log.info(
            "run-graph: folded %d AppleDouble sidecar(s) into their data fork", len(sidecar_of)
        )
    # Backstop cap: even after scoping, an un-confirmed huge tree can exceed the budget; seed at most
    # node_budget member nodes, ALWAYS keeping the entry point + decompilable containers, and record
    # what was left out BY KIND (graph.ungraphed -> the coverage ledger), never a silent truncation.
    if node_budget and node_budget > 0 and len(members) > node_budget:
        total = len(members)
        budgeted = set(_budget_members(members, node_budget, kb))
        for m in members:
            if m not in budgeted:
                kind = _ext_kind(m)
                graph.ungraphed[kind] = (
                    graph.ungraphed.get(kind, 0) + 1 + (sidecar_of.pop(m, None) is not None)
                )
        members = [m for m in members if m in budgeted]
        _log.warning(
            "run-graph: member nodes capped at %d of %d (node_budget) — not graphed by kind: %s",
            node_budget,
            total,
            ", ".join(
                f"{k} {v}" for k, v in sorted(graph.ungraphed.items(), key=lambda kv: -kv[1])
            ),
        )
    # The ONE canonical id space + resolver for this build — folds absolute / .unpacked / from::rel /
    # basename inputs to the canonical member id (see domain/member_id.py). Replaces the four divergent
    # exact→basename resolvers that caused the orphan/duplicate-node class of bug (docs/design H3/P1).
    # A folded sidecar resolves to its data fork's node.
    midx = MemberIndex(members, aliases={sc: m for m, sc in sidecar_of.items()})

    # --- 1. entry node + entry-of ---
    entry_id: str | None = None
    if kb.entry_point is not None:
        # Reconcile the entry-point path to the REAL member id: the entry_point tool and the member
        # scan can root their relative paths differently when a bundle wraps content in a top-level
        # dir (entry='index.html' vs member='sub/index.html'). Without this the entry node is a
        # phantom disconnected from its edges, so reachability roots at nothing and EVERYTHING is an
        # orphan (a Flash net-art case: entry resolved but most members still orphaned). Match by exact-then-basename.
        entry_id = midx.resolve(kb.entry_point.path) or kb.entry_point.path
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
    # function-level: the static-tools package self-registers every tool on import, and one of
    # those imports this package back — a module-level import here is a cycle.
    from autopsy.readers.hyperstudio import looks_like_hyperstudio_stack
    from autopsy.static.tools.amiga import hunk_kind
    from autopsy.static.tools.director_cast import looks_like_director_container

    for m in members:
        node = graph.upsert(m, _role_for_member(m), label=Path(m).name)
        if m in sidecar_of:
            node.detail["folded"] = [sidecar_of[m]]
        # Content digest (sha256 of the member's bytes) — lets the report graph fold byte-identical
        # copies (same patch in several folders) into one node and keep same-name/different-bytes
        # versions apart. Computed here, at the one place a member becomes a node; best-effort.
        if scan_root is not None:
            mp = _resolve_member_path(scan_root, m)
            if mp is not None:
                sc = sidecar_of.get(m)
                node.digest = _digest_member(mp, scan_root / sc if sc is not None else None)
                # AmigaDOS carries NO extension by convention, so a HUNK program seeds as a DATA node
                # and the deep-read phase (which routes by role) would never send it to a decompiler.
                # The magic is definitive — promote it to BINARY + important so it reaches one, the
                # same escape hatch _DECOMPILE_CONTAINER_EXTS gives extension-bearing containers.
                # A HyperStudio stack is the same case: extension-less on a Mac disc, recognised by
                # its header, and the only place the work's cards and button links can be read. So is
                # a Mac OS X bundle's code: Contents/MacOS/<CFBundleExecutable> has no extension, only
                # the Mach-O magic says it is the bundle's executable. And a Director movie named
                # without ``.dir`` (``3:1_Book``) is found by its RIFX codec / Finder type.
                if node.role is NodeRole.DATA and (
                    hunk_kind(mp) == "executable"
                    or looks_like_hyperstudio_stack(str(mp))
                    or macho_kind(_head(mp, 8))
                    or looks_like_director_container(str(mp))
                ):
                    node.role = NodeRole.BINARY
                    node.important = True
        # Runtime-specific decompilable containers (Director casts, Java/Flash bundles) are
        # deep-read TARGETS even though their role is ASSET (a ``.dir`` is not a PE) — mark them
        # important so the deep-read phase routes them to ProjectorRays/JADX (analysis-arsenal §2).
        if _is_decompile_container(m):
            node.important = True

    # --- seed ONE opaque node per collapsed vendored-runtime subtree (not important — a dependency
    # to provision in the VM, not artwork logic to read) ---
    for sub in opaque:
        graph.upsert(
            sub.root,
            NodeRole.RUNTIME,
            label=f"{sub.label} ("
            + ("work-provided" if sub.kind in WORK_PROVIDED_KINDS else "opaque dependency")
            + f" — {sub.member_count} files)",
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
        src = midx.resolve(frm) or frm
        graph.upsert(src, NodeRole.BINARY, label=Path(src).name)
        for lib in needs:
            lib_s = str(lib)
            runtime = _runtime_label(lib_s)
            role = NodeRole.RUNTIME if runtime else NodeRole.DLL
            # Stamp how the lib resolves so ``project`` can mark unresolved deps OPEN (else every
            # imports edge is unconditionally "closed" and the done-gate's graph_closed is vacuous).
            detail: dict[str, object] = {"resolution": _dependency_resolution(lib_s, runtime, midx)}
            if runtime:
                detail["runtime"] = runtime
            graph.upsert(lib_s, role, label=lib_s, detail=detail)
            graph.link(src, lib_s, EdgeRelation.IMPORTS, evidence=f.evidence)

    # --- 2b. reads edges from the deep-readers' file-reference findings (Director cast, Java
    # classpath, Ghidra strings…) — decompiled references the raw byte-scan cannot see. No-op until
    # the re-graph after deep-read populates them. ---
    _add_file_reference_edges(graph, kb, midx)

    # --- 5. contains edges (archive -> member) from the unpack tree finding ---
    for f in kb.findings:
        if f.kind == "tree" and f.target_path:
            arc = Path(str(f.target_path)).name
            graph.upsert(arc, NodeRole.ARCHIVE, label=arc)
            # SCOPE containment to THIS archive's extracted subtree (detail['dest']), not every member.
            # With nested archives each unpack posts its own tree finding; linking every archive to ALL
            # members fabricates cross-containment (archive B "contains" archive A's files). The dest,
            # made relative to the member root, is the subtree prefix ("" = top-level archive → all
            # members; None = unresolvable → fall back to unscoped, preserving legacy single-archive).
            prefix = _tree_member_prefix(f.detail.get("dest"), scan_root)
            scoped = members if prefix is None else [m for m in members if _under_prefix(m, prefix)]
            for m in scoped:
                graph.link(arc, m, EdgeRelation.CONTAINS, evidence=f"unpacked from {arc}")
            for sub in opaque:  # the collapsed runtime is contained too (as a single opaque node)
                if prefix is not None and not _under_prefix(sub.root, prefix):
                    continue
                graph.link(
                    arc,
                    sub.root,
                    EdgeRelation.CONTAINS,
                    evidence=f"bundled {sub.kind} — collapsed to one opaque node ({sub.reason})",
                )

    # --- 3 + 4. cross-references: scan each member's bytes for other members + endpoints ---
    if scan_root is not None:
        # Built ONCE (basename -> members) and reused for every source member's reads scan, so the
        # cross-reference is O(members x text) not O(members^2 x text) — see _add_reads_edges.
        reads_index = _build_reads_basename_index(members)
        media_urls = _structural_media_urls(kb, midx)
        for m in members:
            mpath = _resolve_member_path(scan_root, m)
            if mpath is None:
                continue
            # A media container's payload is compressed samples — chance bytes spell hostnames and
            # filenames there (an mdat run reading ``WMR.ME``), and reading 4 MiB of every movie
            # and sound is most of a disc's graph-build time. Its references come only from its
            # structural fields: text chunks + the data references/HREF samples ``qt_behavior``
            # parsed. Its resource fork is skipped with it (``qt_behavior`` reads a fork ``moov``).
            if media_container_of(mpath):
                sblob = "\n".join([*media_text_chunks(mpath), *media_urls.get(m, [])])
                if sblob:
                    _add_reads_edges(graph, m, sblob, reads_index)
                    _add_network_edges(graph, m, sblob)
                continue
            data = _head(mpath, _XREF_MAX_BYTES)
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
                _add_page_ref_edges(graph, m, html_text, midx)
                _add_form_action_edges(graph, m, html_text, midx)
                # Actionable code triggers also live in an HTML page's inline <script> and its
                # document.write'd plugin embeds (eden's world.html writes the Pulse3D <object>).
                _add_backend_call_edges(graph, m, html_text, midx)
                _add_plugin_invocation_edges(graph, m, html_text, midx)
            elif is_js:
                # A .js member (eden's parser.js) is the brain: it net-calls backends and DoCmd/
                # loadMovie-invokes the plugins — the actionable triggers no static tag scan sees.
                js_text = data.decode("utf-8", "replace")
                _add_backend_call_edges(graph, m, js_text, midx)
                _add_plugin_invocation_edges(graph, m, js_text, midx)
            vtext = _vrml_text(data) if is_vrml else ""
            if is_vrml:
                _add_vrml_ref_edges(graph, m, vtext, midx)
            blob = b"\n".join(_PRINTABLE.findall(data)).decode("ascii", "replace")
            if blob or vtext:
                if not (is_html or is_vrml):
                    _add_reads_edges(graph, m, blob, reads_index)
                # VRML external Anchor/texture URLs live in the DECODED scene text (critical for a
                # gzip .wrz, whose printable blob is compression garbage); every other member mines
                # the blob.
                _add_network_edges(
                    graph, m, vtext or blob, binary=not vtext and b"\x00" in data[:8192]
                )
            # A folded AppleDouble sidecar is this member's resource fork: its strings (a projector's
            # STR# list, a movie's linked-file names) are this member's references.
            sc = sidecar_of.get(m)
            scpath = _resolve_member_path(scan_root, sc) if sc is not None else None
            if scpath is not None:
                sblob = b"\n".join(_PRINTABLE.findall(_head(scpath, _XREF_MAX_BYTES))).decode(
                    "ascii", "replace"
                )
                if sblob:
                    _add_reads_edges(graph, m, sblob, reads_index)
                    _add_network_edges(graph, m, sblob, binary=True)

    # Cap the mined endpoints BEFORE ranking — a kept web-archive can seed thousands (web-java).
    _cap_network_nodes(
        graph, network_budget if network_budget is not None else _DEFAULT_NETWORK_BUDGET
    )
    # Fill the endpoint-provenance class on EVERY surviving network node (byte-scan mining only
    # stamps the ones it creates; deep-read-derived endpoints arrive unclassified).
    _classify_all_endpoints(graph)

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


#: ExifTool groups describing the FILE (its name, path, size, dates), not authored metadata.
_FILE_META_GROUPS = frozenset({"File", "System", "ExifTool", "Composite"})


def _structural_media_urls(kb: IntakeReport, midx: MemberIndex) -> dict[str, list[str]]:
    """member -> the URL texts parsers read from that member's STRUCTURE — the only endpoints a
    media member contributes to the graph once its payload is no longer string-scanned:
    ``fetch-mechanism`` URLs (``qt_behavior``: dref ``url `` entries, HREF/text samples, ``udta``)
    and authored metadata values carrying a URL or ``www.`` host (``exif``: EXIF/XMP/IPTC/PNG text)."""
    out: dict[str, list[str]] = {}
    for f in kb.findings:
        if not f.target_path:
            continue
        texts: list[str] = []
        urls, tags = f.detail.get("urls"), f.detail.get("tags")
        if f.kind == "fetch-mechanism" and isinstance(urls, list):
            texts = [str(u) for u in urls]
        elif f.kind == "metadata" and isinstance(tags, dict):
            texts = [
                v
                for k, v in tags.items()
                if isinstance(v, str)
                and str(k).split(":", 1)[0] not in _FILE_META_GROUPS
                and ("://" in v or "www." in v.lower())
            ]
        if not texts:
            continue
        src = midx.resolve(str(f.target_path))
        if src is not None:
            out.setdefault(str(src), []).extend(texts)
    return out


def _under_prefix(member: str, prefix: str) -> bool:
    """Whether a workspace-relative ``member`` lies under the subtree ``prefix`` (``""`` = the whole
    member root, so every member qualifies)."""
    return prefix == "" or member == prefix or member.startswith(prefix + "/")


def _tree_member_prefix(dest: object, scan_root: Path | None) -> str | None:
    """Map a tree finding's ``dest`` (the absolute unpack dir) to the member-relative subtree prefix.

    Returns ``""`` when the dest IS the member root (a top-level archive contains every member), a POSIX
    sub-path when it is a nested unpack dir, or ``None`` when it can't be resolved against ``scan_root``
    (caller falls back to unscoped — the legacy single-archive behavior)."""
    if scan_root is None or not isinstance(dest, str) or not dest:
        return None
    d = Path(dest)
    if d == scan_root:
        return ""
    if d.is_relative_to(scan_root):
        return d.relative_to(scan_root).as_posix()
    return None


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
