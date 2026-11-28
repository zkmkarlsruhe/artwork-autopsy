"""DEEP-READ phase — type-routed deep-read over the top-N important nodes (§P3 ``deepread.py``).

Routes each node by its deterministic role: TEXT/config/data → the registered phase-2 deep tools
(``deep_text``); OWN binary/runtime container → the injected ``DeepReader`` (Ghidra/ProjectorRays/…).
Then an UNCONDITIONAL decompile-target pass over carved runtime casts that rarely rank into top-N.
System libraries are NEVER decompiled (the graph distinguishes them by role).
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.analysis_ports import AnalysisTools
from autopsy.domain.graph import deep_read_targets
from autopsy.domain.model import Confidence, ContentCopies, Finding, IntakeReport, Layer
from autopsy.domain.orchestration.context import cancel_requested
from autopsy.domain.phases._shared import _member_target, deep_read_carrier
from autopsy.domain.phases.codesem import _DECOMPILE_EXTS, _routes_to_deep_reader
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.phases.static import _run_static_tools
from autopsy.domain.ports import DeepReader, Limits
from autopsy.domain.runtime_graph import GraphNode, NodeRole
from autopsy.domain.workspace import sha256_file


def _no_interaction_found(kb: IntakeReport) -> bool:
    """True while the run has extracted NO behaviour yet — the generic "read till we find something"
    escalation signal for the deep-read convergence loop.

    Format-agnostic by construction: every language analyzer (js / java / csharp / lingo /
    actionscript / …) stamps ``detail['behavior_kind']`` on the behaviours it recovers, so this fires
    identically for Flash / Java / web / Director. No runtime list, no ``entry_point.kind`` gate — the
    signal is "we have unread compiled logic but have recovered no behaviour from it yet", which is
    what the loop's ``force`` term pairs with an unread-decompile-targets check.
    """
    return not any(f.detail.get("behavior_kind") for f in kb.findings)


async def _deep_read_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    analysis: AnalysisTools,
    deep_reader: DeepReader | None = None,
    limits: Limits | None = None,
) -> int:
    """Type-routed deep-read over the top-N important, not-yet-read nodes (STRUCTURAL_LOOP.md §4-5).

    Routes each node by its deterministic role:
      * TEXT / config / data  -> the registered phase-2 deep tools (``deep_text``: full-content
        URL/endpoint + reference extraction);
      * OWN BINARY (``entry``/``binary``, NOT system ``dll``/``runtime``) -> the ``DeepReader``
        (pyghidra-mcp decompile -> strings/imports/referenced-resources). System libraries are
        NEVER decompiled (the graph distinguishes them by role). If the side-car is absent the
        DeepReader degrades to a flagged note — it does NOT crash (charter guard).

    Returns the number of NEW findings produced. Marks each read node ``deep_read`` (dedup — a node
    is deep-read once). Findings re-enter the next build-graph as imports/reads/connects edges.
    """
    limits = limits or Limits()
    targets = deep_read_targets(kb.run_graph)
    if not targets:
        return 0
    added = 0
    binaries_read = 0
    silent: list[str] = []  # nodes a deep reader accepted and returned nothing for
    # Identical content is decompiled ONCE: a disc that ships the same projector several times carves
    # the same movie once per copy, and reading every copy spent the decompile cap on repeats while
    # distinct movies went unread. sha256 -> node ids, the first is the one actually read; the rest
    # are recorded as its copies (provenance: every carrier it came from), and the read's
    # ``file-reference`` findings are re-anchored onto each copy so its graph edges survive.
    read_by_hash: dict[str, list[str]] = {}
    refs_by_hash: dict[str, list[Finding]] = {}
    outdirs_by_hash: dict[str, list[str]] = {}  # decompiled trees the one read produced
    carrier_by_hash: dict[str, str] = {}  # the path the one read was handed

    def _as_copy(digest: str, node: GraphNode, carrier: str) -> int:
        read_by_hash[digest].append(node.id)
        node.deep_read = True
        moved = [_reanchor(f, node.id, carrier, deep_reader) for f in refs_by_hash.get(digest, [])]
        return _add_findings(kb, moved, phase="deep-read") if moved else 0

    for node_id in targets:
        if cancel_requested():
            break
        # network nodes are endpoints, not files — nothing to read from disk. Guard by ROLE, not by
        # an ``http`` id prefix: scheme-less network ids (``example.com``, ``192.168.122.1`` — see
        # graph._add_network_edges) rank ahead of binaries and would otherwise fall through to a
        # file deep-read on a nonexistent path and eat top-N slots.
        node = kb.run_graph.get(node_id)
        if node is None or node.role is NodeRole.NETWORK or node.id.startswith("__"):
            if node is not None:
                node.deep_read = True
            continue
        # A classic-Mac member's content may live in its .rsrc sidecar (empty data fork) — read the
        # carrier, not the husk.
        abspath = deep_read_carrier(_member_target(workspace, node_id))
        if _routes_to_deep_reader(node_id, node.role) and deep_reader is not None:
            digest = _dedup_key(node_id, abspath)
            if digest is not None and digest in read_by_hash:
                added += _as_copy(digest, node, abspath)
                continue
            # OWN binary / runtime container -> the routed DeepReader (Ghidra/ProjectorRays/JADX);
            # degrades to a flagged note when the side-car is absent (charter guard).
            out: list[Finding] = []
            n_results = len(kb.decompile_results)
            try:
                out = await deep_reader.deep_read_binary(abspath, kb)
                added += _add_findings(kb, out, phase="deep-read")
                if not out:
                    # A reader that touches a node and returns NOTHING is the worst outcome: the
                    # report then reads "nothing found" where the truth is "nobody looked, and no
                    # one said why". Every degraded path in a reader is supposed to hand back a
                    # flagged note; silence means that contract was broken, so record it here.
                    silent.append(node_id)
            except Exception as exc:  # belt-and-braces: the deep-reader must never crash the loop
                kb.phase_trace.append(f"deep-read: binary deep-read failed on {node_id}: {exc}")
            own = _own_results(kb, n_results, node_id)
            if digest is not None:
                read_by_hash[digest] = [node_id]
                carrier_by_hash[digest] = abspath
                refs_by_hash[digest] = [f for f in out if f.kind == "file-reference"]
                outdirs_by_hash[digest] = own
            binaries_read += 1
        else:
            # text / config / data -> the registered deterministic deep tools (deep_text).
            added += _run_static_tools(kb, workspace, phase=2, targets=[abspath], analysis=analysis)
        node.deep_read = True

    # Unconditional decompile-target pass — carved runtime casts (.dir/.dcr/.dxr/.swf/.jar/.class)
    # ARE the artwork logic (Lingo/ActionScript/bytecode) but are reached only dynamically, so they
    # rarely rank into the top-N and would never get decompiled — starving the causal pass of the
    # decompiled source it needs (a Director projector's 4 casts sat below the top-8 → 0 .ls). Deep-
    # read EVERY not-yet-read decompile-target (mirrors _code_semantics_phase running over ALL source,
    # not just the important ranks) so ProjectorRays/FFDec/JADX actually run on them. Cap-bounded.
    casts_read = 0
    if deep_reader is not None:
        extra = unread_decompile_targets(kb)
        # Cap DISTINCT contents, not nodes — copies of a movie already read (here or above) cost nothing.
        groups: dict[str, list[tuple[GraphNode, str]]] = {}
        for n in sorted(extra, key=lambda n: (n.role is not NodeRole.ENTRY, n.id)):
            carrier = deep_read_carrier(_member_target(workspace, n.id))
            digest = _dedup_key(n.id, carrier)
            if digest is not None and digest in read_by_hash:
                added += _as_copy(digest, n, carrier)
                continue
            groups.setdefault(digest or n.id, []).append((n, carrier))
        if len(groups) > limits.decompile_target_cap:  # never truncate coverage silently
            kb.phase_trace.append(
                f"deep-read: {len(groups)} distinct decompile-target(s) ({len(extra)} node(s)) "
                f"this round, capped to {limits.decompile_target_cap}"
            )
        for key, group in list(groups.items())[: limits.decompile_target_cap]:
            if cancel_requested():
                break
            node, carrier = group[0]
            out = []
            n_results = len(kb.decompile_results)
            try:
                out = await deep_reader.deep_read_binary(carrier, kb)
                added += _add_findings(kb, out, phase="deep-read")
            except Exception as exc:  # a cast must never crash the loop (charter guard)
                kb.phase_trace.append(f"deep-read: cast deep-read failed on {node.id}: {exc}")
            node.deep_read = True
            casts_read += 1
            read_by_hash[key] = [node.id]
            carrier_by_hash[key] = carrier
            refs_by_hash[key] = [f for f in out if f.kind == "file-reference"]
            outdirs_by_hash[key] = _own_results(kb, n_results, node.id)
            for copy, copy_carrier in group[1:]:
                added += _as_copy(key, copy, copy_carrier)

    copies = {digest: ids for digest, ids in read_by_hash.items() if len(ids) > 1}
    if copies:
        added += _add_findings(
            kb, [_identical_copies_note(d, ids) for d, ids in copies.items()], phase="deep-read"
        )
        kb.content_copies.extend(
            ContentCopies(read_as=ids[0], copies=ids, sha256=d, outdirs=outdirs_by_hash.get(d, []))
            for d, ids in copies.items()
        )
        _list_copies_on_risks(kb, {carrier_by_hash[d]: ids for d, ids in copies.items()})
    binaries_read += casts_read
    suffix = (
        f" ({binaries_read} binary via {'side-car' if deep_reader and deep_reader.available else 'flagged-note'})"
        if binaries_read
        else ""
    )
    cast_note = f" +{casts_read} decompile-target cast(s) beyond top-N" if casts_read else ""
    kb.phase_trace.append(
        f"deep-read: {len(targets)} node(s), {added} new finding(s){suffix}{cast_note}"
    )
    if silent:
        reader = type(deep_reader).__name__ if deep_reader is not None else "?"
        shown = ", ".join(Path(n).name for n in silent[:5])
        more = f" (+{len(silent) - 5} more)" if len(silent) > 5 else ""
        kb.phase_trace.append(
            f"deep-read: COVERAGE GAP — {reader} returned nothing for {len(silent)} node(s) "
            f"and gave no reason: {shown}{more}"
        )
        _add_findings(kb, [_silent_reader_note(reader, silent)], phase="deep-read")
    return added


def _list_copies_on_risks(kb: IntakeReport, by_carrier: dict[str, list[str]]) -> None:
    """A fidelity risk read off byte-identical copies stands for ALL of them — the copies are read once
    and not re-emitted, so the one risk names them (``identical_copies``) instead of being repeated.
    Matched on the exact path the read was handed (a suffix match confuses ``sub/x.dir`` with
    ``x.dir``)."""
    for i, f in enumerate(kb.findings):
        ids = by_carrier.get(f.target_path or "") if f.kind == "fidelity_risk" else None
        if ids:
            kb.findings[i] = f.model_copy(update={"detail": {**f.detail, "identical_copies": ids}})


def _own_results(kb: IntakeReport, start: int, node_id: str) -> list[str]:
    """Stamp the CANONICAL member id as ``from_member`` on the decompile results one read just added,
    and return their outdirs. Readers only see a path and report its basename, which collides across
    directories (two movies of the same name) and made the causal owner + source labels ambiguous."""
    new = kb.decompile_results[start:]
    kb.decompile_results[start:] = [r.model_copy(update={"from_member": node_id}) for r in new]
    return [r.outdir for r in new]


def _dedup_key(node_id: str, carrier: str) -> str | None:
    """sha256 of a SELF-CONTAINED decompile target (a movie/cast/jar/class/swf — its reader needs
    only these bytes), else ``None``. An executable is never deduplicated: its reader may resolve the
    layout around it (a Unity player beside its ``_Data`` tree), so equal bytes are not equal input."""
    if Path(node_id).suffix.lower() not in _DECOMPILE_EXTS:
        return None
    try:
        return sha256_file(carrier)
    except OSError:
        return None


def _reanchor(f: Finding, node_id: str, carrier: str, reader: object = None) -> Finding:
    """The representative's ``file-reference`` re-stated FROM a byte-identical copy, so the copy's
    references resolve against its own directory in the run graph. A reader whose references
    resolve by CONTEXT (``reanchor_reference``: Director names depend on the folder and the
    projector a movie was carved from) re-resolves them for the copy — no second decompile."""
    hook = getattr(reader, "reanchor_reference", None)
    redone = hook(f, carrier) if hook is not None else None
    if isinstance(redone, Finding):
        f = redone
    return f.model_copy(update={"detail": {**f.detail, "from": node_id}, "target_path": carrier})


def _identical_copies_note(digest: str, ids: list[str]) -> Finding:
    """Provenance for byte-identical decompile targets read once: which node was read, and every
    copy (and so every carrier it came from) that shares its content. Says nothing about whether
    that one read succeeded — its own findings/notes carry that."""
    read_as = ids[0]
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{read_as}: {len(ids)} byte-identical copies — deep-read attempted once, "
        f"its result stands for all",
        detail={
            "status": "deduplicated",
            "read_as": read_as,
            "sha256": digest,
            "identical_copies": ids,
        },
        evidence=f"sha256 {digest} shared by {len(ids)} decompile target(s)",
        source_tool="deep-read (content dedup)",
        confidence=Confidence.HIGH,
        target_path=read_as,
    )


def _silent_reader_note(reader: str, nodes: list[str]) -> Finding:
    """One flagged note for a deep reader that produced neither findings nor an explanation.

    Not a cosmetic warning: the difference between "we looked and found nothing" and "nobody
    looked" is the difference this whole tool exists to keep straight. A conservator reading a
    report must be able to tell which one they are holding.
    """
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"deep-read produced NO output for {len(nodes)} binary node(s) "
        f"({reader}) — not a verdict of 'nothing there', a gap in the analysis",
        detail={
            "status": "flagged",
            "reason": "reader returned no findings and no degraded note",
            "reader": reader,
            "nodes": nodes[:50],
            "handling": "check the side-car is reachable and the reader's routing/refusal path",
        },
        evidence="deep-read phase: reader accepted the node, handed back an empty list",
        source_tool="deep-read (coverage guard)",
        confidence=Confidence.LOW,
    )


def unread_decompile_targets(kb: IntakeReport) -> list[GraphNode]:
    return [
        n
        for n in kb.run_graph.nodes
        if not n.deep_read
        and n.role is not NodeRole.NETWORK
        and not n.id.startswith("__")
        and _routes_to_deep_reader(n.id, n.role)
    ]
