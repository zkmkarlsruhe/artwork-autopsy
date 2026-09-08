"""DEEP-READ phase — type-routed deep-read over the top-N important nodes (§P3 ``deepread.py``).

Routes each node by its deterministic role: TEXT/config/data → the registered phase-2 deep tools
(``deep_text``); OWN binary/runtime container → the injected ``DeepReader`` (Ghidra/ProjectorRays/…).
Then an UNCONDITIONAL decompile-target pass over carved runtime casts that rarely rank into top-N.
System libraries are NEVER decompiled (the graph distinguishes them by role).
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph import deep_read_targets
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases._shared import _member_target, deep_read_carrier
from autopsy.domain.phases.codesem import _routes_to_deep_reader
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.phases.static import _run_static_tools
from autopsy.domain.ports import DeepReader, Limits
from autopsy.domain.runtime_graph import NodeRole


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
    for node_id in targets:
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
            # OWN binary / runtime container -> the routed DeepReader (Ghidra/ProjectorRays/JADX);
            # degrades to a flagged note when the side-car is absent (charter guard).
            try:
                out = await deep_reader.deep_read_binary(abspath, kb)
                added += _add_findings(kb, out)
                if not out:
                    # A reader that touches a node and returns NOTHING is the worst outcome: the
                    # report then reads "nothing found" where the truth is "nobody looked, and no
                    # one said why". Every degraded path in a reader is supposed to hand back a
                    # flagged note; silence means that contract was broken, so record it here.
                    silent.append(node_id)
            except Exception as exc:  # belt-and-braces: the deep-reader must never crash the loop
                kb.phase_trace.append(f"deep-read: binary deep-read failed on {node_id}: {exc}")
            binaries_read += 1
        else:
            # text / config / data -> the registered deterministic deep tools (deep_text).
            added += _run_static_tools(kb, workspace, phase=2, targets=[abspath])
        node.deep_read = True

    # Unconditional decompile-target pass — carved runtime casts (.dir/.dcr/.dxr/.swf/.jar/.class)
    # ARE the artwork logic (Lingo/ActionScript/bytecode) but are reached only dynamically, so they
    # rarely rank into the top-N and would never get decompiled — starving the causal pass of the
    # decompiled source it needs (a Director projector's 4 casts sat below the top-8 → 0 .ls). Deep-
    # read EVERY not-yet-read decompile-target (mirrors _code_semantics_phase running over ALL source,
    # not just the important ranks) so ProjectorRays/FFDec/JADX actually run on them. Cap-bounded.
    casts_read = 0
    if deep_reader is not None:
        extra = [
            n
            for n in kb.run_graph.nodes
            if not n.deep_read
            and n.role is not NodeRole.NETWORK
            and not n.id.startswith("__")
            and _routes_to_deep_reader(n.id, n.role)
        ]
        if len(extra) > limits.decompile_target_cap:  # never truncate coverage silently
            kb.phase_trace.append(
                f"deep-read: {len(extra)} decompile-target(s) this round, "
                f"capped to {limits.decompile_target_cap}"
            )
        for node in sorted(extra, key=lambda n: n.id)[: limits.decompile_target_cap]:
            try:
                added += _add_findings(
                    kb,
                    await deep_reader.deep_read_binary(
                        deep_read_carrier(_member_target(workspace, node.id)), kb
                    ),
                )
            except Exception as exc:  # a cast must never crash the loop (charter guard)
                kb.phase_trace.append(f"deep-read: cast deep-read failed on {node.id}: {exc}")
            node.deep_read = True
            casts_read += 1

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
        _add_findings(kb, [_silent_reader_note(reader, silent)])
    return added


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
