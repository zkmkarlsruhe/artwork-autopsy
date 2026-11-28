"""BUILD-GRAPH phase — build (or rebuild) the RunGraph from the KB + workspace (§P3 ``graph.py``).

Idempotent: the deterministic builder dedups nodes/edges, so re-running each round is safe. Preserves
``deep_read``/``important`` flags already set on surviving nodes. Degrades to "keep the prior graph"
on any raise so a build fault never crashes the pipeline (same doctrine as think/reflect).
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.analysis_ports import AnalysisTools
from autopsy.domain.graph import build_run_graph
from autopsy.domain.model import IntakeReport
from autopsy.domain.orchestration.context import PhaseCtx
from autopsy.domain.phases.findings import stamp_target_sha256
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.url_hygiene import endpoint_template

_DEFAULT_GRAPH_NODE_BUDGET = 4000
_DEFAULT_NETWORK_BUDGET = 15


def _build_graph_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    analysis: AnalysisTools,
    node_budget: int = _DEFAULT_GRAPH_NODE_BUDGET,
    network_budget: int = _DEFAULT_NETWORK_BUDGET,
) -> None:
    """Build (or rebuild) the RunGraph from the accumulated KB + workspace (STRUCTURAL_LOOP.md §2).

    Idempotent — the deterministic builder dedups nodes/edges, so re-running each round is safe.
    Preserves ``deep_read``/``important`` flags already set on surviving nodes. ``node_budget`` bounds
    member seeding (vendored runtimes are collapsed to opaque nodes first — see domain.scoping).
    """
    prior = {n.id: (n.deep_read, n.important) for n in kb.run_graph.nodes}
    # The graph build is deterministic but still reads member bytes and runs URL/host
    # hygiene over binary-garbage strings; an unexpected raise here must NOT crash the
    # whole pipeline and trigger queue task-retries (same doctrine as think/reflect).
    # Degrade to "keep the prior graph" + a trace note instead.
    try:
        graph = build_run_graph(
            kb, workspace, analysis=analysis, node_budget=node_budget, network_budget=network_budget
        )
    except Exception as exc:
        kb.phase_trace.append(f"build-graph: FAILED ({exc}) — kept prior graph")
        return
    for n in graph.nodes:
        was = prior.get(n.id)
        if was is not None:
            n.deep_read = n.deep_read or was[0]
            n.important = n.important or was[1]
    kb.run_graph = graph
    stamp_target_sha256(kb)  # findings folded before the digests existed
    orphans = sum(1 for n in graph.nodes if n.detail.get("orphan"))
    kb.phase_trace.append(
        f"build-graph: {len(graph.nodes)} node(s), {len(graph.edges)} edge(s), "
        f"{len(graph.important_nodes())} important"
        + (f", {orphans} orphan member(s) (entry-unreachable)" if orphans else "")
    )


def rebuild_graph(ctx: PhaseCtx) -> None:
    _build_graph_phase(
        ctx.kb,
        ctx.workspace,
        analysis=ctx.analysis,
        node_budget=ctx.limits.node_budget,
        network_budget=ctx.limits.network_budget,
    )


def record_graph_coverage(kb: IntakeReport) -> None:
    # Coverage ledger — an AUDITABLE partial (prior art: forensics/Coverity report analyzed-vs-skipped
    # so a partial is never a silent truncation). What did this run cover?
    opaque = [r for r in kb.opaque_subtrees if r.opaque]
    collapsed = sum(r.member_count for r in opaque)
    # Surface the network-node cap here (no silent truncation): the graph bounds NETWORK nodes to
    # network_budget, but the network LAYER still records every mined endpoint — so a delta means the
    # graph was trimmed to its most-referenced endpoints while the findings kept them all.
    graphed_net = sum(1 for n in kb.run_graph.nodes if n.role is NodeRole.NETWORK)
    all_endpoints = len(kb.layers.network.endpoints)
    cap_note = ""
    if all_endpoints > graphed_net:
        n_clusters = len({endpoint_template(e.url) for e in kb.layers.network.endpoints})
        cap_note = (
            f"; network graph capped to {graphed_net} most-referenced of {all_endpoints} "
            f"endpoint(s) in {n_clusters} host+path-pattern cluster(s), one representative per "
            "cluster first (all kept in the network layer/findings)"
        )
    folded = len(kb.run_graph.member_aliases())
    fold_note = (
        f"; {folded} AppleDouble sidecar(s) folded into their data fork's node" if folded else ""
    )
    ungraphed = kb.run_graph.ungraphed
    budget_note = (
        f"; node budget left {sum(ungraphed.values())} member(s) not graphed (by kind: "
        + ", ".join(f"{k} {v}" for k, v in sorted(ungraphed.items(), key=lambda kv: -kv[1])[:10])
        + ")"
        if ungraphed
        else ""
    )
    kb.phase_trace.append(
        f"coverage: {len(kb.run_graph.nodes)} graph node(s), {len(kb.findings)} finding(s); "
        f"{len(opaque)} opaque dependency subtree(s) collapsed ({collapsed} member(s) not graphed)"
        f"{fold_note}{budget_note}; status={kb.status.value}{cap_note}"
    )
