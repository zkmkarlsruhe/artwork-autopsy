"""BUILD-GRAPH phase — build (or rebuild) the RunGraph from the KB + workspace (§P3 ``graph.py``).

Idempotent: the deterministic builder dedups nodes/edges, so re-running each round is safe. Preserves
``deep_read``/``important`` flags already set on surviving nodes. Degrades to "keep the prior graph"
on any raise so a build fault never crashes the pipeline (same doctrine as think/reflect).
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph import build_run_graph
from autopsy.domain.model import IntakeReport
from autopsy.domain.phases.findings import stamp_target_sha256

_DEFAULT_GRAPH_NODE_BUDGET = 4000
_DEFAULT_NETWORK_BUDGET = 15


def _build_graph_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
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
            kb, workspace, node_budget=node_budget, network_budget=network_budget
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
