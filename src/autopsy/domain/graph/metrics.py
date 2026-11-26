"""Graph metrics over the built RunGraph: reachability (bow-tie), PageRank, the Reasoner ranking
hook, deep-read target selection, and the network done-gate sub-check. Framework-free.
"""

from __future__ import annotations

from autopsy.domain.graph.edges import _classify_all_endpoints
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph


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
    """Recompute the edge-derived node state — call AFTER edges are added post-build (the analyst
    cartographer overlay), so it reflects the MERGED flow, not the pre-overlay skeleton. Recomputes
    (1) reachability/orphans and (2) endpoint provenance: the overlay adds network nodes (endpoints the
    analyst traced from reading members) with no ``endpoint_class`` — without a re-classify they stay
    ``unclassified`` and the report lists scraped-content URLs (ad tags / image refs sitting in cached
    scraped pages) as dependencies-to-verify. Derives the entry from the graph itself (the ENTRY-role
    node, else the ``entry-of`` edge source) and clears stale orphan flags first (a member the overlay
    now reaches is no longer an orphan). Deterministic, no LLM."""
    entry_id = next((n.id for n in graph.nodes if n.role is NodeRole.ENTRY), None)
    if entry_id is None:
        entry_id = next((e.src for e in graph.edges if e.relation is EdgeRelation.ENTRY_OF), None)
    for n in graph.nodes:
        n.detail.pop("orphan", None)
    _mark_reachability(graph, entry_id)
    _classify_all_endpoints(
        graph
    )  # classify the overlay-added endpoints (else they stay unclassified)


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
    seed_set = set(seeds)
    pv = {i: (1.0 / len(seeds) if i in seed_set else 0.0) for i in range(n)}
    tots = {i: sum(w for _j, w in out[i]) for i in range(n)}
    r = {i: 1.0 / n for i in range(n)}
    for _ in range(iters):
        nr = {i: (1 - d) * pv[i] for i in range(n)}
        dangling = 0.0
        for i in range(n):
            tot = tots[i]
            if tot > 0:
                for j, w in out[i]:
                    nr[j] += d * r[i] * w / tot
            else:
                dangling += r[i]
        # dangling mass → spread to the personalization seeds, once per iteration (was per dangling
        # node x per seed: quadratic, 9 s of a 1,200-node classic-Mac disc's graph build)
        share = d * dangling / len(seeds)
        for j in seeds:
            nr[j] += share
        r = nr
    for i, nd in enumerate(nodes):
        nd.rank = r[i]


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


def deep_read_targets(graph: RunGraph, top_n: int | None = None) -> list[str]:
    """EVERY important, not-yet-deep-read node id to run deep tools over (the read-list), ordered.

    Ranks config/data/network ahead of binaries for the TEXT deep-read (the Ghidra binary deep-read
    is the follow-up seam). Excludes nodes already ``deep_read`` (dedup — a node is read once), so the
    caller's fixpoint loop drains the whole read-list and RELOOPS only for references a read surfaced.
    ``top_n`` is an OPTIONAL soft cap on a SINGLE round (defensive, for a pathological graph); ``None``
    = no per-round cap. It is NOT a coverage gate — the loop reloops until the list is empty either way.
    """
    # the work's own entry before every other binary: the shared Ghidra budget goes to it first
    text_first = {NodeRole.CONFIG: 0, NodeRole.DATA: 1, NodeRole.NETWORK: 2, NodeRole.ENTRY: 3}
    candidates = [
        n for n in graph.important_nodes() if not n.deep_read and not n.id.startswith("__")
    ]
    candidates.sort(key=lambda n: (text_first.get(n.role, 9), n.id))
    ids = [n.id for n in candidates]
    return ids[:top_n] if top_n is not None else ids


def network_edges_resolved_or_flagged(graph: RunGraph) -> bool:
    """Graph-completeness sub-check (STRUCTURAL_LOOP.md done-gate): every ``network`` node has a
    status (resolved or explicitly flagged ``likely-dead``). Always true once nodes carry a status.
    """
    return all(n.detail.get("status") for n in graph.network_nodes())
