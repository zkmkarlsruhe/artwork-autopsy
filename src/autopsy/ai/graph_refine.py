"""The structural cartographer — a dedicated end-of-investigation pass that builds the RUN GRAPH.

The deterministic ``build_run_graph`` gives a thin skeleton (entry + imports + archive containment).
For anything whose real flow is only visible AFTER decompilation (an afterburned Director cast, a
JADX-decompiled Java tree, an FFDec ActionScript export) that skeleton degenerates to "the archive
contains these members" — provenance, not flow. This pass hands the analyst — which has just read
the decompiled code and traced the flow — a set of GRAPH-AUTHORING tools and asks it to lay the real
execution + data flow over the skeleton: what launches what, loads what, reads what, reaches which
endpoint.

Doctrine (mirrors ``reason.investigate``):
  * DETERMINISTIC GROUNDING — every node id the model maps is resolved against a REAL workspace file
    (path-jailed) before it enters the graph; a node/edge that does not ground is dropped + counted,
    never trusted. The model JUDGES the flow; the jail keeps it honest.
  * NO CAPS, PRESERVE DETAIL — no step cap; the graph accretes one ``map_node`` / ``map_flow`` call
    at a time (``upsert``/``link`` dedup), so a large complex work maps ALL of its flow without any
    JSON-truncation loss. The pass runs until coherent or the researcher cancels.
  * GENERIC — runtime-agnostic; it reads whatever is on disk (unpacked members + the decompiled
    analysis tree) and maps the flow it finds, whether that is Lingo, Java, ActionScript or native.

``pydantic_ai`` imports are LAZY (inside :func:`run_graph_refinement`) and confined to ``reason/``.
"""

from __future__ import annotations

import contextlib
import logging
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autopsy.ai.investigate import (
    _MAX_GREP_FILE_BYTES,
    _MAX_GREP_HITS,
    _MAX_READ_BYTES,
    _MAX_TREE_ENTRIES,
    _MAX_TREE_PROMPT_LINES,
    InvestigationAborted,
    _emit_reasoning,
    _is_texty,
    _rel_label,
    _resolve_jailed,
    _resolved_roots,
    _scrub_text,
)
from autopsy.ai.pydanticai import _load_prompt
from autopsy.config import Settings
from autopsy.domain.model import IntakeReport, Workspace
from autopsy.domain.own_records import is_own_record
from autopsy.domain.runtime_graph import (
    EdgeRelation,
    GraphReconciliation,
    NodeRole,
    RunGraph,
)
from autopsy.domain.url_hygiene import clean_host, clean_url, endpoint_host, hosts_named_in
from autopsy.textutil import mask_personal_contacts

if TYPE_CHECKING:  # type-only — the module loads framework-free
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger(__name__)

_ROLE_BY_NAME = {r.value: r for r in NodeRole}
_REL_BY_NAME = {r.value: r for r in EdgeRelation}
_MAX_ACTIVITY = 300


@dataclass
class GraphDeps:
    """What the cartographer's tools operate on: the jail roots + the accreting graph."""

    roots: list[tuple[str, Path]]  # (label, RESOLVED absolute dir) — the read jail
    graph: RunGraph  # the accumulator (seeded with the deterministic skeleton, __work__ dropped)
    on_activity: Callable[[str], None] | None = None
    cancel: Callable[[], bool] | None = None
    deadline: float | None = None
    tool_calls: int = 0
    last_reasoning: str = ""
    grounded: int = 0  # nodes/edges that resolved to real files (kept)
    dropped: list[str] = field(default_factory=list)  # ungrounded map calls (hallucinations)
    # A2 reflexion diff: the deterministic skeleton's edges (captured at seed time) vs the flow edges
    # the analyst actually mapped — both as (src, dst, relation) triples. Reconciled at pass end.
    seed_edges: set[tuple[str, str, str]] = field(default_factory=set)
    mapped_edges: set[tuple[str, str, str]] = field(default_factory=set)
    named_hosts: dict[str, bool] = field(default_factory=dict)  # host -> the evidence names it


def _host_named(deps: GraphDeps, host: str) -> bool:
    """Whether a file of the evidence workspace (members + decompiled output, never autopsy's own
    record) writes ``host`` — an endpoint nothing in the work names is a template or a guess (a
    runtime's download host from the catalog), not an address the work reaches. Cached per host."""
    if host not in deps.named_hosts:

        def blobs() -> Iterator[bytes]:
            for _, root in deps.roots:
                for p in root.rglob("*"):
                    if p.is_file() and not is_own_record(p):
                        with contextlib.suppress(OSError), p.open("rb") as fh:
                            yield fh.read(_MAX_GREP_FILE_BYTES)

        deps.named_hosts[host] = bool(hosts_named_in(blobs(), [host]))
    return deps.named_hosts[host]


def _file_names_host(deps: GraphDeps, path: str, host: str) -> bool:
    """Whether the workspace file ``path`` — or a sidecar folded into its node (an AppleDouble
    ``._name`` resource fork holding the scripts) — writes ``host``."""
    cid = _canonical_id(deps, path)
    paths = [path, *(a for a, c in deps.graph.member_aliases().items() if c == cid)]

    def blobs() -> Iterator[bytes]:
        for p in paths:
            f = _resolve_jailed(deps, p)
            if f is not None and f.is_file():
                with contextlib.suppress(OSError), f.open("rb") as fh:
                    yield fh.read(_MAX_GREP_FILE_BYTES)

    return bool(hosts_named_in(blobs(), [host]))


def _gcheck(deps: GraphDeps, activity: str = "") -> None:
    """Per-tool checkpoint: heartbeat + cooperative cancel + optional deadline. No throttling."""
    deps.tool_calls += 1
    if activity:
        _log.debug("refine step %d: %s", deps.tool_calls, activity)
    if deps.on_activity is not None and activity:
        with contextlib.suppress(Exception):
            deps.on_activity(activity[:_MAX_ACTIVITY])
    if deps.cancel is not None and deps.cancel():
        raise InvestigationAborted("cancelled by researcher")
    if deps.deadline is not None and time.monotonic() >= deps.deadline:
        raise InvestigationAborted("deadline reached")


def _canonical_id(deps: GraphDeps, path: str) -> str | None:
    """Resolve ``path`` to a real jailed file and return its CANONICAL graph id, or ``None``.

    Members under the primary unpacked root use the BARE workspace-relative path (matching the
    deterministic graph's ids, so flow nodes merge with skeleton nodes); files under any other root
    (the decompiled ``analysis`` tree) keep the ``label:rel`` form (they are new nodes the skeleton
    never had). A path that does not resolve inside the jail returns None (dropped by the caller).
    """
    resolved = _resolve_jailed(deps, path)
    if resolved is None:
        return None
    # first root is the primary (unpacked members); its ids are bare, like the deterministic graph
    for i, (lbl, root) in enumerate(deps.roots):
        if resolved.is_relative_to(root):
            rel = resolved.relative_to(root).as_posix()
            if i == 0:  # a sidecar folded into its data fork maps onto that node, not a new one
                rel = deps.graph.member_aliases().get(rel, rel)
            return _scrub_text(rel if i == 0 else f"{lbl}:{rel}")
    return None


def _seed_from_deterministic(kb: IntakeReport) -> RunGraph:
    """A working copy of the deterministic graph with the synthetic ``__work__`` node + its edges
    dropped — the cartographer overlays real flow onto the entry/imports/member skeleton."""
    src = kb.run_graph or RunGraph()
    graph = RunGraph(ungraphed=dict(src.ungraphed))
    for n in src.nodes:
        if n.id == "__work__":
            continue
        graph.upsert(n.id, n.role, label=n.label, detail=dict(n.detail))
        node = graph.get(n.id)
        if node is not None:
            node.important = n.important
            node.deep_read = n.deep_read
            node.rank = n.rank
            node.digest = n.digest
    for e in src.edges:
        if e.src == "__work__" or e.dst == "__work__":
            continue
        graph.link(e.src, e.dst, e.relation, evidence=e.evidence)
    return graph


def _edge_desc(edge: tuple[str, str, str]) -> str:
    """A ``(src, dst, relation)`` triple → the human ``"src -relation-> dst"`` descriptor."""
    src, dst, rel = edge
    return f"{src} -{rel}-> {dst}"


def _reconcile(
    seed_edges: set[tuple[str, str, str]], mapped_edges: set[tuple[str, str, str]]
) -> GraphReconciliation:
    """The Software-Reflexion set diff of the overlay (analyst-mapped) vs the skeleton (deterministic):
    convergent = mapped AND seed, divergent = mapped MINUS seed, absent = seed MINUS mapped. Sorted for
    a stable, reviewable artifact."""
    return GraphReconciliation(
        convergent=sorted(_edge_desc(e) for e in (mapped_edges & seed_edges)),
        divergent=sorted(_edge_desc(e) for e in (mapped_edges - seed_edges)),
        absent=sorted(_edge_desc(e) for e in (seed_edges - mapped_edges)),
    )


def _leads(kb: IntakeReport) -> str:
    """Seed the cartographer with what the investigation already surfaced: the entry, the components
    it named (+ their connections), the endpoints it judged, and the current skeleton."""
    parts: list[str] = []
    if kb.entry_point is not None:
        parts.append(f"Entry point: {kb.entry_point.path} [{kb.entry_point.kind}]")
    inv = kb.investigation
    if inv is not None:
        comps = [
            f"- {c.name} ({c.role}): connects → {', '.join(c.connections) or '—'}"
            for c in inv.components[:60]
        ]
        if comps:
            parts.append(
                "Components the investigation named (map each as a node, wire the "
                "connections as edges):\n" + "\n".join(comps)
            )
    eps = sorted(
        {
            str(f.detail.get("url") or "")
            for f in kb.findings
            if f.kind == "dead-link" and f.detail.get("url")
        }
    )
    if eps:
        parts.append(
            "Network endpoints already judged (map_endpoint each, reached_from its source "
            "file):\n" + "\n".join(f"- {e}" for e in eps[:80])
        )
    skel = kb.run_graph
    if skel is not None and skel.nodes:
        rows = [f"- {n.id} [{n.role.value}]" for n in skel.nodes if n.id != "__work__"][:60]
        parts.append("Current skeleton nodes (overlay the flow onto these):\n" + "\n".join(rows))
    return "\n\n".join(parts) or "(no leads — walk the tree from the entry point)"


def _tree(deps: GraphDeps, limit: int = _MAX_TREE_PROMPT_LINES) -> str:
    lines: list[str] = []
    for lbl, root in deps.roots:
        lines.append(f"[{lbl}] {root.name}/")
        for p in sorted(root.rglob("*")):
            if len(lines) >= limit:
                lines.append("… (tree truncated — use list_tree)")
                return "\n".join(lines)
            if p.is_file() and not is_own_record(p):
                lines.append(f"  {lbl}:{p.relative_to(root).as_posix()} ({p.stat().st_size}B)")
    return "\n".join(lines)


async def run_graph_refinement(
    kb: IntakeReport,
    workspace: Workspace,
    settings: Settings,
    *,
    model: Any,
    step_cap: int | None = None,
    deadline_s: float | None = None,
    on_activity: Callable[[str], None] | None = None,
    cancel: Callable[[], bool] | None = None,
) -> RunGraph:
    """Run the cartographer pass → a refined :class:`RunGraph` (NEVER raises; returns the best graph).

    Seeds the accumulator with the deterministic skeleton (``__work__`` dropped) and lets a no-caps
    agent overlay the flow it traced during the investigation, one grounded ``map_*`` call at a time.
    Any failure (gateway down, cancel, tool death) returns whatever was accreted so far — the graph
    only ever GAINS grounded detail, so a partial refinement is still an improvement.
    """
    deps = GraphDeps(
        roots=_resolved_roots(workspace),
        graph=_seed_from_deterministic(kb),
        on_activity=on_activity,
        cancel=cancel,
        deadline=(time.monotonic() + deadline_s) if deadline_s else None,
    )
    # Capture the deterministic skeleton's edges BEFORE the overlay accretes flow — the reflexion diff
    # (A2) reconciles what the analyst maps against exactly this baseline.
    deps.seed_edges = {(e.src, e.dst, e.relation.value) for e in deps.graph.edges}
    if not deps.roots:
        return deps.graph
    try:
        from pydantic_ai import Agent, RunContext  # noqa: TID251
        from pydantic_ai.usage import UsageLimits  # noqa: TID251
    except ImportError as exc:
        _log.warning("refine: pydantic_ai unavailable (%s) — skeleton kept", exc)
        return deps.graph
    globals()["RunContext"] = RunContext

    agent: Any = Agent(
        model,
        deps_type=GraphDeps,
        output_type=str,
        system_prompt=_load_prompt("refine-graph"),
    )

    # -- read-only navigation (path-jailed; same jail as the investigator) ---

    @agent.tool
    def list_tree(ctx: RunContext[GraphDeps], path: str = "", max_entries: int = 100) -> dict:
        """List files under a workspace dir (or all roots when path=''). Paths are 'label:rel/path'."""
        _gcheck(ctx.deps, f"listing {path or 'the workspace'}")
        cap = min(int(max_entries or 100), _MAX_TREE_ENTRIES)
        entries: list[str] = []
        scopes = (
            [b]
            if path and (b := _resolve_jailed(ctx.deps, path)) and b.is_dir()
            else [root for _, root in ctx.deps.roots]
        )
        for scope in scopes:
            for p in sorted(scope.rglob("*")):
                if len(entries) >= cap:
                    return {"entries": entries, "truncated": True}
                if p.is_file() and not is_own_record(p):
                    entries.append(f"{_rel_label(ctx.deps, p)} ({p.stat().st_size}B)")
        return {"entries": entries, "truncated": False}

    @agent.tool
    def grep_sources(ctx: RunContext[GraphDeps], pattern: str, max_hits: int = 20) -> dict:
        """Regex-search the workspace's TEXT files (find who references/loads/calls what)."""
        _gcheck(ctx.deps, f"searching for /{pattern}/")
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return {"error": f"bad pattern: {exc}"}
        cap = min(int(max_hits or 20), _MAX_GREP_HITS)
        hits: list[str] = []
        for _, root in ctx.deps.roots:
            for p in sorted(root.rglob("*")):
                if len(hits) >= cap:
                    return {"hits": hits, "truncated": True}
                if not p.is_file() or p.stat().st_size > _MAX_GREP_FILE_BYTES or is_own_record(p):
                    continue
                try:
                    head = p.open("rb").read(2048)
                    if not _is_texty(p, head):
                        continue
                    text = p.read_bytes()[:_MAX_GREP_FILE_BYTES].decode("utf-8", "replace")
                except OSError:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if rx.search(line):
                        hits.append(
                            f"{_rel_label(ctx.deps, p)}:{i}: {mask_personal_contacts(line.strip()[:200])}"
                        )
                        if len(hits) >= cap:
                            break
        return {"hits": hits, "truncated": False}

    @agent.tool
    def read_slice(
        ctx: RunContext[GraphDeps], path: str, start_line: int = 1, max_bytes: int = 4000
    ) -> dict:
        """Read a bounded slice of one workspace file (verify a node path or a flow relation)."""
        _gcheck(ctx.deps, f"reading {path}")
        f = _resolve_jailed(ctx.deps, path)
        if f is None or not f.is_file():
            return {"error": f"no such workspace file: {path}"}
        cap = min(int(max_bytes or 4000), _MAX_READ_BYTES)
        try:
            head = f.open("rb").read(2048)
            if _is_texty(f, head):
                lines = f.read_bytes().decode("utf-8", "replace").splitlines()
                start = max(1, int(start_line or 1))
                out, size = [], 0
                for i, line in enumerate(lines[start - 1 :], start):
                    entry = f"{i}: {line}"
                    size += len(entry) + 1
                    if size > cap:
                        break
                    out.append(entry)
                return {
                    "path": _rel_label(ctx.deps, f),
                    "text": mask_personal_contacts("\n".join(out)),
                }
            raw = f.open("rb").read(cap)
        except OSError as exc:
            return {"error": str(exc)}
        strings = [s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e]{5,}", raw)[:80]]
        return {
            "path": _rel_label(ctx.deps, f),
            "strings": [mask_personal_contacts(x) for x in strings],
        }

    # -- graph-authoring tools (grounded accretion into deps.graph) ----------

    @agent.tool
    def map_node(ctx: RunContext[GraphDeps], id: str, role: str = "data", label: str = "") -> dict:
        """Record ONE crucial component as a graph node. ``id`` MUST be a real workspace path (a
        member or a decompiled-output file). Ungrounded ids are dropped. role: entry|binary|dll|
        runtime|data|config|asset|archive."""
        _gcheck(ctx.deps, f"map node {id}")
        cid = _canonical_id(ctx.deps, id)
        if cid is None:
            ctx.deps.dropped.append(f"node:{id}")
            return {"status": "dropped", "reason": f"no such workspace file: {id} (invented?)"}
        node_role = _ROLE_BY_NAME.get(str(role).lower(), NodeRole.DATA)
        ctx.deps.graph.upsert(cid, node_role, label=label or Path(cid).name)
        ctx.deps.grounded += 1
        return {"status": "ok", "id": cid, "role": node_role.value}

    @agent.tool
    def map_endpoint(
        ctx: RunContext[GraphDeps], value: str, reached_from: str = "", purpose: str = ""
    ) -> dict:
        """Record a network endpoint the work reaches + the node it is reached FROM (the file whose
        code issues the request). ``value`` is the URL/host/IP; ``reached_from`` a node id."""
        _gcheck(ctx.deps, f"map endpoint {value}")
        # STRICT: only a validated URL or host is an endpoint. No raw fallback — that let Lingo
        # expressions (member("URL2").text) and bare/truncated schemes (http://, http://www...) in
        # as "network" nodes. A value that clears neither hygiene gate is not an endpoint → drop it.
        ep = clean_url(value) or clean_host(value)
        if not ep or "." not in ep.split("//")[-1].split("/")[0]:  # must have a real dotted host
            ctx.deps.dropped.append(f"endpoint:{value}")
            return {"status": "dropped", "reason": f"not a valid endpoint: {value!r}"}
        if not _host_named(ctx.deps, endpoint_host(ep)):
            ctx.deps.dropped.append(f"endpoint:{value}")
            return {
                "status": "dropped",
                "reason": f"no file of the work names {endpoint_host(ep)!r} — map only addresses "
                "the work's own files or decompiled code write",
            }
        detail: dict[str, object] = {"status": "likely-dead"}
        if purpose:
            detail["purpose"] = purpose[:200]
        ctx.deps.graph.upsert(ep, NodeRole.NETWORK, label=ep, detail=detail)
        net = ctx.deps.graph.get(ep)
        if net is not None:
            net.important = True
        ctx.deps.grounded += 1
        src = _canonical_id(ctx.deps, reached_from) if reached_from else None
        if src is not None and not _file_names_host(ctx.deps, reached_from, endpoint_host(ep)):
            # a referrer that never writes the address is the model's guess: an edge from a
            # source file would make the address "declared in the work's code" (a fetch)
            ctx.deps.dropped.append(f"edge:{src}->{ep}")
            return {
                "status": "ok",
                "endpoint": ep,
                "note": f"{src} does not write {endpoint_host(ep)!r} — endpoint unlinked; "
                "reached_from must be the file whose code or data holds the address",
            }
        if src is not None:
            ctx.deps.graph.link(src, ep, EdgeRelation.CONNECTS, evidence=f"reached from {src}")
            ctx.deps.mapped_edges.add((src, ep, EdgeRelation.CONNECTS.value))
            return {"status": "ok", "endpoint": ep, "reached_from": src}
        return {"status": "ok", "endpoint": ep, "note": "no grounded source — endpoint unlinked"}

    @agent.tool
    def map_flow(ctx: RunContext[GraphDeps], src: str, dst: str, relation: str = "reads") -> dict:
        """Record ONE directed flow edge between two node ids you have mapped. relation: entry-of|
        imports|reads|contains|connects|includes|links|navigates. Use navigates for a control transfer
        between scenes/movies (Director ``go to movie``, Flash ``loadMovie``/``gotoAndPlay``, stack ->
        stack); includes for a page/scene composing a sub-resource; links for a hyperlink. Both ends
        must ground to real files (or dst an endpoint)."""
        _gcheck(ctx.deps, f"map flow {src} -{relation}-> {dst}")
        rel = _REL_BY_NAME.get(str(relation).lower().replace("_", "-"), EdgeRelation.READS)
        csrc = _canonical_id(ctx.deps, src)
        # dst may be an already-mapped endpoint (network node) or a real file
        cdst = _canonical_id(ctx.deps, dst)
        if cdst is None and ctx.deps.graph.get(dst) is not None:
            cdst = dst  # an endpoint / already-known node id
        if csrc is None or cdst is None:
            ctx.deps.dropped.append(f"flow:{src}->{dst}")
            return {"status": "dropped", "reason": "src or dst does not ground to a known node"}
        target = ctx.deps.graph.get(cdst)
        if (
            rel is EdgeRelation.CONNECTS
            and target is not None
            and target.role is not NodeRole.NETWORK
        ):
            ctx.deps.dropped.append(f"flow:{src}->{dst}")
            return {
                "status": "dropped",
                "reason": f"connects needs a network endpoint; {cdst} is a file of the work (a "
                "cable link to another machine is hardware, recorded by the hardware readers)",
            }
        ctx.deps.graph.link(csrc, cdst, rel, evidence=f"{rel.value} (analyst-traced)")
        ctx.deps.mapped_edges.add((csrc, cdst, rel.value))
        ctx.deps.grounded += 1
        return {"status": "ok", "edge": f"{csrc} -{rel.value}-> {cdst}"}

    prompt = _scrub_text(
        f"Artwork: {kb.source.filename}\n\n"
        f"WHAT THE INVESTIGATION FOUND (build the flow graph from this):\n{_leads(kb)}\n\n"
        f"EVIDENCE WORKSPACE (roots are the jail; node ids are label:path):\n{_tree(deps)}\n\n"
        "Map the COMPLETE run graph now — every crucial component a node, every load/read/call/"
        "fetch an edge, every endpoint reached from its source. Take your time; preserve all detail."
    )
    cap = step_cap if step_cap is not None else settings.investigate.max_steps
    limits = UsageLimits(request_limit=cap)
    try:
        async with agent.iter(prompt, deps=deps, usage_limits=limits) as run:
            async for node in run:
                _emit_reasoning(deps, node)  # surface the cartographer's reasoning too
    except Exception as exc:  # cancel / gateway / tool death → keep what was accreted
        _log.warning(
            "refine: pass ended (%s: %s) — keeping accreted graph", type(exc).__name__, exc
        )
    # A2: reconcile the analyst's traced flow against the deterministic skeleton (even on partial/
    # cancelled runs — whatever was mapped so far is still auditable against the baseline).
    reconciliation = _reconcile(deps.seed_edges, deps.mapped_edges)
    deps.graph.reconciliation = reconciliation
    _log.info(
        "refine: %d node(s), %d edge(s); %d grounded map call(s), %d dropped; "
        "reflexion: %d convergent, %d divergent, %d absent",
        len(deps.graph.nodes),
        len(deps.graph.edges),
        deps.grounded,
        len(deps.dropped),
        len(reconciliation.convergent),
        len(reconciliation.divergent),
        len(reconciliation.absent),
    )
    return deps.graph


__all__ = ["GraphDeps", "run_graph_refinement"]
