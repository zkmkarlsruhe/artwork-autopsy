"""Deterministic BehaviorMap builder + a Mermaid renderer (understand-layer design, MVP slice 2).

``build_behavior_map(kb)`` LIFTS the accumulated Findings + the structural RunGraph into the semantic
:class:`~autopsy.domain.behavior_map.BehaviorMap` — the highest-value first slice: it needs NO LLM
and runs in ``--no-llm`` (deterministic, so the archival record never depends on a model). Because
every analyze module funnels through Findings + the run graph, this is the union of ALL modules for
free. A module MAY additionally emit a richer ``finding.detail['map'] = {nodes, edges}`` side-output;
those are folded in here too (the post-MVP seam, wired now so a module can start using it).

PURE domain logic — NO framework import (charter). Idempotent: re-running on the same KB yields the
same map (``upsert``/``link`` dedup + merge), so a runtime observation re-run folds in cleanly.

The lift (understand-layer design "The behavior map"):
  * ``entry_point``                      -> a root ``component`` that ``invokes`` a main ``behavior``;
  * ``runtime`` / ``runtime-suggestion`` -> ``runtime-dependency`` nodes + ``depends-on`` edges;
  * ``dependency`` (signal=capability)   -> ``behavior`` nodes (what it DOES: opens sockets, fetches
                                            URLs) + ``invokes``; network-reaching ones seed an endpoint;
  * RunGraph ``imports`` edges           -> ``runtime-dependency`` (linked lib) + ``depends-on``;
  * RunGraph ``network`` + ``dead-link`` -> ``network-endpoint`` + ``talks-to``;
  * RunGraph ``asset``                   -> ``media-asset`` + ``renders``;
  * RunGraph ``config``/``data``+``reads``-> ``state-store`` + ``reads``;
  * ``fidelity_risk``                    -> annotates the behavior (guest) / output (host) it concerns.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNode,
    BehaviorNodeKind,
    BehaviorRelation,
    Provenance,
)
from autopsy.domain.graph import canon_runtime
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

#: The synthetic id of the artwork's primary behaviour node (what the work DOES, at a glance).
_MAIN_BEHAVIOR = "behavior:main"
#: The synthetic id of the primary rendered-output node (a fidelity host-risk anchor).
_DISPLAY_OUTPUT = "output:display"


def _component_id(member: str) -> str:
    """The stable behavior-node id for a component anchored to member path ``member``."""
    return f"component:{member}"


def _observed(f: Finding) -> Literal["static", "runtime"]:
    """Whether a finding was parsed statically or OBSERVED at runtime (rvmc observation write-back)."""
    if str(f.detail.get("observed")) == "runtime" or "rvmc" in f.source_tool.lower():
        return "runtime"
    return "static"


# ---------------------------------------------------------------------------
# The builder
# ---------------------------------------------------------------------------


def build_behavior_map(kb: IntakeReport) -> BehaviorMap:
    """Lift ``kb``'s Findings + RunGraph into a semantic :class:`BehaviorMap` (deterministic, no LLM).

    Idempotent — safe to re-run each round / after a runtime observation write-back (merge/dedup).
    """
    bmap = BehaviorMap()
    graph = kb.run_graph

    root_id = _lift_entry_point(kb, bmap)
    _lift_runtimes(kb, bmap, root_id)
    _lift_capabilities(kb, bmap, root_id)
    _lift_imports(graph, bmap)
    _lift_network(kb, graph, bmap, root_id)
    _lift_assets_and_state(graph, bmap, root_id)
    _lift_fidelity_risks(kb, bmap, root_id)
    _fold_detail_maps(kb, bmap)
    _fold_derived_casts(kb, bmap)
    return bmap


def _fold_derived_casts(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Fold a carved DERIVATIVE (e.g. a Director cast carved out of a projector) into its parent.

    ``director_cast`` carves the embedded movie into its own member so ProjectorRays can read it — but
    that movie is NOT a second work: it's the INSIDE of the projector. Left alone it surfaces as a
    separate ``component`` (its net-Lingo findings hang off it), which reads as "a second thing." So:
    re-point every edge on the carved component onto the parent (the projector) component, drop the
    now-empty carved component, and keep the carving only as a ``media-asset`` tagged ``derived_from``
    the parent — one work, its inner cast shown as derived (GENERAL: any ``derived_from`` finding)."""
    graph = kb.run_graph
    # carved member id → parent (projector) member id, from the director-cast findings.
    derived: dict[str, str] = {}
    for f in kb.findings:
        if f.kind == "director-cast" and f.target_path:
            carved = str(f.detail.get("carved") or "")
            if not carved:
                continue
            carved_id = _member_for_target(graph, carved)
            parent_id = _member_for_target(graph, f.target_path)
            if carved_id != parent_id:
                derived[carved_id] = parent_id
    if not derived:
        return
    for carved_id, parent_id in derived.items():
        carved_cid, parent_cid = _component_id(carved_id), _component_id(parent_id)
        if bmap.get(carved_cid) is None or bmap.get(parent_cid) is None:
            continue
        # Re-point the carved component's edges onto the parent (dropping self-loops / exact dups).
        for e in bmap.edges:
            if e.src == carved_cid:
                e.src = parent_cid
            if e.dst == carved_cid:
                e.dst = parent_cid
        bmap.edges = [e for e in bmap.edges if e.src != e.dst]
        _dedup_edges(bmap)
        bmap.nodes = [n for n in bmap.nodes if n.id != carved_cid]  # drop the duplicate component
        asset = bmap.get(f"asset:{carved_id}")
        if asset is not None:
            asset.detail["derived_from"] = parent_id
            bmap.link(
                parent_cid,
                asset.id,
                BehaviorRelation.RENDERS,
                summary=f"carved from {Path(parent_id).name} (embedded cast)",
                provenance=[Provenance(source="director_cast", from_finding="director-cast")],
            )


def _dedup_edges(bmap: BehaviorMap) -> None:
    """Drop duplicate (src, dst, relation) edges after a re-point (keeps the first)."""
    seen: set[tuple[str, str, str]] = set()
    kept = []
    for e in bmap.edges:
        key = (e.src, e.dst, e.relation.value)
        if key in seen:
            continue
        seen.add(key)
        kept.append(e)
    bmap.edges = kept


def _lift_entry_point(kb: IntakeReport, bmap: BehaviorMap) -> str | None:
    """The entry point -> a root ``component`` that ``invokes`` the work's main ``behavior``."""
    ep = kb.entry_point
    if ep is None:
        return None
    root_id = _component_id(ep.path)
    prov = Provenance(source="entry_point", from_finding="entry-point", observed="static")
    verdict = kb.verdict or f"{ep.kind} launched by {Path(ep.path).name}"
    bmap.upsert(
        root_id,
        BehaviorNodeKind.COMPONENT,
        label=Path(ep.path).name,
        summary=verdict,
        layer=Layer.GUEST,
        confidence=Confidence.HIGH,
        provenance=[prov],
        source_refs=[ep.path],
        detail={"entry_kind": ep.kind},
    )
    bmap.upsert(
        _MAIN_BEHAVIOR,
        BehaviorNodeKind.BEHAVIOR,
        label=kb.work_kind or "runs",
        summary=verdict,
        layer=Layer.GUEST,
        confidence=Confidence.MEDIUM,
        provenance=[Provenance(source="behavior-lift", observed="static")],
        source_refs=[ep.path],
    )
    bmap.link(
        root_id,
        _MAIN_BEHAVIOR,
        BehaviorRelation.INVOKES,
        summary="the entry point drives the work",
        confidence=Confidence.HIGH,
        provenance=[prov],
        evidence=ep.evidence,
    )
    return root_id


def _lift_runtimes(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Runtimes -> ``runtime-dependency`` nodes + ``depends-on`` edges (what the work needs to run).

    Sources both the PROJECTED canonical runtime list (``layers.guest.runtime``) and the raw
    ``runtime`` / ``runtime-suggestion`` Findings (so a module's own name + evidence + provenance ride
    along, and a runtime OBSERVED at runtime folds in with ``observed='runtime'``).
    """
    # A runtime has ONE canonical identity. The same runtime otherwise splits into several
    # ``depends-on`` nodes because each source phrases it differently ("director" / "Macromedia/Adobe
    # Director & Shockwave" / "classic_mac" / "Classic Mac OS (forks / HyperCard / carriers)" …). Key
    # EVERY runtime node on the shared ``canon_runtime`` (module_ids + labels collapse to one name), so
    # the projection and the findings land on the SAME node.
    def _emit(name: object, *, provenance: Provenance, base_vm: object = None) -> None:
        if not (isinstance(name, str) and name):
            return  # a non-str runtime (an LLM returning a LIST) never spawns a node
        label = canon_runtime(name)
        dep_id = f"runtime:{label}"
        bmap.upsert(
            dep_id,
            BehaviorNodeKind.RUNTIME_DEPENDENCY,
            label=label,
            summary=f"requires the {label} runtime",
            layer=Layer.GUEST,
            confidence=Confidence.HIGH,
            provenance=[provenance],
            detail={"base_vm": base_vm} if base_vm else None,
        )
        if root_id is not None:
            bmap.link(
                root_id,
                dep_id,
                BehaviorRelation.DEPENDS_ON,
                summary=f"needs {label}",
                confidence=Confidence.HIGH,
                provenance=[provenance],
            )

    for rt in kb.layers.guest.runtime:
        _emit(rt, provenance=Provenance(source="runtime-projection", observed="static"))
    for f in kb.findings:
        if f.kind not in ("runtime", "runtime-suggestion"):
            continue
        # NODE creation needs a CANONICAL runtime KEY (module_id or a runtime name). A prose-only
        # finding with neither (an LLM's "X is a classic Mac application entry point") does NOT spawn a
        # node — it corroborates; its prose still lives as a Finding.
        name = f.detail.get("runtime") or f.detail.get("module_id")
        _emit(
            name,
            provenance=Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f)),
            base_vm=f.detail.get("base_vm"),
        )


def _lift_capabilities(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Capability findings -> ``behavior`` nodes (what the work DOES) + ``invokes`` edges.

    This is the fix for the "the report ignores the inner workings" gap: a deep reader that fingerprints
    a behavioural CAPABILITY (network I/O, URL-fetching, an HTTP client, a browser bridge) emits a
    ``dependency`` finding tagged ``detail['signal']=='capability'``. Those never reached the behavior
    map (only ``runtime`` findings did), so a net-art work read its sockets/Net-Lingo strings yet the
    write-up still said "network: none". Lift them by the STRUCTURED ``signal`` field (not by string-
    matching prose — general, works for any capability a reader adds).

    A capability flagged ``detail['reaches_network']`` ALSO seeds a ``network-endpoint`` placeholder +
    a ``talks-to`` edge, so the network layer reflects "reaches the network (endpoint computed at
    runtime — not statically resolved)" instead of a false "no endpoints".
    """
    for f in kb.findings:
        if f.kind != "dependency" or f.detail.get("signal") != "capability":
            continue
        label = str(f.detail.get("identified") or f.summary)
        cap_id = f"capability:{label}"
        prov = Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        note = str(f.detail.get("note") or "")
        # Normalise the finding's target_path (deep readers report an ABSOLUTE workspace path) to the
        # workspace-RELATIVE run-graph member id, so the capability hangs off the SAME component node
        # as the entry-point lift instead of spawning a duplicate absolute-path component (which
        # surfaced as a second bogus top-level node in the map).
        member = _member_for_target(kb.run_graph, f.target_path) if f.target_path else None
        bmap.upsert(
            cap_id,
            BehaviorNodeKind.BEHAVIOR,
            label=label,
            summary=(note or f"the work has capability: {label}"),
            layer=f.layer,
            confidence=f.confidence,
            provenance=[prov],
            source_refs=[member] if member else None,
            detail={"capability": True, "reaches_network": bool(f.detail.get("reaches_network"))},
        )
        src_id = _lift_component(kb.run_graph, bmap, member) if member else root_id
        if src_id is not None:
            bmap.link(
                src_id,
                cap_id,
                BehaviorRelation.INVOKES,
                summary=f.summary,
                confidence=f.confidence,
                provenance=[prov],
                evidence=f.evidence,
            )
        # A network-reaching capability means the work talks to the network even when NO literal
        # endpoint was extracted (net-art computes URLs in code / the Director cast). Seed a
        # placeholder endpoint so the network layer isn't falsely empty.
        if f.detail.get("reaches_network") and src_id is not None:
            ep_id = _upsert_endpoint(
                bmap,
                "(endpoint computed at runtime — not statically resolved)",
                status="capability-only",
                f=f,
            )
            bmap.link(
                src_id,
                ep_id,
                BehaviorRelation.TALKS_TO,
                summary=f"reaches the network via {label}",
                confidence=f.confidence,
                provenance=[prov],
                evidence=f.evidence,
            )


def _lift_imports(graph: RunGraph, bmap: BehaviorMap) -> None:
    """RunGraph ``imports`` edges -> a ``runtime-dependency`` (the linked lib) + ``depends-on``."""
    for e in graph.edges:
        if e.relation is not EdgeRelation.IMPORTS:
            continue
        dep_id = f"lib:{e.dst}"
        dst = graph.get(e.dst)
        summary = (
            f"links {e.dst}"
            if dst is None or not dst.detail.get("runtime")
            else f"links {e.dst} ({dst.detail['runtime']})"
        )
        bmap.upsert(
            dep_id,
            BehaviorNodeKind.RUNTIME_DEPENDENCY,
            label=e.dst,
            summary=summary,
            layer=Layer.GUEST,
            confidence=Confidence.HIGH,
            provenance=[
                Provenance(source="run-graph", from_finding="dependency", observed="static")
            ],
            source_refs=[e.dst],
        )
        src_id = _lift_component(graph, bmap, e.src)
        bmap.link(
            src_id,
            dep_id,
            BehaviorRelation.DEPENDS_ON,
            summary=f"imports {e.dst}",
            confidence=Confidence.HIGH,
            provenance=[
                Provenance(source="run-graph", from_finding="dependency", observed="static")
            ],
            evidence=e.evidence,
        )


def _lift_network(
    kb: IntakeReport, graph: RunGraph, bmap: BehaviorMap, root_id: str | None
) -> None:
    """RunGraph ``network`` nodes + ``dead-link`` findings -> ``network-endpoint`` + ``talks-to``."""
    for n in graph.network_nodes():
        _upsert_endpoint(bmap, n.id, status=str(n.detail.get("status") or "likely-dead"))
    for e in graph.edges:
        if e.relation is not EdgeRelation.CONNECTS:
            continue
        src_id = _lift_component(graph, bmap, e.src)
        bmap.link(
            src_id,
            f"endpoint:{e.dst}",
            BehaviorRelation.TALKS_TO,
            summary=f"reaches {e.dst}",
            confidence=Confidence.MEDIUM,
            provenance=[Provenance(source="run-graph", from_finding="network", observed="static")],
            evidence=e.evidence,
        )
    # dead-link findings (deep_text / module deep-readers) — a talks-to from the referencing member,
    # or (when unattributable) from the root component.
    for f in kb.findings:
        if f.kind != "dead-link":
            continue
        url = str(f.detail.get("url") or f.summary)
        ep_id = _upsert_endpoint(
            bmap, url, status=str(f.detail.get("status") or "likely-dead"), f=f
        )
        dl_src = _lift_component(graph, bmap, f.target_path) if f.target_path else root_id
        if dl_src is not None:
            bmap.link(
                dl_src,
                ep_id,
                BehaviorRelation.TALKS_TO,
                summary=f"reaches {url}",
                confidence=f.confidence,
                provenance=[
                    Provenance(
                        source=f.source_tool, from_finding="dead-link", observed=_observed(f)
                    )
                ],
                evidence=f.evidence,
            )


def _lift_assets_and_state(graph: RunGraph, bmap: BehaviorMap, root_id: str | None) -> None:
    """RunGraph asset nodes -> ``media-asset`` (rendered); config/data -> ``state-store`` (read).

    Isolated members are seeded from node roles; ``reads`` edges then wire the concrete src->dst
    relation (``renders`` for a media asset, ``reads`` for a state store).
    """
    for n in graph.nodes:
        if n.id.startswith("__"):
            continue
        if n.role is NodeRole.ASSET:
            # SEED the asset node only — do NOT assert ``root --RENDERS--> asset`` here. A bundled
            # asset with no read/render evidence is not proof the work renders it; the RENDERS edge
            # is emitted below ONLY from a concrete ``reads``-edge (the evidence-backed path).
            _upsert_asset(bmap, n.id, n.label)
        elif n.role in (NodeRole.CONFIG, NodeRole.DATA):
            _upsert_state(bmap, n.id, n.label)

    for e in graph.edges:
        if e.relation is not EdgeRelation.READS:
            continue
        dst = graph.get(e.dst)
        role = dst.role if dst is not None else NodeRole.DATA
        src_id = _lift_component(graph, bmap, e.src)
        if role is NodeRole.ASSET:
            a_id = _upsert_asset(bmap, e.dst, dst.label if dst else "")
            bmap.link(
                src_id,
                a_id,
                BehaviorRelation.RENDERS,
                summary=f"renders {e.dst}",
                provenance=[
                    Provenance(source="run-graph", from_finding="reads", observed="static")
                ],
                evidence=e.evidence,
            )
        else:
            s_id = _upsert_state(bmap, e.dst, dst.label if dst else "")
            bmap.link(
                src_id,
                s_id,
                BehaviorRelation.READS,
                summary=f"reads {e.dst}",
                provenance=[
                    Provenance(source="run-graph", from_finding="reads", observed="static")
                ],
                evidence=e.evidence,
            )


def _lift_fidelity_risks(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Fidelity risks ANNOTATE the behaviour (guest) / output (host) they concern (identity-defining)."""
    for fr in kb.fidelity_risks:
        note = f"[{fr.layer.value}] {fr.property}: {fr.note}"
        if fr.layer is Layer.HOST:
            bmap.upsert(
                _DISPLAY_OUTPUT,
                BehaviorNodeKind.OUTPUT,
                label="rendered display",
                summary=f"{fr.property} — {fr.note}",
                layer=Layer.HOST,
                confidence=Confidence.MEDIUM,
                provenance=[
                    Provenance(source="fidelity", from_finding="fidelity_risk", observed="static")
                ],
            )
            _annotate_risk(bmap.get(_DISPLAY_OUTPUT), note)
            if root_id is not None:
                bmap.link(
                    root_id,
                    _DISPLAY_OUTPUT,
                    BehaviorRelation.RENDERS,
                    summary=fr.property,
                    provenance=[Provenance(source="fidelity", observed="static")],
                    evidence=fr.evidence,
                )
        else:
            _annotate_risk(bmap.get(_MAIN_BEHAVIOR), note)


def _fold_detail_maps(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Fold any module ``finding.detail['map'] = {nodes, edges}`` side-output into the map.

    The richer, post-MVP seam (understand-layer design): a module contributes semantic nodes/edges
    directly (e.g. java: "this component captures a webcam via QTJava and renders full-screen").
    Malformed contributions are skipped defensively — a bad module payload never sinks the lift.
    """
    for f in kb.findings:
        payload = f.detail.get("map")
        if not isinstance(payload, dict):
            continue
        prov = Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        raw_nodes = payload.get("nodes")
        if isinstance(raw_nodes, list):
            for nd in raw_nodes:
                if not isinstance(nd, dict):
                    continue
                nid = str(nd.get("id") or "")
                if not nid:
                    continue
                kind = _coerce_kind(nd.get("kind"))
                if kind is None:  # invalid kind → SKIP (don't fabricate a false ``component``)
                    continue
                nd_detail = nd.get("detail")
                bmap.upsert(
                    nid,
                    kind,
                    label=str(nd.get("label", "")),
                    summary=str(nd.get("summary", "")),
                    layer=_coerce_layer(nd.get("layer")),
                    confidence=_coerce_confidence(nd.get("confidence")),
                    provenance=[prov],
                    source_refs=[str(r) for r in nd.get("source_refs", []) if r]
                    if isinstance(nd.get("source_refs"), list)
                    else None,
                    detail=nd_detail if isinstance(nd_detail, dict) else None,
                )
        raw_edges = payload.get("edges")
        if isinstance(raw_edges, list):
            for ed in raw_edges:
                if not isinstance(ed, dict):
                    continue
                src = str(ed.get("src") or "")
                dst = str(ed.get("dst") or "")
                if not src or not dst:
                    continue
                relation = _coerce_relation(ed.get("relation"))
                if (
                    relation is None
                ):  # invalid relation → SKIP (don't fabricate a false ``invokes``)
                    continue
                bmap.link(
                    src,
                    dst,
                    relation,
                    summary=str(ed.get("summary", "")),
                    confidence=_coerce_confidence(ed.get("confidence")),
                    provenance=[prov],
                    evidence=str(ed.get("evidence", "")),
                )


# ---------------------------------------------------------------------------
# Small upsert helpers (consistent id schemes so contributions merge, not duplicate)
# ---------------------------------------------------------------------------


def _member_for_target(graph: RunGraph, target_path: str) -> str:
    """Resolve a finding's ``target_path`` (often an ABSOLUTE workspace path) to the workspace-relative
    run-graph member id it refers to, so behavior-map components key on ONE id space (no absolute-vs-
    relative duplicate). Exact-id match first, then basename match against a graph node, else basename."""
    if graph.get(target_path) is not None:
        return target_path
    base = Path(target_path).name
    return next((n.id for n in graph.nodes if Path(n.id).name == base), base)


def _lift_component(graph: RunGraph, bmap: BehaviorMap, member: str) -> str:
    """Get-or-create the ``component`` node for a member (the entry maps to the root).

    ALWAYS normalises ``member`` to the canonical workspace-relative run-graph id first — deep readers
    report absolute / prefixed paths, and keying components on the raw string spawned duplicate
    component nodes for the SAME file (absolute vs relative vs unpacked-prefixed). Centralised here so
    every caller (capabilities, network, reads/renders) shares one id space."""
    member = _member_for_target(graph, member)
    cid = _component_id(member)
    node = graph.get(member)
    bmap.upsert(
        cid,
        BehaviorNodeKind.COMPONENT,
        label=node.label if node is not None else Path(member).name,
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return cid


def _upsert_endpoint(bmap: BehaviorMap, url: str, *, status: str, f: Finding | None = None) -> str:
    """Get-or-create a ``network-endpoint`` node for ``url``."""
    ep_id = f"endpoint:{url}"
    prov = (
        Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        if f is not None
        else Provenance(source="run-graph", from_finding="network", observed="static")
    )
    bmap.upsert(
        ep_id,
        BehaviorNodeKind.NETWORK_ENDPOINT,
        label=url,
        summary=f"reaches {url} ({status})",
        layer=Layer.NETWORK,
        confidence=Confidence.MEDIUM,
        provenance=[prov],
        source_refs=[url],
        detail={"status": status},
    )
    return ep_id


def _upsert_asset(bmap: BehaviorMap, member: str, label: str) -> str:
    a_id = f"asset:{member}"
    bmap.upsert(
        a_id,
        BehaviorNodeKind.MEDIA_ASSET,
        label=label or Path(member).name,
        summary=f"media asset {label or Path(member).name}",
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return a_id


def _upsert_state(bmap: BehaviorMap, member: str, label: str) -> str:
    s_id = f"state:{member}"
    bmap.upsert(
        s_id,
        BehaviorNodeKind.STATE_STORE,
        label=label or Path(member).name,
        summary=f"config/data store {label or Path(member).name}",
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return s_id


def _annotate_risk(node: BehaviorNode | None, note: str) -> None:
    """Record an identity-defining fidelity risk on ``node.detail['fidelity_risks']`` (typed-safe)."""
    if node is None:
        return
    existing = node.detail.get("fidelity_risks")
    items: list[str] = [str(x) for x in existing] if isinstance(existing, list) else []
    if note not in items:
        items.append(note)
    node.detail["fidelity_risks"] = items


# ---------------------------------------------------------------------------
# Coercion for the richer detail['map'] seam (defensive — a bad module payload never crashes)
# ---------------------------------------------------------------------------


def _coerce_kind(value: object) -> BehaviorNodeKind | None:
    """A valid node kind, or ``None`` for a malformed one (the caller SKIPS it — never defaults to a
    real ``component``, which would fabricate a false semantic node from a bad module payload)."""
    try:
        return BehaviorNodeKind(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_relation(value: object) -> BehaviorRelation | None:
    """A valid relation, or ``None`` for a malformed one (the caller SKIPS it — never defaults to a
    real ``invokes`` edge, which would fabricate a false semantic relation from a bad payload)."""
    try:
        return BehaviorRelation(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_layer(value: object) -> Layer | None:
    if value is None:
        return None
    try:
        return Layer(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_confidence(value: object) -> Confidence:
    try:
        return Confidence(str(value).strip().lower())
    except ValueError:
        return Confidence.MEDIUM


# ---------------------------------------------------------------------------
# Mermaid renderer (reuses the kb.run_diagram_mermaid pattern)
# ---------------------------------------------------------------------------


#: Per-kind Mermaid node shape (kept ASCII-safe for any markdown renderer), mirroring kb._MERMAID_SHAPE.
_MERMAID_SHAPE: dict[BehaviorNodeKind, tuple[str, str]] = {
    BehaviorNodeKind.COMPONENT: ("([", "])"),  # stadium — a runnable component
    BehaviorNodeKind.BEHAVIOR: ("[[", "]]"),  # subroutine — something it DOES
    BehaviorNodeKind.MEDIA_ASSET: ("(", ")"),  # rounded — a media asset
    BehaviorNodeKind.INPUT_DEVICE: (">", "]"),  # asymmetric — an input
    BehaviorNodeKind.OUTPUT: ("[/", "/]"),  # parallelogram — an output surface
    BehaviorNodeKind.NETWORK_ENDPOINT: ("{{", "}}"),  # hexagon — an external endpoint
    BehaviorNodeKind.EXTERNAL_SERVICE: ("{{", "}}"),
    BehaviorNodeKind.RUNTIME_DEPENDENCY: ("[(", ")]"),  # cylinder — a runtime/lib dependency
    BehaviorNodeKind.STATE_STORE: ("[(", ")]"),
}


def _mermaid_id(node_id: str) -> str:
    """A Mermaid-safe identifier (alphanumerics + underscore) for a node id."""
    safe = "".join(c if c.isalnum() else "_" for c in node_id)
    return f"n_{safe}" if safe and not safe[0].isalpha() else (safe or "n_x")


def behavior_diagram_mermaid(bmap: BehaviorMap) -> str:
    """Render the BehaviorMap as a Mermaid ``flowchart`` (reuses the ``run_diagram_mermaid`` pattern).

    Nodes shaped by kind, edges labelled by relation. Uses the ``mermaidjs`` fence in the doc.
    """
    lines = ["flowchart LR"]
    for n in bmap.nodes:
        open_b, close_b = _MERMAID_SHAPE.get(n.kind, ("[", "]"))
        label = (n.label or n.id).replace('"', "'")
        runtime_flag = "!" if any(p.observed == "runtime" for p in n.provenance) else ""
        conflict_flag = "?" if n.conflicts else ""
        lines.append(
            f'    {_mermaid_id(n.id)}{open_b}"{label}{runtime_flag}{conflict_flag}"{close_b}'
        )
    for e in bmap.edges:
        lines.append(f"    {_mermaid_id(e.src)} -- {e.relation.value} --> {_mermaid_id(e.dst)}")
    return "\n".join(lines)


__all__ = ["behavior_diagram_mermaid", "build_behavior_map"]
