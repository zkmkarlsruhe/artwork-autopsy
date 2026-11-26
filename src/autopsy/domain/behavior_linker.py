"""The behavior-map cross-module linker — weld the per-format fragments into ONE chain.

Each per-format module (``web_behavior``, ``nes_rom``, the code-semantics readers, …) posts its OWN
hop into the shared :class:`~autopsy.domain.behavior_map.BehaviorMap` and names the NEXT hop by an
unresolved string — a POST target (``submit.php``), a shell argv (``./getnews.sh``), a curl URL. So a
polyglot work (Flash -> PHP -> bash -> net) lands as DISCONNECTED fragments: the components exist but
nothing links ``index.html -> submit.php -> getnews.sh -> endpoint``.

This pass is the blackboard LINKER (design: ``docs/design/behavior-linker-design.md``; prior art:
CHARON EuroS&P'25 name-based join, Joern ``CALL -> METHOD`` edge, TChecker's resolve->reveal->repeat
fixpoint). It runs AFTER ``build_behavior_map`` and welds two ways, both via one resolver
(:func:`autopsy.domain.ref_resolver.resolve_ref` — exact -> path -> basename -> fuzzy+boilerplate-
penalty):

  1. RUN-GRAPH reference edges — the structural skeleton already carries ``member --submits/reads/
     includes/links/navigates--> member`` edges (from deep_text file-references etc.). We resolve both
     ends to COMPONENT nodes and weld a component->component ``INVOKES`` edge — turning the reads-into-a-
     ``state``-store dead-ends and the entry-root mis-attributions into the real chain.
  2. STRANDED outbound refs — a ``network-call`` node's ``detail['url']`` or an ``exec`` node's
     ``argv_script`` that no structural edge captured: resolve it against the component index; a hit
     welds an edge, a MISS is left as the work's external BOUNDARY (never force-matched — the CHARON
     name-collision trap).

Every welded edge is ``observed="static"`` (a HYPOTHESIS). rvmc runtime observation later upgrades the
same edge to ``observed="runtime"`` / HIGH and surfaces contradictions in ``conflicts`` (the Provenance
model in ``behavior_map`` is built for exactly this). PURE domain code — no framework import.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNodeKind,
    BehaviorRelation,
    Provenance,
)
from autopsy.domain.model import Confidence
from autopsy.domain.ref_resolver import prepare_candidates, resolve_prepared
from autopsy.domain.runtime_graph import EdgeRelation

if TYPE_CHECKING:
    from autopsy.domain.model import IntakeReport

#: Run-graph relations that mean "component A drives/uses component B" (an invocation), as opposed to
#: IMPORTS (a system lib), CONTAINS (archive unpack), CONNECTS (network — handled by the net lift), or
#: ENTRY_OF. These are the cross-format hops the linker welds.
#: Documentation/text sources whose name-references are PROSE, not invocations (a README that lists
#: the bundle's filenames must not weld itself to every component — the CHARON name-collision trap).
_DOC_EXTS: frozenset[str] = frozenset(
    {".md", ".txt", ".rst", ".nfo", ".readme", ".rtf", ".pdf", ".doc"}
)

#: Data/config extensions — a ``reads`` edge to one of these is a DATA read, not an invocation, so it
#: must not be welded as ``invokes`` (nor its state-store folded into a component it merely named).
_DATA_EXTS: frozenset[str] = frozenset(
    {
        ".txt",
        ".ini",
        ".cfg",
        ".conf",
        ".dat",
        ".json",
        ".xml",
        ".csv",
        ".log",
        ".rsr",
        ".plist",
        ".yaml",
        ".yml",
        ".properties",
        ".db",
        ".sqlite",
    }
)

_INVOKE_RELS: frozenset[EdgeRelation] = frozenset(
    {
        EdgeRelation.SUBMITS,
        EdgeRelation.READS,
        EdgeRelation.INCLUDES,
        EdgeRelation.LINKS,
        EdgeRelation.NAVIGATES,
    }
)


def _component_index(bmap: BehaviorMap) -> dict[str, str]:
    """Map every COMPONENT node id -> its searchable text (source-ref paths + label + id) for the
    resolver. Only components are join TARGETS — an outbound ref welds to a runnable part, never to a
    bare asset/state node."""
    cand: dict[str, str] = {}
    for n in bmap.nodes:
        if n.kind is BehaviorNodeKind.COMPONENT:
            cand[n.id] = " ".join([*n.source_refs, n.label, n.id])
    return cand


def _component_by_member(bmap: BehaviorMap) -> dict[str, str]:
    """Map each COMPONENT's canonical member (its ``source_refs``) -> the component node id.

    Since P1 made every run-graph node id canonical, a run-graph edge between two members resolves to
    their components by an EXACT dict lookup here — the STRUCTURAL join needs no fuzzy name-matching.
    (The old path ran the exact->path->basename->fuzzy ladder against a component's blob text, which for
    a bare member ref only ever hit basename/fuzzy because the component id is ``file:{member}`` — the
    imprecision P1 removes.) A non-component end (data/asset/endpoint) is simply absent from the map, so
    it is not welded as an invocation. First writer wins on a shared source_ref (deterministic)."""
    out: dict[str, str] = {}
    for n in bmap.nodes:
        if n.kind is BehaviorNodeKind.COMPONENT:
            for ref in n.source_refs:
                out.setdefault(ref, n.id)
    return out


def _referrer_dir(bmap: BehaviorMap, node_id: str) -> str:
    """The directory of a node's anchoring member, so a relative ref resolves from the right place."""
    node = bmap.get(node_id) if hasattr(bmap, "get") else None
    ref = ""
    if node is not None and node.source_refs:
        ref = node.source_refs[0]
    elif ":" in node_id:
        ref = node_id.split(":", 1)[1]
    return str(PurePosixPath(ref).parent) if ref else ""


def link_behavior_map(kb: IntakeReport, bmap: BehaviorMap) -> int:
    """Weld cross-module edges into ``bmap`` (idempotent). Returns the number of edges added."""
    cand = _component_index(bmap)
    if not cand:
        return 0
    # Exact member -> component map for the STRUCTURAL join (part 1); the fuzzy resolver's candidate
    # index (part 2, string-mined stranded refs) is prepared lazily only if there are behavior nodes.
    by_member = _component_by_member(bmap)
    welded = 0

    # 1) Run-graph reference edges -> component->component INVOKES. Run-graph node ids are CANONICAL
    #    members (P1), so each end maps to its component by an EXACT lookup — no fuzzy on the structural
    #    edge. A non-component end (data/asset/endpoint) is absent from the map -> not an invocation.
    for e in kb.run_graph.edges:
        if e.relation not in _INVOKE_RELS:
            continue
        if PurePosixPath(e.src).suffix.lower() in _DOC_EXTS:
            continue  # prose (a README listing the filenames) is not an invocation (CHARON FP guard)
        if e.relation is EdgeRelation.READS and PurePosixPath(e.dst).suffix.lower() in _DATA_EXTS:
            continue  # reading a config/data file is a DATA read, not an invocation
        src_id = by_member.get(e.src)
        dst_id = by_member.get(e.dst)
        if not src_id or not dst_id or src_id == dst_id:
            continue  # an end that isn't a runnable component (data/asset) — not an invocation
        bmap.link(
            src_id,
            dst_id,
            BehaviorRelation.INVOKES,
            summary=f"drives {PurePosixPath(e.dst).name} ({e.relation.value})",
            confidence=Confidence.MEDIUM,
            provenance=[
                Provenance(
                    source="behavior-linker", from_finding=e.relation.value, observed="static"
                )
            ],
            evidence=e.evidence or f"run-graph {e.relation.value} edge {e.src} -> {e.dst}",
        )
        welded += 1

    # 2) Stranded outbound refs on behavior nodes (a POST url / an exec argv no structural edge caught)
    #    -> resolve against the component index. THIS is the string-mined path where the fuzzy ladder
    #    (exact->path->basename->fuzzy+boilerplate) earns its keep, so it uses the prepared resolver; a
    #    hit welds, a MISS is the work's external boundary. Prepared ONCE, only if there is work to do.
    behavior_nodes = [n for n in bmap.nodes if n.kind is BehaviorNodeKind.BEHAVIOR]
    rows = prepare_candidates(cand) if behavior_nodes else []
    for node in behavior_nodes:
        ref = _stranded_ref(node.detail)
        if not ref:
            continue
        owner = _owning_component(bmap, node)
        if owner is None:
            continue
        m = resolve_prepared(ref, rows, referrer_dir=_referrer_dir(bmap, owner))
        if not m.target_id or m.target_id == owner:
            continue  # unresolved -> stays an external boundary (endpoint already exists for it)
        bmap.link(
            owner,
            m.target_id,
            BehaviorRelation.INVOKES,
            summary=f"invokes {PurePosixPath(ref).name} ({node.detail.get('behavior_kind')})",
            confidence=Confidence.MEDIUM if m.how in ("exact", "path") else Confidence.LOW,
            provenance=[
                Provenance(
                    source="behavior-linker",
                    from_finding=str(node.detail.get("behavior_kind")),
                    observed="static",
                )
            ],
            evidence=f"{node.detail.get('behavior_kind')} ref {ref!r} -> {m.how} match",
        )
        welded += 1

    _drop_redundant_reads(bmap)
    return welded


def _drop_redundant_reads(bmap: BehaviorMap) -> None:
    """Drop a ``reads`` edge onto a runnable COMPONENT when an ``invokes`` edge already captures the
    SAME ``src -> dst`` relation — the ``reads`` is the data-lift's mis-relation (the file was read as
    data by ``_lift_assets_and_state``), the ``invokes`` is the real one the linker welded. So the
    component isn't narrated as a data store it merely happens to share a name with.

    This replaces the old ``_fold_state_twins`` fold: with file-role identity unified onto ``file:<
    member>`` (see ``behavior._file_id``), a member seen as both a component and a data-read is now ONE
    node BY CONSTRUCTION (the stronger COMPONENT kind wins in ``upsert``), so there is no state-store
    twin left to fold. The only residue is a redundant ``reads`` edge alongside the welded ``invokes``,
    which this removes. Gated on a co-existing ``invokes`` so a genuine ``reads`` (no invocation welded)
    is left untouched and no node is orphaned."""
    comp_ids = {n.id for n in bmap.nodes if n.kind is BehaviorNodeKind.COMPONENT}
    invokes = {(e.src, e.dst) for e in bmap.edges if e.relation is BehaviorRelation.INVOKES}
    bmap.edges = [
        e
        for e in bmap.edges
        if not (
            e.relation is BehaviorRelation.READS and e.dst in comp_ids and (e.src, e.dst) in invokes
        )
    ]
    _dedup_edges(bmap)


def _dedup_edges(bmap: BehaviorMap) -> None:
    """Collapse edges that became duplicates after a re-point (same src, dst, relation)."""
    seen: set[tuple[str, str, str]] = set()
    kept: list[object] = []
    for e in bmap.edges:
        key = (e.src, e.dst, e.relation.value)
        if key in seen:
            continue
        seen.add(key)
        kept.append(e)
    bmap.edges = kept  # type: ignore[assignment]


def _stranded_ref(detail: dict[str, object]) -> str:
    """The internal outbound reference a behavior node carries, if any (a relative POST target / an
    exec argv). An absolute URL (a host) is NOT stranded — it is already an endpoint boundary."""
    kind = str(detail.get("behavior_kind") or "")
    if kind == "network-call" and not detail.get("host"):
        return str(detail.get("url") or "")
    if kind in ("exec", "shells-out") and detail.get("argv_script"):
        return str(detail.get("argv_script") or "")
    # A generic in-bundle target a module named on the node (e.g. Director score-navigation's
    # ``go to movie "chapter2.dcr"`` -> the next movie component). Unresolved -> external boundary.
    # A marker jump (``go to "label"``) names a frame label INSIDE the movie, never a component —
    # fuzzy-matching it to a file is the name-collision trap.
    if str(detail.get("mechanism") or "").endswith(" marker"):
        return ""
    if detail.get("ref"):
        return str(detail.get("ref") or "")
    return ""


def _owning_component(bmap: BehaviorMap, node: object) -> str | None:
    """The COMPONENT node this behavior belongs to — the one that INVOKES it in the map."""
    nid = getattr(node, "id", "")
    for e in bmap.edges:
        if e.dst == nid and e.relation is BehaviorRelation.INVOKES:
            src = bmap.get(e.src) if hasattr(bmap, "get") else None
            if src is not None and src.kind is BehaviorNodeKind.COMPONENT:
                return e.src
    # fall back to the behavior node's own anchoring member, if it maps to a component
    refs = getattr(node, "source_refs", []) or []
    if refs:
        return f"file:{refs[0]}"
    return None
