"""The BehaviorMap — the SEMANTIC, conservator-facing map of what an artwork DOES.

Layered ON TOP of the structural :class:`~autopsy.domain.runtime_graph.RunGraph` (files/imports/
xrefs) and the accumulated ``Finding`` stream. Where the RunGraph answers "which files link which",
the BehaviorMap answers "this component captures a webcam and renders it full-screen; it talks to a
now-dead backend". It is the shared surface where every analyze module writes and every module +
conservator reads (understand-layer design), carried as ``IntakeReport.behavior_map`` so it rides
manifest.json.

PURE data (pydantic), dumb — mirrors ``runtime_graph.py``. NO framework import (charter: ``domain/``
stays framework-free). It reuses the ``Layer`` / ``Confidence`` enums from ``domain.model`` (imported
here; ``model`` in turn carries a ``BehaviorMap`` — the import is one-directional at module-init time
because ``model`` defers importing this module until AFTER those two enums are defined).

Semantics that make it a shared surface, not just another graph:
  * ``upsert`` / ``link`` are IDEMPOTENT and MERGE — every module contributing the same node/edge
    accretes ``provenance`` instead of duplicating (the RunGraph dedup discipline);
  * a claim carries ``confidence``; the HIGHEST-confidence ``summary`` wins and a losing/contradicting
    summary is RECORDED in ``conflicts`` (FITS lesson: surface conflicts, never silently resolve —
    a static ``talks-to`` string can later be upgraded/contradicted by a runtime observation);
  * ``provenance.observed`` distinguishes ``static`` (parsed from bytes) from ``runtime`` (rvmc saw it
    happen), so the runtime feedback loop can fold observations in and upgrade confidence.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Enums from the TRUE leaf (autopsy.domain.enums), NOT the ``domain.model`` package: importing the
# package runs its __init__ (-> model.report -> behavior_map), which, when behavior_map is the first
# module imported in this cluster, re-enters a half-built package and fails. The leaf has empty
# parents, so this is import-order-independent.
from autopsy.domain.enums import Confidence, Layer

# ---------------------------------------------------------------------------
# Node + edge vocabulary (understand-layer design)
# ---------------------------------------------------------------------------


class BehaviorNodeKind(StrEnum):
    """What a behavior node IS — semantic kinds, not file roles (understand-layer design)."""

    COMPONENT = "component"  # a runnable part of the work (the entry binary, a sub-executable)
    BEHAVIOR = "behavior"  # something the work DOES (renders, captures input, loops, times)
    MEDIA_ASSET = "media-asset"  # an image/movie/sound the work renders/reads
    INPUT_DEVICE = "input-device"  # a peripheral/input the work reads (webcam, mouse, sensor)
    OUTPUT = "output"  # a rendered output surface (full-screen display, audio out)
    NETWORK_ENDPOINT = "network-endpoint"  # a host/URL the work reaches out to (likely dead)
    EXTERNAL_SERVICE = "external-service"  # a named external service/backend behind an endpoint
    RUNTIME_DEPENDENCY = "runtime-dependency"  # a runtime/interpreter/lib the work needs to run
    STATE_STORE = "state-store"  # a config/params/data member the work reads or writes
    ANNOTATION = (
        "annotation"  # the ARTIST's own note/description about a component (art-historian layer)
    )


class BehaviorRelation(StrEnum):
    """How two behavior nodes relate (understand-layer design). Directed: ``src`` --rel--> ``dst``."""

    INVOKES = "invokes"  # a component invokes a behavior
    READS = "reads"  # a component reads a state-store / input
    RENDERS = "renders"  # a component renders a media-asset / output
    DEPENDS_ON = "depends-on"  # a component depends on a runtime-dependency
    TALKS_TO = "talks-to"  # a component talks to a network-endpoint / external-service
    BUNDLES = "bundles"  # the WORK ships this member in its archive — CONTAINMENT (a fact, not a
    # behavioural claim): used only when no evidence-backed behavioural edge exists, so a
    # bundled-but-runtime-loaded asset is honestly attached without a false "renders" claim.
    TRIGGERED_BY = "triggered-by"  # a behavior is triggered by an input/event
    WRITES = "writes"  # a component writes a state-store
    DESCRIBES = "describes"  # an annotation (the artist's note) describes a component/behavior


class Provenance(BaseModel):
    """Where a node/edge claim came from + whether it was parsed or observed running.

    ``observed`` is the crux of the runtime feedback loop: a ``static`` claim (a string found inside a
    binary) can be upgraded/contradicted by a ``runtime`` one (rvmc saw the process open the socket).
    Frozen so a provenance is hashable/dedupable when merging contributions from many modules.
    """

    model_config = ConfigDict(frozen=True)

    source: str = Field(
        description="Which module/tool contributed this (e.g. 'run-graph', 'java')."
    )
    from_finding: str | None = Field(
        default=None, description="The Finding kind this was lifted from, if any."
    )
    observed: Literal["static", "runtime"] = Field(
        default="static",
        description="'static' = parsed from bytes; 'runtime' = rvmc saw it happen.",
    )


class BehaviorNode(BaseModel):
    """One semantic node of the behavior map.

    ``id`` is a STABLE, kind-prefixed identifier (``component:app/play.exe``, ``endpoint:…``); the
    understand doc CITES these ids. ``source_refs`` point back into RunGraph node ids / member paths
    (the structural anchor). A node ACCRETES provenance + source_refs across contributors; the
    highest-confidence ``summary`` wins and a contradicting one is recorded in ``conflicts``.
    """

    model_config = ConfigDict(frozen=False)

    id: str = Field(description="Stable, kind-prefixed id (e.g. 'component:app/play.exe').")
    kind: BehaviorNodeKind
    label: str = Field(default="", description="Human-readable label (basename / endpoint / name).")
    summary: str = Field(default="", description="Plain-English, conservator-facing one-liner.")
    layer: Layer | None = Field(
        default=None, description="Conservation layer (host/guest/network)."
    )
    confidence: Confidence = Field(default=Confidence.MEDIUM)
    provenance: list[Provenance] = Field(default_factory=list)
    source_refs: list[str] = Field(
        default_factory=list, description="RunGraph node ids / member paths this node anchors to."
    )
    conflicts: list[str] = Field(
        default_factory=list, description="Contradicting/losing summaries (surfaced, not resolved)."
    )
    detail: dict[str, object] = Field(default_factory=dict)


class BehaviorEdge(BaseModel):
    """A directed, typed semantic relation between two behavior node ids (mergeable, like a node)."""

    model_config = ConfigDict(frozen=False)

    src: str = Field(description="Source node id.")
    dst: str = Field(description="Destination node id.")
    relation: BehaviorRelation
    summary: str = Field(default="", description="Plain-English gloss of the relation.")
    confidence: Confidence = Field(default=Confidence.MEDIUM)
    provenance: list[Provenance] = Field(default_factory=list)
    evidence: str = Field(default="", description="What backs the edge.")


#: Confidence precedence (higher wins) — the single ordering used for the highest-confidence-summary
#: merge + the runtime-confirmation upgrade.
_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 2,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 0,
}


def _confidence_rank(c: Confidence) -> int:
    return _CONFIDENCE_RANK.get(c, 0)


#: Node-kind precedence for ``upsert`` (a node first seen as a plain state-store must be promotable to
#: a component/behavior if a richer contributor says so — mirrors ``runtime_graph._ROLE_RANK``).
_KIND_RANK: dict[BehaviorNodeKind, int] = {
    BehaviorNodeKind.BEHAVIOR: 8,
    BehaviorNodeKind.COMPONENT: 7,
    BehaviorNodeKind.OUTPUT: 6,
    BehaviorNodeKind.INPUT_DEVICE: 6,
    BehaviorNodeKind.RUNTIME_DEPENDENCY: 5,
    BehaviorNodeKind.EXTERNAL_SERVICE: 4,
    BehaviorNodeKind.NETWORK_ENDPOINT: 4,
    BehaviorNodeKind.MEDIA_ASSET: 3,
    BehaviorNodeKind.STATE_STORE: 2,
    BehaviorNodeKind.ANNOTATION: 1,  # lowest — an annotation never overrides a real member's kind
}


def _kind_rank(k: BehaviorNodeKind) -> int:
    return _KIND_RANK.get(k, 0)


def _merge_provenance(into: list[Provenance], new: list[Provenance] | None) -> None:
    """Append every provenance not already present (dedup — a node accretes, never duplicates)."""
    if not new:
        return
    for p in new:
        if p not in into:
            into.append(p)


def _merge_source_refs(into: list[str], new: list[str] | None) -> None:
    """Union the source-ref anchors, preserving insertion order."""
    if not new:
        return
    for r in new:
        if r and r not in into:
            into.append(r)


def _merge_claim(
    current_summary: str,
    current_conf: Confidence,
    conflicts: list[str],
    new_summary: str,
    new_conf: Confidence,
) -> tuple[str, Confidence]:
    """Merge a new (summary, confidence) claim into the current one, recording conflicts.

    Rules (FITS lesson — surface, never silently resolve):
      * no current summary          -> take the new claim;
      * identical summary           -> keep it, upgrade confidence if the new claim is stronger
        (the runtime-confirmation upgrade);
      * differing summary, stronger -> the new claim wins; the OLD summary is recorded as a conflict;
      * differing summary, weaker/eq -> the current claim stands; the NEW summary is recorded as a
        conflict.
    Returns the winning ``(summary, confidence)``.
    """
    if not new_summary:
        return current_summary, current_conf
    if not current_summary:
        return new_summary, new_conf
    if new_summary == current_summary:
        if _confidence_rank(new_conf) > _confidence_rank(current_conf):
            return current_summary, new_conf
        return current_summary, current_conf
    if _confidence_rank(new_conf) > _confidence_rank(current_conf):
        conflicts.append(f"{current_summary} ({current_conf.value})")
        return new_summary, new_conf
    conflicts.append(f"{new_summary} ({new_conf.value})")
    return current_summary, current_conf


class BehaviorMap(BaseModel):
    """The semantic behavior map of the artwork (understand-layer design), carried in the manifest.

    Built deterministically by ``autopsy.domain.behavior.build_behavior_map`` by LIFTING the
    accumulated Findings + RunGraph; enriched later by module ``finding.detail['map']`` side-outputs
    and rvmc runtime observations. ``upsert`` / ``link`` are the idempotent, merging backbone.
    """

    nodes: list[BehaviorNode] = Field(default_factory=list)
    edges: list[BehaviorEdge] = Field(default_factory=list)

    # -- node access / mutation (kept dumb; no framework) -------------------

    def get(self, node_id: str) -> BehaviorNode | None:
        """Return the node with ``node_id``, or ``None``."""
        for n in self.nodes:
            if n.id == node_id:
                return n
        return None

    def upsert(
        self,
        node_id: str,
        kind: BehaviorNodeKind,
        *,
        label: str = "",
        summary: str = "",
        layer: Layer | None = None,
        confidence: Confidence = Confidence.MEDIUM,
        provenance: list[Provenance] | None = None,
        source_refs: list[str] | None = None,
        detail: dict[str, object] | None = None,
    ) -> BehaviorNode:
        """Get-or-create the node ``node_id``, MERGING every contribution (idempotent).

        A stronger ``kind`` wins; provenance + source_refs accrete; the highest-confidence ``summary``
        wins and a contradicting one is recorded in ``conflicts``. Calling twice never duplicates.
        """
        existing = self.get(node_id)
        if existing is not None:
            if _kind_rank(kind) > _kind_rank(existing.kind):
                existing.kind = kind
            if label and not existing.label:
                existing.label = label
            if layer is not None and existing.layer is None:
                existing.layer = layer
            if detail:
                existing.detail.update(detail)
            _merge_provenance(existing.provenance, provenance)
            _merge_source_refs(existing.source_refs, source_refs)
            existing.summary, existing.confidence = _merge_claim(
                existing.summary, existing.confidence, existing.conflicts, summary, confidence
            )
            return existing
        node = BehaviorNode(
            id=node_id,
            kind=kind,
            label=label or node_id.split(":", 1)[-1].rsplit("/", 1)[-1],
            summary=summary,
            layer=layer,
            confidence=confidence,
            provenance=list(provenance or []),
            source_refs=list(source_refs or []),
            detail=dict(detail or {}),
        )
        self.nodes.append(node)
        return node

    def link(
        self,
        src: str,
        dst: str,
        relation: BehaviorRelation,
        *,
        summary: str = "",
        confidence: Confidence = Confidence.MEDIUM,
        provenance: list[Provenance] | None = None,
        evidence: str = "",
    ) -> BehaviorEdge:
        """Get-or-create the ``src --relation--> dst`` edge, MERGING contributions (idempotent).

        Provenance accretes; the highest-confidence ``summary`` wins (a losing one is dropped on an
        edge — edges carry no ``conflicts`` list, the node does). First non-empty ``evidence`` sticks.
        """
        for e in self.edges:
            if e.src == src and e.dst == dst and e.relation is relation:
                _merge_provenance(e.provenance, provenance)
                _sink: list[str] = []
                e.summary, e.confidence = _merge_claim(
                    e.summary, e.confidence, _sink, summary, confidence
                )
                if evidence and not e.evidence:
                    e.evidence = evidence
                return e
        edge = BehaviorEdge(
            src=src,
            dst=dst,
            relation=relation,
            summary=summary,
            confidence=confidence,
            provenance=list(provenance or []),
            evidence=evidence,
        )
        self.edges.append(edge)
        return edge

    # -- accessors (the read API modules + the understand doc use) ----------

    def nodes_of_kind(self, kind: BehaviorNodeKind) -> list[BehaviorNode]:
        """All nodes of a given kind."""
        return [n for n in self.nodes if n.kind is kind]

    def dependencies(self) -> list[BehaviorNode]:
        """All ``runtime-dependency`` nodes (what the work needs to run).

        This is the read the rvmc runtime module calls instead of re-deriving deps from findings.
        """
        return self.nodes_of_kind(BehaviorNodeKind.RUNTIME_DEPENDENCY)

    def endpoints(self) -> list[BehaviorNode]:
        """All outbound endpoints — ``network-endpoint`` + ``external-service`` nodes."""
        return [
            n
            for n in self.nodes
            if n.kind in (BehaviorNodeKind.NETWORK_ENDPOINT, BehaviorNodeKind.EXTERNAL_SERVICE)
        ]

    def edges_from(self, src: str) -> list[BehaviorEdge]:
        """All edges leaving ``src``."""
        return [e for e in self.edges if e.src == src]


__all__ = [
    "BehaviorEdge",
    "BehaviorMap",
    "BehaviorNode",
    "BehaviorNodeKind",
    "BehaviorRelation",
    "Provenance",
]
