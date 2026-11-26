"""The RunGraph — the first-class structural object of an artwork (STRUCTURAL_LOOP.md).

A directed graph of the artwork's components, accumulated into the ``IntakeReport``. It is the
"run diagram of the app" marc asked for: build it first, then read deeply only where the structure
says it matters. It fixes the three gaps the first real run (native-GL-exe) exposed:

  * the flat loop *reasoned about* structure but never *built* it, so it missed that the entry
    ``.exe`` READS ``params208.txt`` (which holds the ``192.168.122.1`` endpoint) — the ``reads``
    edge makes that a must-read node;
  * findings re-emitted per reflect round (~54 duplicates) — findings now ATTACH TO A NODE id, so a
    node accretes facts instead of being re-reported;
  * empty structured layers — the graph PROJECTS into the manifest (DESIGN §6.1).

PURE data (pydantic), dumb. NO framework import (charter: ``domain/`` stays framework-free). This
maps 1:1 onto the host/guest/network conservation model (DESIGN §1B): ``network`` nodes ARE the
network layer; ``imports``/``reads`` edges ARE the guest dependency graph; ``runtime``/PE facts ARE
the host layer.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

from autopsy.domain.member_id import MemberIndex

# ---------------------------------------------------------------------------
# Node + edge vocabulary (STRUCTURAL_LOOP.md "RunGraph")
# ---------------------------------------------------------------------------


class NodeRole(StrEnum):
    """What a node IS (STRUCTURAL_LOOP.md). A node is a file/member or an external endpoint."""

    ENTRY = "entry"  # the resolved launch file (the work's front door)
    BINARY = "binary"  # an executable (PE/ELF/Mach-O) that is not the entry point
    DLL = "dll"  # a linked library imported by a binary
    RUNTIME = "runtime"  # a runtime/interpreter dependency (Director, QuickTime, .NET, Java…)
    DATA = "data"  # a plain data member (text, db, payload)
    CONFIG = "config"  # a config/params/ini member a binary reads
    ASSET = "asset"  # a media/asset member (image, movie, sound, .dir)
    PAGE = "page"  # an HTML page OR a VRML/X3D scene that frames/includes/links other members
    ARCHIVE = "archive"  # a (possibly nested) archive containing other members
    NETWORK = "network"  # an EXTERNAL endpoint/host the work reaches out to (likely dead)


class EdgeRelation(StrEnum):
    """How two nodes relate (STRUCTURAL_LOOP.md). Directed: ``src`` --relation--> ``dst``."""

    ENTRY_OF = "entry-of"  # entry node -> the bundle/work it launches
    IMPORTS = "imports"  # a binary -> a dll/runtime it links (PE/ELF imports)
    READS = "reads"  # a binary/config -> a member it references by name (exe -> params208.txt)
    CONTAINS = "contains"  # an archive -> a member it unpacks to
    CONNECTS = "connects"  # a member -> a network node (an endpoint it reaches out to)
    INCLUDES = "includes"  # an HTML page -> a local member it FRAMES/scripts/links to RENDER itself
    LINKS = "links"  # an HTML page -> another local page it hyperlinks (<a href>, navigation)
    NAVIGATES = "navigates"  # a scene/movie -> another scene/movie it transfers control to
    # (Director ``go to movie``, Flash ``loadMovie``/``gotoAndPlay``, stack -> stack): the authoring-
    # track analogue of LINKS. Reachability walks it like any forward edge (scene boot chain -> closure).
    SUBMITS = "submits"  # an HTML form -> the backend it POSTs/GETs to (an ACTIONABLE unknown to characterize)


class GraphNode(BaseModel):
    """One component of the artwork.

    ``id`` is a STABLE identifier — a member path (POSIX, workspace-relative) for files, or the
    endpoint string (``http://192.168.122.1/…`` / a bare host) for ``network`` nodes. Findings
    attach by this id (``finding_ids`` references into ``IntakeReport.findings`` is intentionally
    NOT used; instead findings carry ``target_path`` and the synthesis groups by node id — see
    ``IntakeReport`` accretion). A node accretes facts; it is never re-reported per round.
    """

    model_config = ConfigDict(frozen=False)

    id: str = Field(description="Stable id: a member path (POSIX, ws-relative) or an endpoint.")
    role: NodeRole
    label: str = Field(default="", description="Human-readable label (basename / endpoint).")
    important: bool = Field(
        default=False, description="Ranked must-read by the entry/reads structure or the Reasoner."
    )
    deep_read: bool = Field(
        default=False, description="A deep tool has read this node's full content (dedup guard)."
    )
    digest: str = Field(
        default="",
        description="sha256 of the member's bytes (file nodes only) — content identity used to fold "
        "byte-identical copies in the report graph and to tell same-name/different-content apart.",
    )
    rank: float = Field(
        default=0.0, description="PageRank importance over the reference graph (Aider-style)."
    )
    confidence_tier: int = Field(
        default=3, description="1 formal-fact | 2 algorithmic | 3 heuristic (run-graph-spec)."
    )
    provenance: list[dict[str, object]] = Field(
        default_factory=list, description="{tool, technique, location} facts backing this node."
    )
    incomplete: str = Field(
        default="", description="Incompleteness reason (packed/reflection/unresolved), if any."
    )
    detail: dict[str, object] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """A directed, typed relation between two node ids."""

    model_config = ConfigDict(frozen=True)

    src: str = Field(description="Source node id.")
    dst: str = Field(description="Destination node id.")
    relation: EdgeRelation
    evidence: str = Field(default="", description="What backs the edge (e.g. 'PE imports').")
    confidence_tier: int = Field(
        default=3, description="1 declared/formal | 2 algorithmic | 3 heuristic string-match."
    )


class GraphReconciliation(BaseModel):
    """The Software-Reflexion diff (Murphy/Notkin/Sullivan, FSE 1995) of the cartographer overlay:
    the analyst's traced flow edges reconciled against the deterministic skeleton edges, as an
    AUDITABLE artifact (turns the overlay from unfalsifiable prose into three explicit lists).

    Each entry is a ``"src -relation-> dst"`` descriptor. Reconciliation is on the full
    (src, dst, relation) triple — an analyst edge that re-characterises a deterministic edge's
    RELATION shows up as both a divergence (the new relation) and an absence (the unexplained one),
    which is the honest reading.
    """

    convergent: list[str] = Field(
        default_factory=list,
        description="Analyst-traced edges backed by a real deterministic edge.",
    )
    divergent: list[str] = Field(
        default_factory=list,
        description="Analyst-traced edges with NO deterministic support — deep-inference to audit.",
    )
    absent: list[str] = Field(
        default_factory=list,
        description="Deterministic edges the analyst's flow narrative never explains.",
    )


class RunGraph(BaseModel):
    """The directed run graph of the artwork (STRUCTURAL_LOOP.md), carried in the ``IntakeReport``.

    Built deterministically by ``autopsy.domain.graph.build_run_graph`` from the resolved entry
    point + PE/ELF imports + cross-references + archive containment; ranked by the Reasoner; read
    deeply on the important nodes; projected into the manifest by ``autopsy.domain.graph.project``.
    """

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    #: Set by the cartographer pass (``reason.graph_refine``) — the overlay-vs-skeleton reflexion diff.
    reconciliation: GraphReconciliation | None = None
    #: Members left OUT of the graph by the node budget, counted by file extension (no silent
    #: truncation — the coverage ledger reports it). Empty when everything was graphed.
    ungraphed: dict[str, int] = Field(default_factory=dict)

    #: Lazily-built canonical member-id index over the graph's member-backed nodes (the ONE structural
    #: resolver — see ``domain.member_id`` / ``behavior._member_index``). PrivateAttr: NOT serialized,
    #: NOT in the fingerprint; rebuilt on node-count drift so it never goes stale.
    _member_index_cache: MemberIndex | None = PrivateAttr(default=None)
    _member_index_len: int = PrivateAttr(default=-1)
    #: id -> node and (src, dst, relation) lookups for get/upsert/link. Without them every upsert
    #: and link scanned the whole list: quadratic, ~12 min per build on a work with ~1,400 nodes and
    #: ~7,600 edges, run once per round and per analyst session. Rebuilt whenever the list object
    #: was replaced or changed length outside these methods.
    _node_idx: dict[str, GraphNode] = PrivateAttr(default_factory=dict)
    _node_idx_of: tuple[object, int] | None = PrivateAttr(default=None)
    _edge_keys: set[tuple[str, str, str]] = PrivateAttr(default_factory=set)
    _edge_keys_of: tuple[object, int] | None = PrivateAttr(default=None)

    # -- node access / mutation (kept dumb; no framework) -------------------

    def get(self, node_id: str) -> GraphNode | None:
        """Return the node with ``node_id``, or ``None``."""
        of = self._node_idx_of
        if of is None or of[0] is not self.nodes or of[1] != len(self.nodes):
            self._node_idx = {}
            for node in self.nodes:
                self._node_idx.setdefault(node.id, node)  # first wins, as the old scan did
            self._node_idx_of = (self.nodes, len(self.nodes))
        hit = self._node_idx.get(node_id)
        if hit is not None and hit.id != node_id:  # a node renamed in place: rescan once
            self._node_idx_of = None
            return next((m for m in self.nodes if m.id == node_id), None)
        return hit

    def upsert(
        self,
        node_id: str,
        role: NodeRole,
        *,
        label: str = "",
        detail: dict[str, object] | None = None,
    ) -> GraphNode:
        """Get-or-create the node ``node_id``. A stronger role wins (entry > binary > data).

        Idempotent — calling twice never duplicates a node (the dedup backbone of the graph).
        """
        existing = self.get(node_id)
        if existing is not None:
            if _role_rank(role) > _role_rank(existing.role):
                existing.role = role
            if label and not existing.label:
                existing.label = label
            if detail:
                existing.detail.update(detail)
            return existing
        node = GraphNode(
            id=node_id, role=role, label=label or node_id.rsplit("/", 1)[-1], detail=detail or {}
        )
        self.nodes.append(node)
        self._node_idx[node_id] = node
        self._node_idx_of = (self.nodes, len(self.nodes))
        return node

    def link(
        self,
        src: str,
        dst: str,
        relation: EdgeRelation,
        *,
        evidence: str = "",
        confidence_tier: int = 3,
    ) -> None:
        """Add a typed edge if an identical one is not already present (idempotent / dedup).

        ``confidence_tier``: 1 declared/formal (a parsed ``src=``/``href=`` / a PE import), 2
        algorithmic, 3 heuristic string-match (the default, e.g. a basename cross-reference).

        ``connects`` ends at a NETWORK node only. A member of the work as its target (a Mac patch
        "connecting" to the Amiga program at the other end of a MIDI cable) is a hardware link, not
        an internet endpoint: it is refused here, where every caller routes through, instead of
        surfacing as ``endpoint:<member path>`` in the behaviour map."""
        if relation is EdgeRelation.CONNECTS:
            target = self.get(dst)
            if target is not None and target.role is not NodeRole.NETWORK:
                return
        of = self._edge_keys_of
        if of is None or of[0] is not self.edges or of[1] != len(self.edges):
            self._edge_keys = {(e.src, e.dst, str(e.relation)) for e in self.edges}
        key = (src, dst, str(relation))
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            GraphEdge(
                src=src,
                dst=dst,
                relation=relation,
                evidence=evidence,
                confidence_tier=confidence_tier,
            )
        )
        self._edge_keys_of = (self.edges, len(self.edges))

    def edges_from(self, src: str) -> list[GraphEdge]:
        """All edges leaving ``src``."""
        return [e for e in self.edges if e.src == src]

    def network_nodes(self) -> list[GraphNode]:
        """All ``network`` nodes (the network layer — DESIGN §1B)."""
        return [n for n in self.nodes if n.role is NodeRole.NETWORK]

    def important_nodes(self) -> list[GraphNode]:
        """Nodes ranked important (the deep-read read-list)."""
        return [n for n in self.nodes if n.important]

    def member_aliases(self) -> dict[str, str]:
        """Every member path folded into another member's node (``detail["folded"]`` — an AppleDouble
        ``._name`` sidecar is folded into its data fork) -> the node id that stands for it. Feed it to
        :class:`MemberIndex` so a finding naming a folded member still lands on its node."""
        out: dict[str, str] = {}
        for n in self.nodes:
            folded = n.detail.get("folded")
            if isinstance(folded, list):
                out.update((str(alias), n.id) for alias in folded)
        return out


#: Role precedence for ``upsert`` (a node discovered as ``entry`` must not be demoted to ``data``).
_ROLE_RANK: dict[NodeRole, int] = {
    NodeRole.ENTRY: 6,
    NodeRole.BINARY: 5,
    NodeRole.RUNTIME: 4,
    NodeRole.DLL: 4,
    NodeRole.ARCHIVE: 3,
    NodeRole.PAGE: 3,  # a page composes other members — as structural as an archive
    NodeRole.CONFIG: 2,
    NodeRole.NETWORK: 2,
    NodeRole.ASSET: 1,
    NodeRole.DATA: 0,
}


def _role_rank(role: NodeRole) -> int:
    return _ROLE_RANK.get(role, 0)


__all__ = [
    "EdgeRelation",
    "GraphEdge",
    "GraphNode",
    "NodeRole",
    "RunGraph",
]
