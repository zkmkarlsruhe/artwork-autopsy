"""Graphviz ``dot`` source for the two report graphs — the run graph + the behavior map.

The report used to hand Mermaid *source* to the browser and let mermaid.js lay it out live. That
blows out on a real work (a Max/MSP installation bundle draws 59 run-graph nodes / 138 edges and 84
behavior nodes whose labels are whole sentences): mermaid packs it into an unreadable hairball. This
module emits Graphviz DOT instead, which the ``dot`` binary lays out server-side into a scalable SVG
(see :mod:`autopsy.report.svg_render`) that the report embeds as a static, zoomable picture.

PURE (string -> string, no I/O). Two deliberate readability moves vs. the old mermaid renderer:

  * **Encode, don't spell.** Node ROLE/KIND is carried by shape + fill colour and edge RELATION by
    line colour + style — not by a text label repeated on every one of 100+ edges. The legend lives
    once in the report caption, not N times in the picture.
  * **Fold out the prose.** A behavior ``behavior`` node's label is a full capability sentence
    ("… reaches the network via jit.uldl HTTP/FTP download — endpoint(s) need LLM interpretation").
    That sentence is redundant with the report's behaviours list / endpoints table, so the graph
    shows only a short tag; the full text lives in the surrounding report (see
    :func:`behaviour_rows`). Same for endpoint status/handling (the endpoints table already carries
    it) and the runtime string (the "Runtime:" line already carries it).
"""

from __future__ import annotations

import hashlib
import html
from collections.abc import Callable
from typing import Any

from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNode,
    BehaviorNodeKind,
    BehaviorRelation,
)
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.runtime_graph import EdgeRelation, GraphNode, NodeRole, RunGraph
from autopsy.domain.unified_graph import _dynamic_seam
from autopsy.domain.url_hygiene import endpoint_host
from autopsy.textutil import readable_text

#: Above this many run-graph nodes the picture is grouped into per-directory clusters (a flat layout
#: of 60+ path-named files is a wall; grouping by folder gives the eye an anchor). Tiny graphs stay
#: flat — a cluster box around three nodes is noise.
_CLUSTER_THRESHOLD = 18

#: Hard cap: above this the graph is not worth drawing whole. We draw the important nodes plus their
#: immediate neighbours and stamp a "showing N of M" note; the full node/edge list lives in the
#: run-graph KB doc + the manifest. Keeps a WEB-JAVA-class bundle from producing a megabyte of SVG.
_MAX_NODES = 160

#: De-hairball threshold: this-many-or-more sink leaves (a data/config/asset member nothing points
#: onward from) that live in the SAME folder and share a role collapse into ONE "N data files" node.
#: The high-fan-out case (one patch reading 20 sibling ``.txt`` datasets = 20 look-alike nodes + 60
#: crossing edges) is exactly what makes the picture a wall; folding the leaves into a labelled stack
#: keeps the STRUCTURE (which component reads that folder) without the hair.
_LEAF_COLLAPSE = 4

#: Roles whose SINK leaves are eligible to collapse (never a binary/entry/runtime/page — those are
#: structural even as leaves).
_COLLAPSIBLE_ROLES: frozenset[NodeRole] = frozenset(
    {NodeRole.DATA, NodeRole.CONFIG, NodeRole.ASSET}
)

# --- shared low-level helpers ------------------------------------------------


def _dot_id(node_id: str) -> str:
    """A DOT-safe, collision-free identifier for a node id.

    The sanitized form (alphanumerics -> underscore) is NOT injective: ids differing only in
    punctuation (``dir/a-b.txt`` vs ``dir/a_b.txt``, ``x#2`` vs ``x_2``) collapse to one token, so
    Graphviz would fold them into a single node and their labels/edges would overwrite each other. A
    short stable hash of the FULL id is appended so every distinct node id maps to a distinct DOT id.
    The ``n_`` prefix keeps it a valid identifier (letter-first)."""
    safe = "".join(c if c.isalnum() else "_" for c in node_id)
    tag = hashlib.sha1(node_id.encode("utf-8")).hexdigest()[:10]
    return f"n_{safe}_{tag}"


def _esc(text: str) -> str:
    """Escape a string for a DOT double-quoted literal (``\\`` and ``"``; newlines -> ``\\n``).

    Recovers surrogate-escaped Shift-JIS / MacRoman member names FIRST (``readable_text``) so a
    Japanese-Director cast label (a script named ``…読み込む``) renders as Japanese in the SVG
    diagrams instead of vanishing — the report draws its graphs via DOT, so this is the display
    chokepoint for them (the mermaid renderers recover the same names in the KB docs)."""
    text = readable_text(text)
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _wrap(text: str, *, width: int = 22, max_lines: int = 2) -> str:
    """Collapse whitespace and soft-wrap ``text`` to at most ``max_lines`` of ~``width`` chars.

    Overflow past the last line is truncated with a real ellipsis. Generic (no artwork-specific
    parsing) — a long label is a long label whatever the work."""
    words = " ".join(text.split()).split(" ")
    lines: list[str] = []
    cur = ""
    for w in words:
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= width:
            cur = f"{cur} {w}"
        else:
            lines.append(cur)
            cur = w
            if len(lines) == max_lines:
                break
    if cur and len(lines) < max_lines:
        lines.append(cur)
    wrapped = "\n".join(lines[:max_lines])
    # If anything was dropped, mark it. Compare on collapsed length vs. what we kept.
    kept = wrapped.replace("\n", " ")
    if len(kept) < len(" ".join(text.split())):
        wrapped = wrapped.rstrip() + "…"
    return wrapped


def _clean_behaviour_text(text: str) -> str:
    """Normalise a capability sentence for the report list — drop boilerplate/filename prefixes.

    The lifted summaries read ``the work has capability: <file>: <verb phrase>``; the component
    column already carries the file, so both prefixes are noise in the list."""
    body = " ".join(text.split())
    for prefix in ("the work has capability:", "capability:"):
        if body.lower().startswith(prefix):
            body = body[len(prefix) :].strip()
    head, sep, tail = body.partition(": ")
    if sep and "." in head and " " not in head:
        body = tail
    # Drop the analyst-facing trailing hint ("— endpoint(s) need LLM interpretation") — it is a
    # processing note, not a property of the work.
    for marker in (" — endpoint", " - endpoint"):
        idx = body.find(marker)
        if idx != -1 and "LLM interpretation" in body[idx:]:
            body = body[:idx].rstrip()
    return body


def _behaviour_tag(label: str) -> str:
    """Short tag for a behavior (capability) node — drops a redundant ``<file>: `` prefix.

    Capability labels read ``ssc17servo_scale.maxpat: patch reaches host IO via serial …``; the
    filename repeats the component the node hangs off, so we strip it and wrap the verb phrase.
    The FULL sentence is not lost — it rides in the report's behaviours list."""
    body = label
    head, sep, tail = label.partition(": ")
    # Only strip the prefix when it looks like a filename (has an extension), never a real clause.
    if sep and "." in head and " " not in head:
        body = tail
    return _wrap(body, width=20, max_lines=2)


# --- run graph ---------------------------------------------------------------

#: Per-role node shape + fill (shape/colour ENCODES role; the legend is in the report caption).
_ROLE_STYLE: dict[NodeRole, tuple[str, str]] = {
    NodeRole.ENTRY: ("doubleoctagon", "#ffe9b3"),  # the front door — stands out
    NodeRole.BINARY: ("box", "#cfe3f7"),
    NodeRole.DLL: ("box", "#e6eef7"),
    NodeRole.RUNTIME: ("box3d", "#e2d5f2"),
    NodeRole.CONFIG: ("note", "#eeeeee"),
    NodeRole.DATA: ("box", "#f6f6f6"),
    NodeRole.ASSET: ("ellipse", "#d9efd9"),
    NodeRole.PAGE: ("tab", "#d6efee"),
    NodeRole.ARCHIVE: ("folder", "#ffe1c2"),
    NodeRole.NETWORK: ("hexagon", "#f7d2d2"),
}

#: Per-relation edge colour + style (RELATION is the line, not a repeated text label).
_RELATION_STYLE: dict[EdgeRelation, tuple[str, str]] = {
    EdgeRelation.ENTRY_OF: ("#333333", "bold"),
    EdgeRelation.IMPORTS: ("#3b6ea5", "solid"),
    EdgeRelation.READS: ("#888888", "solid"),
    EdgeRelation.CONTAINS: ("#b0824a", "dashed"),
    EdgeRelation.CONNECTS: ("#c0392b", "solid"),
    EdgeRelation.INCLUDES: ("#2e8b6f", "solid"),
    EdgeRelation.LINKS: ("#2e8b6f", "dashed"),
    EdgeRelation.NAVIGATES: ("#7d5fb0", "solid"),
    EdgeRelation.SUBMITS: ("#c0392b", "bold"),
}

#: Plain-language name for each role, written for a non-coder (curator / art historian) reading the
#: legend. The technical role name stays in the DOT source + the report tables for engineers.
_ROLE_NAME: dict[NodeRole, str] = {
    NodeRole.ENTRY: "start file (opens first)",
    NodeRole.BINARY: "program",
    NodeRole.DLL: "helper file it needs",
    NodeRole.RUNTIME: "software it runs inside",
    NodeRole.CONFIG: "settings / data file",
    NodeRole.DATA: "data file",
    NodeRole.ASSET: "image / sound / video",
    NodeRole.PAGE: "page or scene",
    NodeRole.ARCHIVE: "bundle of files",
    NodeRole.NETWORK: "internet address it contacts",
}

#: Plain-language gloss for each run-graph relation (``A -rel-> B`` reads "A <gloss> B").
_RELATION_GLOSS: dict[EdgeRelation, str] = {
    EdgeRelation.ENTRY_OF: "starts",
    EdgeRelation.IMPORTS: "loads / needs",
    EdgeRelation.READS: "reads / uses",
    EdgeRelation.CONTAINS: "contains",
    EdgeRelation.CONNECTS: "contacts over the internet",
    EdgeRelation.INCLUDES: "builds itself from",
    EdgeRelation.LINKS: "links to",
    EdgeRelation.NAVIGATES: "hands over to",
    EdgeRelation.SUBMITS: "sends data to",
}

#: Short plural noun for a collapsed leaf group, by role.
_ROLE_NOUN: dict[NodeRole, str] = {
    NodeRole.DATA: "data files",
    NodeRole.CONFIG: "config files",
    NodeRole.ASSET: "media assets",
}


def _graph_header(rankdir: str = "LR") -> list[str]:
    """Shared DOT preamble — compact, sans-serif, transparent so it sits on the report background."""
    return [
        "digraph {",
        f"  rankdir={rankdir};",
        "  bgcolor=transparent;",
        '  fontname="Helvetica,Arial,sans-serif"; fontsize=11;',
        "  nodesep=0.3; ranksep=0.75; splines=true; concentrate=true;",
        '  node [fontname="Helvetica,Arial,sans-serif", fontsize=10, style="filled",'
        ' color="#666666", fillcolor="#f6f6f6", penwidth=0.8];',
        '  edge [fontname="Helvetica,Arial,sans-serif", fontsize=8, arrowsize=0.7,'
        ' color="#888888"];',
    ]


def _parent_dir(node_id: str) -> str:
    """The member's parent directory (for clustering), or '' for a bare endpoint id."""
    return node_id.rsplit("/", 1)[0] if "/" in node_id else ""


def _short_cluster_label(path: str) -> str:
    """A readable cluster label — the last two path segments (the full path is in the node ids)."""
    segs = [s for s in path.split("/") if s]
    tail = "/".join(segs[-2:])
    return ("…/" + tail) if len(segs) > 2 else (tail or path)


#: The synthetic cluster all external endpoints are gathered into (keeps the red network lines from
#: fanning across the whole picture).
_ENDPOINT_CLUSTER = "external endpoints"


def _select_run_nodes(
    graph: RunGraph, max_nodes: int | None = _MAX_NODES
) -> tuple[list[GraphNode], bool, int]:
    """The nodes to draw (real ones, capped). Returns (nodes, truncated, total).

    ``max_nodes=None`` draws everything — the PDF's full-graph page (the cap is for the inline
    picture only).

    Over :data:`_MAX_NODES` we keep important nodes + their immediate neighbours only, and never
    more than :data:`_MAX_NODES` of them (highest-ranked important first): a classic-Mac disc marks
    every referenced movie/sound important, and an unbounded "important" set drew ~1,100 nodes."""
    real = [n for n in graph.nodes if not n.id.startswith("__")]
    total = len(real)
    if max_nodes is None or total <= max_nodes:
        return real, False, total
    # the entry first: the picture must show where execution starts
    important = sorted(
        (n for n in real if n.important),
        key=lambda n: (n.role is not NodeRole.ENTRY, -n.rank, n.id),
    )
    keep: set[str] = {n.id for n in important[:max_nodes]}
    real_ids = {n.id for n in real}
    for e in graph.edges:
        if len(keep) >= max_nodes:
            break
        for a, b in ((e.src, e.dst), (e.dst, e.src)):
            if a in keep and b in real_ids and len(keep) < max_nodes:
                keep.add(b)
    kept = [n for n in real if n.id in keep]
    return kept, True, total


def _digest_fold(
    nodes: list[GraphNode],
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Plan the byte-identity fold: byte-identical file copies collapse to ONE canonical node.

    Nodes that share a content ``digest`` AND a role AND a basename are the SAME file shipped in
    several folders; they fold to one node. Returns ``(fold_of, groups)`` where ``fold_of`` redirects
    each non-canonical copy to the canonical id and ``groups[canonical] = [all copy ids]`` (sorted).
    The canonical is the shallowest / shortest path so the badge reads naturally. Fold is on EXACT
    bytes only — a different role or a single byte of difference means a different digest and no fold.
    Basename is part of the key on purpose: two DIFFERENTLY-named files with identical bytes (an empty
    file, a shared placeholder/icon) are not "the same file" and must not fold into one."""
    by_key: dict[tuple[str, NodeRole, str], list[str]] = {}
    for n in nodes:
        if n.digest:
            base = n.id.rsplit("/", 1)[-1].lower()
            by_key.setdefault((n.digest, n.role, base), []).append(n.id)
    fold_of: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    for ids in by_key.values():
        if len(ids) < 2:
            continue
        ordered = sorted(ids, key=lambda x: (x.count("/"), len(x), x))
        canonical = ordered[0]
        for other in ordered[1:]:
            fold_of[other] = canonical
        groups[canonical] = ordered
    return fold_of, groups


def _ambiguous_ids(nodes: list[GraphNode]) -> set[str]:
    """Ids of file nodes whose basename collides with a DIFFERENT-content node (a different version).

    These are NOT copies (different digest) — same name, different bytes — so they must stay separate
    and be marked, lest a curator read them as an accidental duplicate."""
    by_base: dict[str, list[GraphNode]] = {}
    for n in nodes:
        if n.digest:
            by_base.setdefault(n.id.rsplit("/", 1)[-1].lower(), []).append(n)
    amb: set[str] = set()
    for group in by_base.values():
        if len({n.digest for n in group}) > 1:
            amb |= {n.id for n in group}
    return amb


def _collapse_run_leaves(
    nodes: list[GraphNode],
    edges: list[tuple[str, str, EdgeRelation]],
    *,
    skip: set[str] | None = None,
) -> tuple[dict[str, str], dict[str, tuple[NodeRole, str, int]]]:
    """Plan the de-hairball: map each collapsed leaf id -> a group id, + describe the group nodes.

    A collapsible leaf is a non-important sink (no outgoing edge) whose role is in
    :data:`_COLLAPSIBLE_ROLES`; leaves sharing a folder + role collapse when a group reaches
    :data:`_LEAF_COLLAPSE`. ``skip`` ids (e.g. folded-copy canonicals, which carry a meaningful badge)
    are never collapsed. Returns ``(display_of, groups)`` where ``display_of`` redirects a member id
    to its group id and ``groups[gid] = (role, parent_dir, count)``."""
    skip = skip or set()
    out_degree: dict[str, int] = {}
    for src, _dst, _rel in edges:
        out_degree[src] = out_degree.get(src, 0) + 1
    buckets: dict[tuple[str, NodeRole], list[str]] = {}
    for n in nodes:
        if (
            n.important
            or n.id in skip
            or n.role not in _COLLAPSIBLE_ROLES
            or out_degree.get(n.id, 0)
        ):
            continue
        buckets.setdefault((_parent_dir(n.id), n.role), []).append(n.id)
    display_of: dict[str, str] = {}
    groups: dict[str, tuple[NodeRole, str, int]] = {}
    for (parent, role), members in buckets.items():
        if len(members) < _LEAF_COLLAPSE:
            continue
        gid = f"__grp__/{parent}/{role.value}"
        for m in members:
            display_of[m] = gid
        groups[gid] = (role, parent, len(members))
    return display_of, groups


def run_graph_dot(
    graph: RunGraph, *, max_nodes: int | None = _MAX_NODES, collapse_leaves: bool = True
) -> str:
    """Render the RunGraph as Graphviz DOT (server-side-laid-out replacement for the mermaid source).

    Role -> shape/fill, relation -> edge colour/style, labels are basenames (no repeated relation
    text). Above :data:`_CLUSTER_THRESHOLD` nodes are grouped into per-directory clusters, external
    endpoints into one cluster, and high-fan-out sink leaves collapse into "N data files" stacks.
    ``max_nodes=None`` lifts the inline-picture cap (the PDF's full-graph page);
    ``collapse_leaves=False`` draws every file (the PDF's per-folder part pages — there the stack
    would hide exactly the files the part exists to show)."""
    nodes, truncated, total = _select_run_nodes(graph, max_nodes)
    ids = {n.id for n in nodes}
    edges = [(e.src, e.dst, e.relation) for e in graph.edges if e.src in ids and e.dst in ids]
    lines = _graph_header("LR")
    if truncated:
        lines.append(
            f'  label="showing {len(nodes)} of {total} nodes (important + neighbours) '
            '— full list in the run-graph KB doc"; labelloc=b; fontcolor="#666666";'
        )

    # Fold 1: byte-identical copies -> one canonical node. Then the same-name/different-bytes nodes
    # that are LEFT are marked (they are different versions, never folded).
    fold_of, fold_groups = _digest_fold(nodes)
    logical = [n for n in nodes if n.id not in fold_of]
    ambiguous = _ambiguous_ids(logical)

    # Fold 2: high-fan-out sink leaves -> "N data files" (runs on the post-fold logical set).
    cluster = len(logical) > _CLUSTER_THRESHOLD
    edges_folded = [(fold_of.get(s, s), fold_of.get(d, d), r) for s, d, r in edges]
    leaf_of, groups = (
        _collapse_run_leaves(logical, edges_folded, skip=set(fold_groups))
        if cluster and collapse_leaves
        else ({}, {})
    )

    def _display(x: str) -> str:
        y = fold_of.get(x, x)
        return leaf_of.get(y, y)

    def _cluster_of(n: GraphNode) -> str:
        if not cluster:
            return ""
        return _ENDPOINT_CLUSTER if n.role is NodeRole.NETWORK else _parent_dir(n.id)

    def _badge(n: GraphNode) -> str:
        parts = []
        if n.id in fold_groups:
            parts.append(f"{len(fold_groups[n.id])} identical copies")
        if n.id in ambiguous:
            parts.append("different version")
        return "; ".join(parts)

    # Assign every DRAWN (non-collapsed) logical node + every leaf-group node to a cluster.
    by_cluster: dict[str, list[str]] = {}
    for n in logical:
        if n.id in leaf_of:
            continue
        by_cluster.setdefault(_cluster_of(n), []).append(_emit_run_node(n, _badge(n)))
    for gid, (role, parent, count) in groups.items():
        by_cluster.setdefault(parent if cluster else "", []).append(
            _emit_group_node(gid, role, count)
        )

    for i, (c, body) in enumerate(sorted(by_cluster.items())):
        if cluster and c:
            fill = "#f3f5f8" if c == _ENDPOINT_CLUSTER else "#fbfbfb"
            label = c if c == _ENDPOINT_CLUSTER else _short_cluster_label(c)
            lines.append(f"  subgraph cluster_{i} {{")
            lines.append(
                f'    label="{_esc(label)}"; style="rounded,filled"; color="#dddddd"; '
                f'fillcolor="{fill}"; fontsize=9; fontcolor="#555555";'
            )
            lines.extend(body)
            lines.append("  }")
        else:
            lines.extend(body)

    # Edges, rewired through BOTH folds and de-duplicated on (src, dst, relation).
    seen: set[tuple[str, str, EdgeRelation]] = set()
    for src, dst, rel in edges:
        s, d = _display(src), _display(dst)
        if s == d or (s, d, rel) in seen:
            continue
        seen.add((s, d, rel))
        colour, style = _RELATION_STYLE.get(rel, ("#888888", "solid"))
        lines.append(f'  {_dot_id(s)} -> {_dot_id(d)} [color="{colour}", style={style}];')
    lines.append("}")
    return "\n".join(lines)


def _emit_run_node(n: GraphNode, badge: str = "") -> str:
    """One DOT node line for a run-graph node (shape/fill by role; important nodes get a bold rim).

    ``badge`` is a plain-language second line ("3 identical copies" / "different version")."""
    shape, fill = _ROLE_STYLE.get(n.role, ("box", "#f6f6f6"))
    label = _wrap(n.label or n.id.rsplit("/", 1)[-1], width=20, max_lines=2)
    star = " *" if n.important else ""
    badge_line = f"\n({badge})" if badge else ""
    extra = ' color="#222222" penwidth=1.8' if n.important else ""
    return (
        f'    {_dot_id(n.id)} [label="{_esc(label + star + badge_line)}", shape={shape}, '
        f'fillcolor="{fill}"{extra}];'
    )


def folded_copies(graph: RunGraph) -> list[tuple[str, list[str]]]:
    """The byte-identical copy sets folded in the run graph, for a plain-language list in the report.

    Returns ``(basename, [folder, …])`` per fold group — the folders that each hold an identical copy,
    so a curator sees exactly which locations were merged into one node."""
    nodes, _t, _tot = _select_run_nodes(graph)
    _fold_of, groups = _digest_fold(nodes)
    out: list[tuple[str, list[str]]] = []
    for canonical, copies in groups.items():
        basename = canonical.rsplit("/", 1)[-1]
        folders = sorted((_parent_dir(c) or "(top level)") for c in copies)
        out.append((basename, folders))
    return sorted(out)


def _emit_group_node(gid: str, role: NodeRole, count: int) -> str:
    """One DOT node line for a collapsed sink-leaf stack ("N data files")."""
    _shape, fill = _ROLE_STYLE.get(role, ("box", "#f6f6f6"))
    noun = _ROLE_NOUN.get(role, "files")
    return (
        f'    {_dot_id(gid)} [label="{_esc(f"{count} {noun}")}", shape=box, '
        f'style="filled", peripheries=2, fillcolor="{fill}", color="#999999"];'
    )


# --- behavior map ------------------------------------------------------------

#: Per-kind node shape + fill for the semantic behavior map.
_KIND_STYLE: dict[BehaviorNodeKind, tuple[str, str]] = {
    BehaviorNodeKind.COMPONENT: ("box", "#cfe3f7"),
    BehaviorNodeKind.BEHAVIOR: ("cds", "#fff2cc"),  # something it DOES
    BehaviorNodeKind.MEDIA_ASSET: ("ellipse", "#d9efd9"),
    BehaviorNodeKind.INPUT_DEVICE: ("cds", "#e2d5f2"),
    BehaviorNodeKind.OUTPUT: ("parallelogram", "#d6efee"),
    BehaviorNodeKind.NETWORK_ENDPOINT: ("hexagon", "#f7d2d2"),
    BehaviorNodeKind.EXTERNAL_SERVICE: ("hexagon", "#f7c6c6"),
    BehaviorNodeKind.RUNTIME_DEPENDENCY: ("box3d", "#e2d5f2"),
    BehaviorNodeKind.STATE_STORE: ("note", "#eeeeee"),
    BehaviorNodeKind.ANNOTATION: ("note", "#fff8e1"),  # a paper note — the artist's own words
}

#: Per-relation edge colour + style for the behavior map.
_BEHAVIOR_RELATION_STYLE: dict[BehaviorRelation, tuple[str, str]] = {
    BehaviorRelation.INVOKES: ("#c9971c", "solid"),
    BehaviorRelation.READS: ("#888888", "solid"),
    BehaviorRelation.RENDERS: ("#2e8b6f", "solid"),
    BehaviorRelation.DEPENDS_ON: ("#7d5fb0", "dashed"),
    BehaviorRelation.TALKS_TO: ("#c0392b", "solid"),
    BehaviorRelation.TRIGGERED_BY: ("#3b6ea5", "dashed"),
    BehaviorRelation.WRITES: ("#b0824a", "solid"),
    # dim + dotted: containment ("ships in the bundle"), deliberately quieter than a behavioural edge.
    BehaviorRelation.DESCRIBES: ("#c9a227", "dotted"),
    BehaviorRelation.BUNDLES: ("#b8b8b8", "dotted"),
}

#: Plain-language name for each behavior kind, written for a non-coder reading the legend.
_KIND_NAME: dict[BehaviorNodeKind, str] = {
    BehaviorNodeKind.COMPONENT: "part of the work",
    BehaviorNodeKind.BEHAVIOR: "something it does",
    BehaviorNodeKind.MEDIA_ASSET: "image / sound / video",
    BehaviorNodeKind.INPUT_DEVICE: "input (sensor / camera / etc.)",
    BehaviorNodeKind.OUTPUT: "what it shows or plays",
    BehaviorNodeKind.NETWORK_ENDPOINT: "internet address it contacts",
    BehaviorNodeKind.EXTERNAL_SERVICE: "online service it uses",
    BehaviorNodeKind.RUNTIME_DEPENDENCY: "software it needs to run",
    BehaviorNodeKind.STATE_STORE: "settings / data file",
    BehaviorNodeKind.ANNOTATION: "the artist&rsquo;s own note",
}

#: Plain-language gloss for each behavior relation (``A -rel-> B`` reads "A <gloss> B").
_BEHAVIOR_RELATION_GLOSS: dict[BehaviorRelation, str] = {
    BehaviorRelation.INVOKES: "does",
    BehaviorRelation.READS: "reads",
    BehaviorRelation.RENDERS: "shows / plays",
    BehaviorRelation.DEPENDS_ON: "needs",
    BehaviorRelation.TALKS_TO: "contacts",
    BehaviorRelation.TRIGGERED_BY: "triggered by",
    BehaviorRelation.WRITES: "saves to",
    BehaviorRelation.DESCRIBES: "describes",
    BehaviorRelation.BUNDLES: "ships",
}


def _behavior_label(node: BehaviorNode) -> str:
    """Short, graph-appropriate label for a behavior node — the prose is folded into the report."""
    if node.kind is BehaviorNodeKind.BEHAVIOR:
        return _behaviour_tag(node.label or node.id)
    base = node.label or node.id.split(":", 1)[-1]
    return _wrap(base, width=22, max_lines=2)


def behavior_map_dot(bmap: BehaviorMap) -> str:
    """Render the BehaviorMap as Graphviz DOT (server-side-laid-out replacement for mermaid source).

    Kind -> shape/fill, relation -> edge colour/style. Long capability/endpoint/runtime prose is
    reduced to a short tag; the full text lives in the report's behaviours list + endpoints table.
    ``!`` marks a runtime-observed node, ``?`` a recorded conflict (kept — tiny, load-bearing)."""
    lines = _graph_header("LR")
    for n in bmap.nodes:
        shape, fill = _KIND_STYLE.get(n.kind, ("box", "#f6f6f6"))
        runtime_flag = " !" if any(p.observed == "runtime" for p in n.provenance) else ""
        conflict_flag = " ?" if n.conflicts else ""
        label = _behavior_label(n) + runtime_flag + conflict_flag
        lines.append(
            f'  {_dot_id(n.id)} [label="{_esc(label)}", shape={shape}, fillcolor="{fill}"];'
        )
    for e in bmap.edges:
        colour, style = _BEHAVIOR_RELATION_STYLE.get(e.relation, ("#888888", "solid"))
        lines.append(f'  {_dot_id(e.src)} -> {_dot_id(e.dst)} [color="{colour}", style={style}];')
    lines.append("}")
    return "\n".join(lines)


# --- visual legend (colour/shape/line swatches, shown beside each graph) -------

_SWATCH_STROKE = "#666666"


def _shape_markup(shape: str, fill: str) -> str:
    """Inner SVG for a node swatch approximating the Graphviz shape (26x18 viewBox)."""
    c = f'fill="{fill}" stroke="{_SWATCH_STROKE}" stroke-width="1"'
    s = _SWATCH_STROKE
    if shape == "box-stack":
        return (
            f'<rect x="6" y="2" width="17" height="10" rx="1" {c}/>'
            f'<rect x="2" y="6" width="17" height="10" rx="1" {c}/>'
        )
    if shape == "box3d":
        return (
            f'<polygon points="3,7 7,3 25,3 21,7" {c}/>'
            f'<polygon points="21,7 25,3 25,12 21,16" {c}/>'
            f'<rect x="3" y="7" width="18" height="9" {c}/>'
        )
    if shape == "note":
        return (
            f'<path d="M3,3 H18 L22,7 V15 H3 Z" {c}/>'
            f'<path d="M18,3 V7 H22" fill="none" stroke="{s}"/>'
        )
    if shape == "ellipse":
        return f'<ellipse cx="13" cy="9" rx="11" ry="6" {c}/>'
    if shape == "hexagon":
        return f'<polygon points="7,3 19,3 24,9 19,15 7,15 2,9" {c}/>'
    if shape == "folder":
        return f'<path d="M3,6 H9 L11,4 H23 V15 H3 Z" {c}/>'
    if shape == "tab":
        return f'<path d="M3,3 H11 V5 H23 V15 H3 Z" {c}/>'
    if shape == "cds":
        return f'<polygon points="2,3 19,3 24,9 19,15 2,15" {c}/>'
    if shape == "parallelogram":
        return f'<polygon points="7,4 24,4 18,14 1,14" {c}/>'
    if shape == "doubleoctagon":
        return (
            f'<polygon points="7,2 19,2 24,7 24,11 19,16 7,16 2,11 2,7" {c}/>'
            f'<polygon points="9,4 17,4 21,7 21,11 17,14 9,14 5,11 5,7" fill="none" stroke="{s}"/>'
        )
    return f'<rect x="2" y="4" width="22" height="10" rx="1" {c}/>'  # box (default)


def _node_swatch(shape: str, fill: str) -> str:
    """A small inline SVG swatch for a node role/kind (shape + fill)."""
    return (
        '<svg class="swatch" viewBox="0 0 26 18" width="26" height="18" '
        f'xmlns="http://www.w3.org/2000/svg">{_shape_markup(shape, fill)}</svg>'
    )


def _edge_swatch(colour: str, style: str) -> str:
    """A small inline SVG swatch for an edge relation (colour + line style + arrowhead)."""
    dash = ' stroke-dasharray="4,2"' if style == "dashed" else ""
    width = "2.4" if style == "bold" else "1.4"
    return (
        '<svg class="swatch-line" viewBox="0 0 36 12" width="36" height="12" '
        'xmlns="http://www.w3.org/2000/svg">'
        f'<line x1="1" y1="6" x2="27" y2="6" stroke="{colour}" stroke-width="{width}"{dash}/>'
        f'<polygon points="27,2 35,6 27,10" fill="{colour}"/></svg>'
    )


def _legend_html(node_items: list[tuple[str, str]], edge_items: list[tuple[str, str]]) -> str:
    """Assemble the two-column legend (Nodes / Arrows) from swatch+label pairs."""

    def _items(items: list[tuple[str, str]]) -> str:
        return "".join(
            f'<span class="legend-item">{sw}<span>{html.escape(lbl)}</span></span>'
            for sw, lbl in items
        )

    return (
        '<div class="graph-legend">'
        '<div class="legend-col"><span class="legend-title">Nodes</span>'
        + _items(node_items)
        + "</div>"
        '<div class="legend-col"><span class="legend-title">'
        "Arrows &mdash; A points to what it uses</span>" + _items(edge_items) + "</div></div>"
    )


def run_graph_legend_html(
    graph: RunGraph, *, max_nodes: int | None = _MAX_NODES, collapse_leaves: bool = True
) -> str:
    """The visual legend for the run graph — only the roles/relations actually drawn."""
    nodes, _t, _tot = _select_run_nodes(graph, max_nodes)
    ids = {n.id for n in nodes}
    edges = [(e.src, e.dst, e.relation) for e in graph.edges if e.src in ids and e.dst in ids]
    # Mirror run_graph_dot: fold identical copies, then collapse leaves on the logical set.
    fold_of, fold_groups = _digest_fold(nodes)
    logical = [n for n in nodes if n.id not in fold_of]
    cluster = len(logical) > _CLUSTER_THRESHOLD
    edges_folded = [(fold_of.get(s, s), fold_of.get(d, d), r) for s, d, r in edges]
    leaf_of, groups = (
        _collapse_run_leaves(logical, edges_folded, skip=set(fold_groups))
        if cluster and collapse_leaves
        else ({}, {})
    )
    roles: list[NodeRole] = []
    for n in logical:
        if n.id in leaf_of:
            continue
        if n.role not in roles:
            roles.append(n.role)
    node_items = [
        (_node_swatch(*_ROLE_STYLE.get(r, ("box", "#f6f6f6"))), _ROLE_NAME.get(r, r.value))
        for r in roles
    ]
    if groups:
        node_items.append((_node_swatch("box-stack", "#e9ebee"), "collapsed file group"))
    present = {rel for _s, _d, rel in edges}
    edge_items = [
        (_edge_swatch(*style), _RELATION_GLOSS.get(rel, rel.value))
        for rel, style in _RELATION_STYLE.items()
        if rel in present
    ]
    return _legend_html(node_items, edge_items)


def behavior_map_legend_html(bmap: BehaviorMap) -> str:
    """The visual legend for the behavior map — only the kinds/relations actually drawn."""
    kinds: list[BehaviorNodeKind] = []
    for n in bmap.nodes:
        if n.kind not in kinds:
            kinds.append(n.kind)
    node_items = [
        (_node_swatch(*_KIND_STYLE.get(k, ("box", "#f6f6f6"))), _KIND_NAME.get(k, k.value))
        for k in kinds
    ]
    present = {e.relation for e in bmap.edges}
    edge_items = [
        (_edge_swatch(*style), _BEHAVIOR_RELATION_GLOSS.get(rel, rel.value))
        for rel, style in _BEHAVIOR_RELATION_STYLE.items()
        if rel in present
    ]
    return _legend_html(node_items, edge_items)


# --- fold-out: the prose the graph no longer spells ---------------------------


def behaviour_rows(bmap: BehaviorMap) -> list[tuple[str, str, bool]]:
    """The capability sentences folded OUT of the graph, for the report's behaviours list.

    Returns ``(component_label, behaviour_text, runtime_observed)`` — one row per behavior node,
    attributed to the component(s) that invoke it. This is where the full capability prose lives
    now that the graph shows only a short tag."""
    invokers: dict[str, list[str]] = {}
    for e in bmap.edges:
        if e.relation is BehaviorRelation.INVOKES:
            invokers.setdefault(e.dst, []).append(e.src)
    label_by_id = {n.id: (n.label or n.id) for n in bmap.nodes}
    rows: list[tuple[str, str, bool]] = []
    for n in bmap.nodes:
        if n.kind is not BehaviorNodeKind.BEHAVIOR:
            continue
        text = _clean_behaviour_text(n.label or n.summary or n.id)
        comps = invokers.get(n.id, [])
        comp_labels = sorted(
            {label_by_id.get(c, c).split(":", 1)[-1].rsplit("/", 1)[-1] for c in comps}
        )
        observed = any(p.observed == "runtime" for p in n.provenance)
        rows.append((", ".join(comp_labels), text, observed))
    return rows


def _causal_basename(ref: str) -> str:
    """The bundle-file identity of a file-ref seam / member path — basename without query/fragment, so
    ``newsfeeds/admin.php`` and ``…/btn/newsfeeds/admin.php`` unify to the ONE ``admin.php`` node."""
    name = ref.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return name.rsplit("/", 1)[-1] or name


def causal_graph_dot(
    findings: list[Any],
    *,
    cap: int = 140,
    member_index: MemberIndex | None = None,
    offset: int = 0,
) -> str:
    """The INVOCATION-CAUSALITY graph: each edge is a static seam-path — the file it lives in
    --[trigger · how]--> the seam. Built from the generic seam-causal findings.

    Node identity is by FILE: a bundle file is ONE node whether it is invoking or being referenced, so
    ``index.php --includes--> admin.php`` connects to ``admin.php``'s own outgoing paths (before this
    each file got a separate invoker node and seam-target node → disconnected islands). Only URL hosts
    are their own endpoint node. Aggregated + capped so a busy work stays legible (cap noted in the
    caption, never silent). ``offset`` skips the first seam-paths of that ranking — the PDF draws a
    busy work as consecutive ``cap``-sized parts."""
    rows = [
        (f, f.detail)
        for f in findings
        if isinstance(getattr(f, "detail", None), dict) and f.detail.get("via") == "seam-causal"
    ]
    lines = _graph_header("LR")
    if not rows:
        lines.append(
            '  empty [label="no invocation causality lifted", shape=note, fillcolor="#f6f6f6"];'
        )
        lines.append("}")
        return "\n".join(lines)

    # Collect ALL distinct seam-path edges, then, when over the cap, keep the ones that hold the graph
    # TOGETHER: file->file structural edges first, then edges on the highest-degree nodes (the hubs a
    # busy work routes through — config.php, a shared backend). Drawing the "first N" instead fragments
    # a connected work; nodes are derived only from the edges actually drawn (no orphans).
    # Node IDENTITY is canonical: a file resolves through the shared MemberIndex (so two DIFFERENT
    # files that share a basename — one work's jar in six version dirs — stay distinct, not one false
    # node), a host through the shared endpoint_host (so it matches the viewer's endpoint node). The
    # DISPLAYED label stays the short basename. Without an index we fall back to basename identity
    # (the historical behaviour), so callers that have no run-graph are unchanged.
    def _ident(raw: str) -> str:
        return (
            member_index.resolve_or_basename(raw)
            if member_index is not None
            else _causal_basename(raw)
        )

    seen: set[tuple[Any, ...]] = set()
    # (src_id, dst_id, dst_is_host, label, is_file_file)
    cand: list[tuple[str, str, bool, str, bool]] = []
    deg: dict[str, int] = {}
    label_of: dict[str, str] = {}
    for f, d in rows:
        raw_member = str(getattr(f, "target_path", "") or d.get("invoker_site") or "?")
        member = _ident(raw_member)
        host = d.get("host")
        raw_seam = str(d.get("seam") or "")
        ref = _ident(raw_seam)
        # A no-host seam that names no bundle member but is a dynamic call (relative CGI / query URL /
        # meta-refresh) is a same-server ENDPOINT, not a bundled file (see unified_graph._dynamic_seam).
        seam_is_member = member_index is not None and member_index.resolve(raw_seam) is not None
        dyn = _dynamic_seam(raw_seam) if (not host and raw_seam and not seam_is_member) else None
        dst_is_ep = bool(host) or dyn is not None
        if not host and dyn is None and (ref == member or not ref):
            continue  # a self-loop carries no connectivity
        if host:
            dst_name, dst_label = endpoint_host(str(host)), str(host)
        elif dyn is not None:
            dst_name, dst_label = f"ep::{dyn.lower()}", dyn
        else:
            dst_name, dst_label = ref, _causal_basename(raw_seam)
        label_of[member] = _causal_basename(raw_member)
        label_of[dst_name] = dst_label
        trig, mech = str(d.get("trigger") or "load"), str(d.get("mechanism") or "")
        key = (member, dst_name, dst_is_ep, trig, mech)
        if key in seen:
            continue
        seen.add(key)
        cand.append(
            (
                member,
                dst_name,
                dst_is_ep,
                _wrap(f"{trig} · {mech}", width=22, max_lines=2),
                not dst_is_ep,
            )
        )
        deg[member] = deg.get(member, 0) + 1
        deg[dst_name] = deg.get(dst_name, 0) + 1
    cand.sort(
        key=lambda e: (e[4], deg[e[0]] + deg[e[1]]), reverse=True
    )  # file->file first, then hubs
    edges: list[tuple[str, str, str]] = []
    files: set[str] = set()
    endpoints: set[str] = set()
    for src_name, dst_name, dst_is_host, label, _isff in cand[offset : offset + cap]:
        src_id = "f_" + _dot_id(src_name)
        dst_id = ("ep_" + _dot_id(dst_name)) if dst_is_host else ("f_" + _dot_id(dst_name))
        edges.append((src_id, dst_id, label))
        files.add(src_name)
        (endpoints if dst_is_host else files).add(dst_name)
    for name in sorted(files):
        disp = label_of.get(name, name)
        lines.append(
            f'  f_{_dot_id(name)} [label="{_esc(_wrap(disp, width=24, max_lines=2))}",'
            f' shape=box, fillcolor="#eef2fb"];'
        )
    for host in sorted(endpoints):
        disp = label_of.get(host, host)
        lines.append(
            f'  ep_{_dot_id(host)} [label="{_esc(_wrap(disp, width=24, max_lines=2))}",'
            f' shape=ellipse, fillcolor="#f7d4d4"];'
        )
    for src, dst, label in edges:
        lines.append(f'  {src} -> {dst} [label="{_esc(label)}"];')
    lines.append("}")
    return "\n".join(lines)


def graph_parts(
    node_ids: list[str],
    edges: list[tuple[str, str]],
    *,
    limit: int = _MAX_NODES,
    key: Callable[[str], str] | None = None,
) -> list[list[str]]:
    """Split a graph too big to read on one page into parts of at most ``limit`` nodes each.

    With ``key`` (e.g. a member's folder) nodes are grouped by it — siblings stay together and
    consecutive small groups share a part. Without it the split follows connectivity: each
    connected component in breadth-first order from its best-connected node, so neighbours land on
    the same part. A group/component bigger than ``limit`` is cut into ``limit``-sized runs. Every
    node is in exactly one part; nothing is dropped."""
    seqs: list[list[str]] = []
    if key is not None:
        groups: dict[str, list[str]] = {}
        for n in sorted(node_ids):
            groups.setdefault(key(n), []).append(n)
        seqs = [groups[k] for k in sorted(groups)]
    else:
        adj: dict[str, list[str]] = {n: [] for n in node_ids}
        for a, b in edges:
            if a != b and a in adj and b in adj:
                adj[a].append(b)
                adj[b].append(a)
        seen: set[str] = set()
        for start in sorted(node_ids, key=lambda n: (-len(adj[n]), n)):
            if start in seen:
                continue
            seen.add(start)
            order = [start]
            for cur in order:  # grows while iterating = BFS
                for m in adj[cur]:
                    if m not in seen:
                        seen.add(m)
                        order.append(m)
            seqs.append(order)
    parts: list[list[str]] = []
    cur_part: list[str] = []
    for seq in seqs:
        for i in range(0, len(seq), limit):
            chunk = seq[i : i + limit]
            if cur_part and len(cur_part) + len(chunk) > limit:
                parts.append(cur_part)
                cur_part = []
            cur_part.extend(chunk)
    if cur_part:
        parts.append(cur_part)
    return parts


def causal_edge_count(findings: list[Any]) -> int:
    """Distinct seam-paths lifted (for the report caption + the cap note)."""
    seen = {
        (d.get("invoker_site"), d.get("trigger"), d.get("mechanism"), d.get("seam"))
        for d in (f.detail for f in findings if isinstance(getattr(f, "detail", None), dict))
        if d.get("via") == "seam-causal"
    }
    return len(seen)


__all__ = [
    "behavior_map_dot",
    "behavior_map_legend_html",
    "behaviour_rows",
    "causal_edge_count",
    "causal_graph_dot",
    "folded_copies",
    "graph_parts",
    "run_graph_dot",
    "run_graph_legend_html",
]
