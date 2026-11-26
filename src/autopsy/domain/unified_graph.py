"""unified_graph.py — the ONE node-id-consistent projection of the three graphs.

The run-graph (files/endpoints), the behavior-map (semantic reading) and the invocation-causality
findings (``invoker --[trigger·mechanism]--> seam``) each describe the SAME work, but each historically
minted its OWN id for the same file:

    run-graph   →  ``m``                    (bare canonical member, no prefix)
    behavior    →  ``file:{member}``        (already resolved via MemberIndex)
    causal      →  ``file:{basename}``      (folder dropped, bypassed MemberIndex)

so one file (``WORK_[mac].director-cast-0.dcr``) became THREE disconnected nodes and the graphs
fell into islands. This module is the single join where all three meet: it builds ONE
:class:`~autopsy.domain.member_id.MemberIndex` from the run-graph and routes EVERY file-role id, from
any source, through :func:`_canon` → ``file:{MemberId}`` (the id space the behavior-map already
declared canonical). One index, one identity, one connected graph. Both the static report SVG
(:mod:`autopsy.domain.graph_dot`) and the interactive viewer (:mod:`autopsy.web.graph_adapter`) consume
this projection so they agree by construction.

ponytail: residual ceiling — a causal/hypercard payload that only ever carried a BASENAME still resolves
to the shallowest-then-alphabetical member on a basename collision (two files same name, different
folders). That is an upstream source-data limit (the folder was never captured), not fixable at this
join; :meth:`MemberIndex.resolve` is at least deterministic about it.
"""

from __future__ import annotations

from typing import Any

from autopsy.domain.member_id import MemberIndex
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.url_hygiene import endpoint_host

SOURCE_ORIGINAL = "original"
SOURCE_DECOMPILED = "decompiled"


def _file_id(member: str) -> str:
    return f"file:{member}"


def _canon(raw: str, midx: MemberIndex) -> str:
    """Normalize any file-role id — a bare member, a ``file:member``, an ``.unpacked/`` path or a bare
    basename — to the canonical ``file:{MemberId}``. Idempotent: ``_canon(_canon(x)) == _canon(x)``."""
    member = raw[5:] if raw.startswith("file:") else raw
    return _file_id(midx.resolve_or_basename(member))


def _endpoint_id(raw: str) -> str:
    """Normalize any external-endpoint id — a bare host, a full URL, or an ``endpoint:{…}`` id — to the
    canonical ``endpoint:{host}`` via the shared grouping key (:func:`url_hygiene.endpoint_host`), so the
    same server reached by the run-graph (``http://x.org/a``) and by a causal seam (``x.org``) is ONE
    node, not two. Idempotent. Grouping is lossless (never drops an endpoint); a bare-host or
    computed-at-runtime placeholder buckets to itself."""
    host = raw[len("endpoint:") :] if raw.startswith("endpoint:") else raw
    return f"endpoint:{endpoint_host(host)}"


#: Extensions that mark a server-side / dynamic call target (not a static bundle file).
_SERVER_EXT = frozenset({"cgi", "pl", "jsp", "asp", "aspx", "do", "action", "phtml"})


def _dynamic_seam(raw: str) -> str | None:
    """A no-host seam that is a URL/dynamic call rather than a static bundle file — a relative
    server-script ref (``../cgi/StoreObj.cgi?``), a query URL, or a ``URL=`` meta-refresh redirect
    (``0;URL=index.cgi``). Returns the display basename (``StoreObj.cgi``) to key a server-call
    endpoint node, or ``None`` when the seam is an ordinary file ref. Conservative: a plain member
    name with no query and no server-script extension stays a file."""
    s = raw.strip()
    if "url=" in s.lower():  # meta-refresh: "0;URL=index.cgi"
        s = s.split("=", 1)[-1].strip()
    has_query = "?" in s
    core = s.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    base = core.rsplit("/", 1)[-1] or core
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if has_query or ext in _SERVER_EXT or "://" in s:
        return base or s[:40]
    return None


def _node_source_kind(
    provenance: list[dict[str, Any]] | None, detail: dict[str, Any] | None
) -> str:
    """Best-effort original|decompiled attribution (decompiled output lands under ``analysis/<runtime>/``
    and is produced by ``*decompile*`` / ``prays`` / ``ghidra`` techniques). Heuristic only, never fails."""
    hay = ""
    for p in provenance or []:
        if isinstance(p, dict):
            hay += " " + " ".join(str(p.get(k, "")) for k in ("technique", "location", "tool"))
    if isinstance(detail, dict):
        hay += " " + str(detail.get("source_kind", "")) + " " + str(detail.get("location", ""))
    hay = hay.lower()
    if "decompil" in hay or "/analysis/" in hay or "prays" in hay or "ghidra" in hay:
        return SOURCE_DECOMPILED
    return SOURCE_ORIGINAL


def _causal_basename(ref: str) -> str:
    """Bundle-file identity of a seam / member path when no member index resolves it (host names, bare
    seams). Mirrors the historical ``graph_dot._causal_basename``."""
    name = str(ref).split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return name.rsplit("/", 1)[-1] or name


def _member_index(report: Any) -> MemberIndex:
    """One index over the run-graph's file members (never the external NETWORK endpoints, never the
    ``__``-prefixed synthetic layout anchors) — the canonical id space every file node resolves into."""
    graph = getattr(report, "run_graph", None)
    ids: list[str] = []
    if graph is not None:
        for n in graph.nodes:
            if n.role is NodeRole.NETWORK or str(n.id).startswith("__"):
                continue
            ids.append(str(n.id))
    aliases = getattr(graph, "member_aliases", None)
    return MemberIndex(ids, aliases=aliases() if aliases is not None else None)


def _run_graph_part(
    report: Any,
    midx: MemberIndex,
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    idmap: dict[str, str],
) -> None:
    """RunGraph (structural skeleton) — file members canonicalised to ``file:{member}``, endpoints kept."""
    graph = getattr(report, "run_graph", None)
    if graph is None:
        return
    for n in graph.nodes:
        if str(n.id).startswith("__"):  # synthetic layout anchors — never shown
            continue
        raw = str(n.id)
        canon = _endpoint_id(raw) if n.role is NodeRole.NETWORK else _canon(raw, midx)
        idmap[raw] = canon
        prov = [p if isinstance(p, dict) else dict(p) for p in (n.provenance or [])]
        nodes.setdefault(
            canon,
            {
                "id": canon,
                "label": n.label or raw.rsplit("/", 1)[-1],
                "kind": str(n.role),
                "source_kind": _node_source_kind(prov, n.detail),
                "graph": "run",
                "weight": float(getattr(n, "rank", 0.0) or 0.0),
                "important": bool(getattr(n, "important", False)),
                "detail": {
                    "digest": getattr(n, "digest", "")[:12],
                    "confidence_tier": getattr(n, "confidence_tier", 3),
                    "incomplete": getattr(n, "incomplete", ""),
                },
            },
        )
    for e in graph.edges:
        s = idmap.get(e.src, _canon(str(e.src), midx))
        t = idmap.get(e.dst, _canon(str(e.dst), midx))
        edges.append(
            {
                "src": s,
                "dst": t,
                "label": str(e.relation),
                "mechanism": str(e.relation),
                "trigger": "",
                "kind": "structural",
                "tier": getattr(e, "confidence_tier", 3),
                "detail": {"evidence": getattr(e, "evidence", "")},
            }
        )


def _behavior_part(
    report: Any,
    midx: MemberIndex,
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    idmap: dict[str, str],
) -> None:
    """BehaviorMap — file nodes (``file:…``) canonicalised (fixes the hypercard basename side-output);
    behaviour/runtime/capability nodes keep their own kind-prefixed namespaces."""
    bmap = getattr(report, "behavior_map", None)
    if bmap is None:
        return

    def canon(raw: str) -> str:
        s = str(raw)
        if s.startswith("file:"):
            return _canon(s, midx)
        if s.startswith("endpoint:"):
            return _endpoint_id(s)
        return s

    for n in bmap.nodes:
        raw = str(n.id)
        cid = canon(raw)
        idmap[raw] = cid
        prov = [
            p.model_dump() if hasattr(p, "model_dump") else dict(p) for p in (n.provenance or [])
        ]
        nodes.setdefault(
            cid,
            {
                "id": cid,
                "label": n.label or raw.rsplit(":", 1)[-1],
                "kind": str(n.kind),
                "source_kind": _node_source_kind(prov, n.detail),
                "graph": "behavior",
                "weight": 0.0,
                "important": False,
                "detail": {
                    "summary": getattr(n, "summary", ""),
                    "layer": str(getattr(n, "layer", "") or ""),
                    "confidence": str(getattr(n, "confidence", "")),
                },
            },
        )
    for e in bmap.edges:
        edges.append(
            {
                "src": canon(str(e.src)),
                "dst": canon(str(e.dst)),
                "label": str(e.relation),
                "mechanism": str(e.relation),
                "trigger": "",
                "kind": "behavior",
                "tier": 2,
                "detail": {
                    "summary": getattr(e, "summary", ""),
                    "evidence": getattr(e, "evidence", ""),
                },
            }
        )


def _causal_part(
    report: Any,
    midx: MemberIndex,
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    idmap: dict[str, str],
) -> None:
    """Invocation-causality findings (``detail['via']=='seam-causal'``) — the invoker/seam FILE ids now
    resolve through the SAME MemberIndex (was ``file:{basename}``, which bypassed it and fragmented the
    graph). Endpoints (``detail['host']``) canonicalise to ``endpoint:{host}`` via :func:`_endpoint_id`
    so a seam host merges with the run-graph's own endpoint node for the same server."""
    findings = getattr(report, "findings", None) or []
    for f in findings:
        d = getattr(f, "detail", None)
        if not isinstance(d, dict) or d.get("via") != "seam-causal":
            continue
        raw_member = str(getattr(f, "target_path", "") or d.get("invoker_site") or "?")
        host = d.get("host")
        raw_seam = str(d.get("seam") or "")
        src_id = _canon(raw_member, midx)
        # Destination kind: an external host, else a same-server DYNAMIC call (a relative CGI / query
        # URL / meta-refresh that names no bundle member), else an ordinary file seam.
        dyn = None
        if host:
            dst_id, dst_label, dst_kind = _endpoint_id(str(host)), str(host), "endpoint"
        else:
            if not raw_seam:
                continue
            dyn = None if midx.resolve(raw_seam) is not None else _dynamic_seam(raw_seam)
            if dyn is not None:
                dst_id, dst_label, dst_kind = f"endpoint:{dyn.lower()}", dyn, "endpoint"
            else:
                dst_id, dst_label, dst_kind = (
                    _canon(raw_seam, midx),
                    _causal_basename(raw_seam),
                    "seam-file",
                )
        if not dst_id or dst_id == src_id:
            continue  # a self-loop carries no connectivity
        nodes.setdefault(
            src_id,
            {
                "id": src_id,
                "label": _causal_basename(raw_member),
                "kind": "invoker-file",
                "source_kind": SOURCE_ORIGINAL,
                "graph": "causal",
                "weight": 0.0,
                "important": False,
                "detail": {},
            },
        )
        nodes.setdefault(
            dst_id,
            {
                "id": dst_id,
                "label": dst_label,
                "kind": dst_kind,
                "source_kind": SOURCE_ORIGINAL,
                "graph": "causal",
                "weight": 0.0,
                "important": False,
                "detail": {},
            },
        )
        edges.append(
            {
                "src": src_id,
                "dst": dst_id,
                "label": f"{d.get('trigger') or 'load'} · {d.get('mechanism') or ''}".strip(" ·"),
                "mechanism": str(d.get("mechanism") or ""),
                "trigger": str(d.get("trigger") or "load"),
                "kind": "causal",
                "tier": 2,
                "detail": {"seam": raw_seam, "invoker_site": str(d.get("invoker_site") or "")},
            }
        )


def _copies_part(report: Any, midx: MemberIndex, edges: list[dict[str, Any]]) -> None:
    """Byte-identical copies deep-read ONCE (``content_copies``): an ``identical-to`` edge from each
    copy to the read member. A copy in the read's own directory resolves every relative seam the
    same way, so the causal pass keeps no findings of its own for it — this alias is how the graph
    reaches the read's causal edges from the copy, at one edge per copy instead of re-stating them."""
    for cc in getattr(report, "content_copies", None) or []:
        dst = _canon(cc.read_as, midx)
        for copy in cc.copies[1:]:
            edges.append(
                {
                    "src": _canon(copy, midx),
                    "dst": dst,
                    "label": "identical-to",
                    "mechanism": "identical-to",
                    "trigger": "",
                    "kind": "structural",
                    "tier": 3,
                    "detail": {"sha256": cc.sha256},
                }
            )


def unified_graph(report: Any) -> dict[str, Any]:
    """Merge the report's three graphs into ONE node-id-consistent ``{nodes, edges}`` — every file, in
    whichever graph it appears, is a single ``file:{MemberId}`` node. Degrades gracefully: an empty /
    graph-less report yields empty lists, never raises."""
    midx = _member_index(report)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    idmap: dict[str, str] = {}
    _run_graph_part(report, midx, nodes, edges, idmap)
    _behavior_part(report, midx, nodes, edges, idmap)
    _causal_part(report, midx, nodes, edges, idmap)
    _copies_part(report, midx, edges)
    node_ids = set(nodes)
    edges = [
        e for e in edges if e["src"] in node_ids and e["dst"] in node_ids and e["src"] != e["dst"]
    ]
    return {"nodes": list(nodes.values()), "edges": edges}


__all__ = ["MemberIndex", "unified_graph"]
