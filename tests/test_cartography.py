"""The shared cartography engine (domain/cartography.py) — the reusable resolve-and-link that every
track's structure extractor is a client of. These pin the engine CONTRACT the web/VRML/extension/
file-reference clients rely on: resolve relative refs, skip external, promote roles, flag missing."""

from __future__ import annotations

from autopsy.domain.cartography import RefEdge, normalize_local_ref, resolve_and_link
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph


def test_normalize_local_ref_resolves_relative_and_skips_external() -> None:
    src = "site/index.html"
    assert normalize_local_ref(src, "sub/view.html") == "site/sub/view.html"
    assert normalize_local_ref(src, "../top.html") == "top.html"
    assert normalize_local_ref(src, "/root.css") == "root.css"  # root-absolute → bundle-root
    assert normalize_local_ref(src, "a.html?v=2#frag") == "site/a.html"  # query/fragment stripped
    for external in (
        "http://x.example/e.gif",
        "//cdn/x.js",
        "#anchor",
        "mailto:a@b",
        "javascript:1",
    ):
        assert normalize_local_ref(src, external) is None


def test_resolve_and_link_links_resolved_skips_external_flags_missing() -> None:
    g = RunGraph()
    for m in ("site/index.html", "site/sub/view.html", "site/logo.gif"):
        g.upsert(m, NodeRole.DATA, label=m.rsplit("/", 1)[-1])
    index = MemberIndex(n.id for n in g.nodes)
    refs = [
        RefEdge(relation=EdgeRelation.INCLUDES, ref="sub/view.html", evidence="frame"),
        RefEdge(relation=EdgeRelation.INCLUDES, ref="logo.gif", evidence="img"),
        RefEdge(relation=EdgeRelation.INCLUDES, ref="http://x.example/e.gif", evidence="ext"),
        RefEdge(relation=EdgeRelation.INCLUDES, ref="gone.html", evidence="missing"),
    ]
    resolve_and_link(
        g,
        "site/index.html",
        refs,
        index,
        src_role=NodeRole.PAGE,
        target_role=lambda t: NodeRole.PAGE if t.endswith(".html") else None,
    )
    assert g.get("site/index.html").role is NodeRole.PAGE  # src promoted unconditionally
    inc = {(e.src, e.dst) for e in g.edges if e.relation is EdgeRelation.INCLUDES}
    assert ("site/index.html", "site/sub/view.html") in inc  # relative ref resolved
    assert ("site/index.html", "site/logo.gif") in inc
    assert not any(d.startswith("http") for _, d in inc)  # external skipped — network pass owns it
    view = g.get("site/sub/view.html")
    assert view.role is NodeRole.PAGE and view.important  # HTML target promoted + marked important
    assert g.get("site/logo.gif").role is NodeRole.DATA  # non-HTML target keeps its role
    # the unresolved LOCAL ref is flagged on the referrer; the edge is tier-1 (declared).
    assert "gone.html" in (g.get("site/index.html").detail.get("missing_local_refs") or [])
    edge = next(e for e in g.edges if e.dst == "site/sub/view.html")
    assert edge.confidence_tier == 1


def test_resolve_and_link_basename_fallback_and_no_flag_missing() -> None:
    """The file-reference client shape: bare decompiled names resolve via the basename fallback, and an
    unresolved name is NOT flagged missing (that noise is left to the LLM)."""
    g = RunGraph()
    g.upsert("movie/start.dir", NodeRole.ASSET, label="start.dir")
    g.upsert("cast/extra.cst", NodeRole.ASSET, label="extra.cst")
    index = MemberIndex(n.id for n in g.nodes)
    refs = [
        RefEdge(relation=EdgeRelation.READS, ref="extra.cst", evidence="cast"),  # bare → basename
        RefEdge(relation=EdgeRelation.READS, ref="ghost.dat", evidence="miss"),  # unresolved
    ]
    resolve_and_link(g, "movie/start.dir", refs, index, basename_fallback=True, flag_missing=False)
    reads = {(e.src, e.dst) for e in g.edges if e.relation is EdgeRelation.READS}
    assert (
        "movie/start.dir",
        "cast/extra.cst",
    ) in reads  # bare name resolved via basename fallback
    assert g.get("cast/extra.cst").important
    assert not g.get("movie/start.dir").detail.get("missing_local_refs")  # flag_missing=False
