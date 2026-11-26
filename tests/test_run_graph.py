"""Tests for the structural loop: RunGraph builder + graph->manifest synthesis (STRUCTURAL_LOOP.md).

Synthetic-tree tests (no network, no LLM, no external binaries) for the deterministic core:
  * the builder links an exe that READS a config (exe -> params.txt) + surfaces a URL/IP as a
    NETWORK node + connects edge (the native-GL-exe shape, in miniature);
  * the synthesis projection populates the previously-empty manifest layers.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph import (
    build_run_graph,
    deep_read_targets,
    is_cruft_member,
    project,
    rank_nodes,
)
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph


def test_add_reads_edges_token_decomposition_matches_boundary_semantics() -> None:
    """The reads pass scans each blob ONCE into filename tokens and looks them up in a pre-built
    basename index (O(members x text), not the old O(members^2 x text) per-member re.search that
    stalled a Java work's 2154-member bundle). This pins the boundary semantics the token
    decomposition must reproduce exactly."""
    from autopsy.domain.graph import _add_reads_edges, _build_reads_basename_index

    members = [
        "app/play.exe",
        "app/params208.txt",
        "app/config.txt",
        "movie/front.dir",  # scene doc -> NAVIGATES, not READS
        "app/other.dat",
        "app/play.exe.bak",  # shares basename prefix but its own basename differs
    ]
    index = _build_reads_basename_index(members)
    g = RunGraph()
    for m in members:
        g.upsert(m, NodeRole.ASSET)

    blob = (
        "loads params208.txt at boot; reads config.txt.bak for overrides; "
        "boot movie is front.dir. xparams208.txt is unrelated. play.exe self-ref ignored."
    )
    _add_reads_edges(g, "app/play.exe", blob, index)
    reads = {e.dst for e in g.edges if e.relation is EdgeRelation.READS}
    navs = {e.dst for e in g.edges if e.relation is EdgeRelation.NAVIGATES}

    assert "app/params208.txt" in reads  # plain whole-token filename reference
    assert "app/config.txt" in reads  # dot-prefix: 'config.txt' inside token 'config.txt.bak'
    assert "movie/front.dir" in navs  # scene doc routed to NAVIGATES
    assert "app/other.dat" not in reads  # never mentioned
    assert "app/play.exe.bak" not in reads  # its basename ('play.exe.bak') never appears as a token
    # the source's own basename ('play.exe') is skipped, not self-linked
    assert "app/play.exe" not in reads and "app/play.exe" not in navs
    # exactly one edge per resolved target (dedup across repeated mentions)
    assert len([e for e in g.edges if e.dst == "app/params208.txt"]) == 1


def test_is_cruft_member_filters_os_junk_and_own_outputs_but_keeps_real_members() -> None:
    """Cruft/own-output are dropped from the member scan; a bundle's real files (incl. its OWN
    manifest.json) are kept — the fix for the report.html/:Zone.Identifier graph contamination."""
    # OS/FS cruft + NTFS ADS + our analysis/ outputs → cruft
    assert is_cruft_member("app/.DS_Store")
    assert is_cruft_member("__MACOSX/._thing")
    assert is_cruft_member("menubar.dir.new:Zone.Identifier")
    assert is_cruft_member("analysis/report.html")
    assert is_cruft_member("analysis/manifest.json")
    # real artwork members — kept (including a bundle's OWN manifest.json / report.html)
    assert not is_cruft_member("Chrome/manifest.json")  # web-extension manifest is real
    assert not is_cruft_member("front.dir")
    assert not is_cruft_member("windir-work.exe")
    assert not is_cruft_member("assets/report.html")  # a bundle's own page, not our output


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _synthetic_tree(tmp_path: Path) -> Path:
    """A workspace mirroring the unpack tool's output: a ``*.unpacked/`` tree with an exe that
    references a config file whose text holds an endpoint."""
    unpacked = tmp_path / "a.zip.unpacked"
    app = unpacked / "app"
    app.mkdir(parents=True)
    # An "exe": its printable strings name the sibling config file (a reads edge).
    (app / "play.exe").write_bytes(b"MZ\x90\x00 some code params208.txt loader\x00more")
    # The config: full text holds the endpoint (a connects edge target).
    (app / "params208.txt").write_text("http://192.168.122.1/?query=\n0\n19.0\n")
    return tmp_path


def test_builder_stamps_content_digest_identical_and_different(tmp_path: Path) -> None:
    """Every member node carries a sha256 of its bytes: byte-identical copies share a digest,
    same-name-but-different-bytes files do not (the input to the report graph's dedup)."""
    unpacked = tmp_path / "a.zip.unpacked"
    (unpacked / "dirA").mkdir(parents=True)
    (unpacked / "dirB").mkdir(parents=True)
    (unpacked / "dirC").mkdir(parents=True)
    # dirA/patch.txt and dirB/patch.txt are byte-identical copies; dirC/patch.txt differs.
    (unpacked / "dirA" / "patch.txt").write_text("same bytes")
    (unpacked / "dirB" / "patch.txt").write_text("same bytes")
    (unpacked / "dirC" / "patch.txt").write_text("DIFFERENT bytes")
    graph = build_run_graph(_kb(), tmp_path)

    a = graph.get("dirA/patch.txt")
    b = graph.get("dirB/patch.txt")
    c = graph.get("dirC/patch.txt")
    assert a is not None and b is not None and c is not None
    assert a.digest and len(a.digest) == 64  # sha256 hex
    assert a.digest == b.digest  # identical copies -> same digest (fold)
    assert a.digest != c.digest  # different bytes -> different digest (keep as versions)


def test_builder_links_exe_reads_config_and_surfaces_endpoint(tmp_path: Path) -> None:
    """exe -> params208.txt (reads) + params208.txt -> 192.168.122.1 (connects/network node)."""
    ws = _synthetic_tree(tmp_path)
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="app/play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    graph = build_run_graph(kb, ws)

    # The entry node exists and is the front door.
    entry = graph.get("app/play.exe")
    assert entry is not None and entry.role is NodeRole.ENTRY

    # READS edge: the exe references the config filename in its strings.
    reads = [e for e in graph.edges if e.relation is EdgeRelation.READS]
    assert any(e.src == "app/play.exe" and e.dst == "app/params208.txt" for e in reads), reads

    # NETWORK node + CONNECTS edge: the config's endpoint surfaces as a network node.
    net = graph.network_nodes()
    assert any("192.168.122.1" in n.id for n in net), [n.id for n in net]
    connects = [e for e in graph.edges if e.relation is EdgeRelation.CONNECTS]
    assert any("192.168.122.1" in e.dst for e in connects), connects

    # The referenced config + the endpoint are ranked important (must-read).
    cfg = graph.get("app/params208.txt")
    assert cfg is not None and cfg.important


def _web_workspace(tmp_path: Path) -> Path:
    """A net.art frameset tree: index.html frames two pages (in a subdir) + a script + a stylesheet,
    links an about page and an external site, and frames one MISSING page (a broken local ref)."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    (site / "parts").mkdir(parents=True)
    (site / "js").mkdir()
    (site / "index.html").write_text(
        "<!DOCTYPE html><html><head>"
        "<link rel='stylesheet' href='style.css'>"
        "<script src='js/art.js'></script></head>"
        "<frameset cols='33%,33%,33%'>"
        "<frame src='parts/left.html'>"
        "<frame src='parts/right.html'>"
        "<frame src='gone.html'>"  # MISSING — not in the bundle
        "</frameset>"
        "<a href='about.html'>about</a>"
        "<a href='http://example.org/'>external</a>"  # external — a network node, not a page edge
        "</html>"
    )
    (site / "parts" / "left.html").write_text("<html>left</html>")
    (site / "parts" / "right.html").write_text("<html>right</html>")
    (site / "about.html").write_text("<html>about</html>")
    (site / "style.css").write_text("body{}")
    (site / "js" / "art.js").write_text("// art")
    return tmp_path


def test_page_graph_from_frameset_tree(tmp_path: Path) -> None:
    """The deterministic intra-bundle PAGE GRAPH: <frame>/<script>/<link> → INCLUDES, <a href> →
    LINKS, path-resolved against the referrer's dir; framed HTML become PAGE nodes; a missing local
    ref is flagged; external URLs stay out of the page graph. Grounds the cartographer's skeleton."""
    ws = _web_workspace(tmp_path)
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="site/index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="index"
    )
    graph = build_run_graph(kb, ws)
    idx = "site/index.html"

    inc = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.INCLUDES}
    links = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.LINKS}
    # frames + script + stylesheet COMPOSE the page (INCLUDES), path-resolved into the subdir.
    assert (idx, "site/parts/left.html") in inc
    assert (idx, "site/parts/right.html") in inc
    assert (idx, "site/js/art.js") in inc
    assert (idx, "site/style.css") in inc
    # the <a href> to a sibling page is NAVIGATION (LINKS), not composition.
    assert (idx, "site/about.html") in links
    # framed / linked HTML targets become PAGE nodes.
    for p in ("site/parts/left.html", "site/parts/right.html", "site/about.html"):
        n = graph.get(p)
        assert n is not None and n.role is NodeRole.PAGE, p
    # the missing <frame src="gone.html"> is FLAGGED on the referrer, never silently dropped.
    idxn = graph.get(idx)
    assert idxn is not None
    assert "gone.html" in (idxn.detail.get("missing_local_refs") or [])
    assert idxn.incomplete
    # page edges are DECLARED facts (tier 1), not tier-3 basename guesses.
    page_edges = [
        e for e in graph.edges if e.relation in (EdgeRelation.INCLUDES, EdgeRelation.LINKS)
    ]
    assert page_edges and all(e.confidence_tier == 1 for e in page_edges)
    # the EXTERNAL <a href> is NOT a page edge (it surfaces as a network node instead).
    assert not any(d.startswith("http") for _, d in inc | links)
    assert any("example.org" in n.id for n in graph.network_nodes())


def test_reachability_flags_orphans_from_entry(tmp_path: Path) -> None:
    """Broder-bow-tie reachability (cartographer §B): the entry's LAUNCH CLOSURE is marked reachable;
    a file member the closure never reaches is flagged ORPHAN; an external endpoint is an EXIT, never
    an orphan. The deterministic 'what's in the bundle but nothing opens' signal."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    site.mkdir(parents=True)
    (site / "index.html").write_text(
        "<html><head><script src='app.js'></script></head>"
        "<frameset><frame src='view.html'></frameset></html>"
    )
    (site / "view.html").write_text("<html>view</html>")
    (site / "app.js").write_text("var x = 1; // reaches http://tracker.example/ping")
    (site / "leftover.html").write_text("<html>an old backup nothing references</html>")  # ORPHAN
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="site/index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="index"
    )
    graph = build_run_graph(kb, tmp_path)

    def node(p: str):
        n = graph.get(p)
        assert n is not None, p
        return n

    # launch closure: index -> app.js (script), index -> view.html (frame) -> reachable, not orphan.
    for p in ("site/index.html", "site/view.html", "site/app.js"):
        n = node(p)
        assert n.detail.get("reachable_from_entry") is True, p
        assert not n.detail.get("orphan"), p
    # the unreferenced backup page: entry-unreachable -> orphan.
    orphan = node("site/leftover.html")
    assert orphan.detail.get("reachable_from_entry") is False
    assert orphan.detail.get("orphan") is True
    # the external endpoint mined from app.js is an EXIT (network node), never an orphan.
    net = graph.network_nodes()
    assert net and all(not n.detail.get("orphan") for n in net)


def test_file_reference_findings_become_reads_edges(tmp_path: Path) -> None:
    """The deep-readers' file-reference findings (Director cast, Java classpath, Ghidra strings) fold
    into tier-1 reads edges — decompiled references the raw byte-scan cannot see (analysis/ is out of
    the member scan). The referenced member then enters the launch closure (not an orphan)."""
    unpacked = tmp_path / "a.zip.unpacked"
    movie = unpacked / "movie"
    movie.mkdir(parents=True)
    (movie / "start.dir").write_bytes(b"RIFX\x00\x00\x00\x00 director movie, no plaintext ref")
    (movie / "extra.cst").write_bytes(b"external cast bytes")  # referenced only via decompilation
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="movie/start.dir", kind="director", authority=Authority.DETERMINISTIC, evidence="RIFX"
    )
    kb.findings.append(
        Finding(
            kind="file-reference",
            layer=Layer.GUEST,
            summary="start.dir references extra.cst",
            detail={"from": "movie/start.dir", "references": ["extra.cst"], "via": "lingo"},
            evidence="MCsL external cast",
            source_tool="director",
        )
    )
    graph = build_run_graph(kb, tmp_path)
    reads = [e for e in graph.edges if e.relation is EdgeRelation.READS]
    edge = next(
        (e for e in reads if e.src == "movie/start.dir" and e.dst == "movie/extra.cst"), None
    )
    assert edge is not None, reads
    assert edge.confidence_tier == 1  # a declared decompiled reference, not a heuristic byte-match
    # the folded edge pulls the external cast into the launch closure — it is NOT an orphan.
    cst = graph.get("movie/extra.cst")
    assert cst is not None
    assert cst.detail.get("reachable_from_entry") is True
    assert not cst.detail.get("orphan")


def test_file_reference_to_a_scene_movie_folds_into_navigates(tmp_path: Path) -> None:
    """A folded file-reference routes by target kind: a reference to ANOTHER scene/movie document
    (a Director .dxr, a Flash .swf) is a NAVIGATES control transfer; a leaf cast/asset stays READS.
    Both still enter the launch closure via reachability (which walks navigates like any forward edge)."""
    unpacked = tmp_path / "a.zip.unpacked"
    movie = unpacked / "movie"
    movie.mkdir(parents=True)
    (movie / "start.dir").write_bytes(b"RIFX director boot movie")
    (movie / "level2.dxr").write_bytes(b"RIFX protected sub-movie")  # a scene → NAVIGATES
    (movie / "art.cst").write_bytes(b"cast bytes")  # a leaf asset → READS
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="movie/start.dir", kind="director", authority=Authority.DETERMINISTIC, evidence="RIFX"
    )
    kb.findings.append(
        Finding(
            kind="file-reference",
            layer=Layer.GUEST,
            summary="start.dir go to movie level2.dxr + reads art.cst",
            detail={
                "from": "movie/start.dir",
                "references": ["level2.dxr", "art.cst"],
                "via": "lingo",
            },
            evidence="ProjectorRays Lingo",
            source_tool="director",
        )
    )
    graph = build_run_graph(kb, tmp_path)
    nav = next(
        (
            e
            for e in graph.edges
            if e.relation is EdgeRelation.NAVIGATES and e.dst == "movie/level2.dxr"
        ),
        None,
    )
    assert nav is not None and nav.src == "movie/start.dir", [e.relation for e in graph.edges]
    # the cast is a leaf asset → READS, not NAVIGATES
    assert any(e.relation is EdgeRelation.READS and e.dst == "movie/art.cst" for e in graph.edges)
    # the navigated-to movie enters the launch closure (reachability walks NAVIGATES forward)
    assert graph.get("movie/level2.dxr").detail.get("reachable_from_entry") is True


def test_remark_reachability_deorphans_after_an_overlay_edge() -> None:
    """After the analyst overlay adds a connecting edge, remark_reachability must recompute so a member
    the overlay now reaches is no longer flagged orphan (the Java-QuickTime cartographer-merge bug)."""
    from autopsy.domain.graph import remark_reachability
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    g = RunGraph()
    g.upsert("entry.jar", NodeRole.ENTRY)
    g.upsert("sample.mov", NodeRole.ASSET)
    g.link("entry.jar", "__work__", EdgeRelation.ENTRY_OF)
    remark_reachability(g)
    assert g.get("sample.mov").detail.get("orphan") is True  # unreferenced → orphan
    # the analyst traces entry.jar -reads-> sample.mov; re-marking clears the stale orphan flag
    g.link("entry.jar", "sample.mov", EdgeRelation.READS, evidence="analyst-traced")
    remark_reachability(g)
    assert not g.get("sample.mov").detail.get("orphan")
    assert g.get("sample.mov").detail.get("reachable_from_entry") is True


def test_remark_reachability_classifies_overlay_added_endpoints() -> None:
    """The analyst overlay adds network nodes (endpoints traced from members) with no endpoint_class.
    remark_reachability must classify them by referrer — else the report lists scraped-content URLs
    (ad tags / image refs in cached scraped pages) as dependencies. A URL referred to ONLY from a
    cached data file (.html) is data-scraped; one referred to from a SOURCE member (.php) is
    code-declared. Regression: 77/92 endpoints were left 'unclassified' on a PHP+Flash news work's run."""
    from autopsy.domain.graph import remark_reachability
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    g = RunGraph()
    # classification keys off the REFERRER's extension (.php=source, .html=data), not its node role.
    g.upsert("bundle/backend/xml.php", NodeRole.DATA)
    g.upsert("bundle/backend/cache/n-tv.de/843791.html", NodeRole.PAGE)  # cached scraped page
    g.upsert("http://www.loogie.net", NodeRole.NETWORK)  # a real dep — declared in source
    g.upsert("http://ad.doubleclick.net/clk", NodeRole.NETWORK)  # ad tag inside a cached page
    # overlay edges: source .php -> loogie ; cached .html -> doubleclick
    g.link("bundle/backend/xml.php", "http://www.loogie.net", EdgeRelation.CONNECTS)
    g.link(
        "bundle/backend/cache/n-tv.de/843791.html",
        "http://ad.doubleclick.net/clk",
        EdgeRelation.CONNECTS,
    )
    remark_reachability(g)
    assert g.get("http://www.loogie.net").detail.get("endpoint_class") == "code-declared"
    assert g.get("http://ad.doubleclick.net/clk").detail.get("endpoint_class") == "data-scraped"
    # no network node is left unclassified
    assert all(n.detail.get("endpoint_class") for n in g.nodes if n.role is NodeRole.NETWORK)


def test_bytescan_crossref_to_a_scene_movie_is_navigates(tmp_path: Path) -> None:
    """The byte-scan cross-reference path (no decompile) also routes by target kind: a Director
    projector whose strings name its boot movie ``front.dir`` gets a NAVIGATES edge, while a named
    data file stays READS. This is the second ref source — a Director boot chain is typed even when
    ProjectorRays never ran (the decompiler-blind-test gap)."""
    unpacked = tmp_path / "a.zip.unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "play.exe").write_bytes(b"MZ projector loads front.dir then reads config.dat here")
    (unpacked / "front.dir").write_bytes(b"RIFX boot movie")  # a scene → NAVIGATES
    (unpacked / "config.dat").write_bytes(b"settings")  # a data file → READS
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="play.exe",
        kind="director",
        authority=Authority.DETERMINISTIC,
        evidence="RIFX projector",
    )
    graph = build_run_graph(kb, tmp_path)
    assert any(
        e.relation is EdgeRelation.NAVIGATES and e.src == "play.exe" and e.dst == "front.dir"
        for e in graph.edges
    ), [(e.src, e.relation.value, e.dst) for e in graph.edges]
    assert any(e.relation is EdgeRelation.READS and e.dst == "config.dat" for e in graph.edges)


def test_dotnet_assemblyref_folds_into_imports_with_bcl_resolved(tmp_path: Path) -> None:
    """A .NET AssemblyRef dependency finding (format=managed-pe) folds into imports edges; BCL/GAC
    assemblies (mscorlib/System.*) resolve as runtime-provided (system), while a non-bundled artwork
    assembly stays UNRESOLVED so the dependency graph is correctly OPEN."""
    unpacked = tmp_path / "a.zip.unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "game.exe").write_bytes(b"MZ managed image")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="game.exe", kind="dotnet", authority=Authority.DETERMINISTIC, evidence="CLR"
    )
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="game.exe AssemblyRef",
            detail={
                "from": "game.exe",
                "needs": ["mscorlib", "System.Windows.Forms", "MyGame.Core"],
                "format": "managed-pe",
                "via": "assemblyref",
            },
            evidence="CLR #~ AssemblyRef table",
            source_tool="dotnet",
        )
    )
    graph = build_run_graph(kb, tmp_path)
    imports = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.IMPORTS}
    assert ("game.exe", "mscorlib") in imports
    assert ("game.exe", "System.Windows.Forms") in imports
    assert ("game.exe", "MyGame.Core") in imports
    # BCL resolves as runtime-provided; the artwork's own assembly is unresolved → an OPEN dependency.
    assert graph.get("mscorlib").detail.get("resolution") == "system"
    assert graph.get("System.Windows.Forms").detail.get("resolution") == "system"
    assert graph.get("MyGame.Core").detail.get("resolution") == "unresolved"


def test_vrml_scene_graph_inline_anchor_texture(tmp_path: Path) -> None:
    """VRML scene graph via the shared engine: Inline/ImageTexture -> INCLUDES, Anchor -> LINKS,
    path-resolved; scene (.wrl) targets become PAGE; an MFString's local url links while its external
    fallback is left to the network pass; a missing Inline'd scene is flagged."""
    unpacked = tmp_path / "a.zip.unpacked"
    scene = unpacked / "scene"
    (scene / "parts").mkdir(parents=True)
    (scene / "tex").mkdir()
    (scene / "world.wrl").write_text(
        "#VRML V2.0 utf8\n"
        "Group { children [\n"
        '  Inline { url "parts/room.wrl" }\n'
        '  Anchor { url "next.wrl" }\n'
        '  Shape { appearance Appearance { texture ImageTexture { url "tex/wall.jpg" } } }\n'
        '  Inline { url ["remote.wrl" "http://x.example/fallback.wrl"] }\n'
        '  Anchor { url "http://x.example/site" }\n'
        "] }\n"
    )
    (scene / "parts" / "room.wrl").write_text("#VRML V2.0 utf8\nGroup {}\n")
    (scene / "next.wrl").write_text("#VRML V2.0 utf8\nGroup {}\n")
    (scene / "tex" / "wall.jpg").write_bytes(b"\xff\xd8\xff\xe0 jpeg")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="scene/world.wrl", kind="vrml", authority=Authority.DETERMINISTIC, evidence="#VRML"
    )
    graph = build_run_graph(kb, tmp_path)
    inc = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.INCLUDES}
    links = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.LINKS}
    assert ("scene/world.wrl", "scene/parts/room.wrl") in inc  # Inline -> sub-scene
    assert ("scene/world.wrl", "scene/tex/wall.jpg") in inc  # texture asset
    assert ("scene/world.wrl", "scene/next.wrl") in links  # Anchor -> navigation
    assert graph.get("scene/world.wrl").role is NodeRole.ENTRY  # the entry scene stays the entry
    assert graph.get("scene/parts/room.wrl").role is NodeRole.PAGE  # a sub-scene target promoted
    assert graph.get("scene/tex/wall.jpg").role is NodeRole.ASSET  # a texture is not a scene
    # the MFString's missing local url is flagged; its external fallback is a network node, not an edge.
    assert "remote.wrl" in (graph.get("scene/world.wrl").detail.get("missing_local_refs") or [])
    assert not any(d.startswith("http") for _, d in inc | links)
    assert any("x.example" in n.id for n in graph.network_nodes())


def test_vrml_wrz_gunzip_scene_graph(tmp_path: Path) -> None:
    """A gzip-compressed .wrz scene is gunzipped before parsing, so its Inline still links."""
    import gzip

    unpacked = tmp_path / "a.zip.unpacked"
    s = unpacked / "s"
    s.mkdir(parents=True)
    (s / "main.wrz").write_bytes(gzip.compress(b'#VRML V2.0 utf8\nInline { url "child.wrl" }\n'))
    (s / "child.wrl").write_text("#VRML V2.0 utf8\nGroup {}\n")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="s/main.wrz", kind="vrml", authority=Authority.DETERMINISTIC, evidence="wrz"
    )
    graph = build_run_graph(kb, tmp_path)
    inc = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.INCLUDES}
    assert ("s/main.wrz", "s/child.wrl") in inc


def test_entry_point_reconciles_to_member_id(tmp_path: Path) -> None:
    """The entry_point path can be rooted differently from the member ids (a bundle wrapping content
    in a top-level dir → entry='index.html' vs member='site/index.html'). build_run_graph must MATCH
    the entry to the real member so it carries its edges — else the entry node is a phantom and
    reachability roots at nothing. Regression: a Flash net-art work resolved index.html but still orphaned most
    members until the entry node was reconciled to the actual member."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    site.mkdir(parents=True)
    (site / "index.html").write_text("<html><body><a href='page.html'>go</a></body></html>")
    (site / "page.html").write_text("<html>page</html>")
    kb = _kb()
    # entry path is the BASENAME (as a differently-rooted resolver produces), NOT 'site/index.html'.
    kb.entry_point = EntryPoint(
        path="index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="index"
    )
    graph = build_run_graph(kb, tmp_path)
    assert graph.get("index.html") is None  # no phantom entry node
    entry = graph.get("site/index.html")
    assert entry is not None and entry.role is NodeRole.ENTRY  # the real member IS the entry
    page = graph.get("site/page.html")
    assert page is not None  # reachability flows from the reconciled entry through its LINKS edge
    assert page.detail.get("reachable_from_entry") is True
    assert not page.detail.get("orphan")


def test_form_action_flags_bundled_backend_as_actionable(tmp_path: Path) -> None:
    """A <form action=X> submitting to a BUNDLED backend script becomes a SUBMITS edge, and the target
    is flagged ACTIONABLE + source-bundled — the hook the inline analyst reads to characterize what the
    backend does. Regression for a Flash net-art work's <form action=gettext.pl>: the dead Perl backend (whose
    source the dead server handed back) was orphan; now it's connected and flagged for reasoning."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    site.mkdir(parents=True)
    (site / "index.html").write_text(
        "<html><body><form name='leForm' action='gettext.pl' method='post'>"
        "<input name='u'></form></body></html>"
    )
    (site / "gettext.pl").write_text("use LWP::Simple; print get $thisUrl;")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="site/index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="index"
    )
    graph = build_run_graph(kb, tmp_path)
    subs = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.SUBMITS}
    assert ("site/index.html", "site/gettext.pl") in subs
    backend = graph.get("site/gettext.pl")
    assert backend is not None
    assert backend.detail.get("actionable") == "form-submit"
    assert backend.detail.get("method") == "POST"
    assert backend.detail.get("source_in_bundle") is True
    assert backend.detail.get("backend_kind") == "pl"
    assert backend.detail.get("referrer") == "site/index.html"
    # the SUBMITS edge pulls the backend into the launch closure — no longer an orphan.
    assert backend.detail.get("reachable_from_entry") is True
    assert not backend.detail.get("orphan")


def test_external_endpoint_flagged_actionable_with_referrer(tmp_path: Path) -> None:
    """Type B (external-link): an endpoint the work reaches out to is flagged actionable with its
    referring member + the call-site line, so the inline analyst characterises WHAT the work does with
    it (input corpus vs credit link vs plugin download) — not just that a URL exists."""
    unpacked = tmp_path / "a.zip.unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "play.exe").write_bytes(
        b"MZ\x90\x00 code\nfetch http://feed.example.org/data.xml for the piece\n"
    )
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    graph = build_run_graph(kb, tmp_path)
    ep = next((n for n in graph.network_nodes() if "feed.example.org" in n.id), None)
    assert ep is not None
    assert ep.detail.get("actionable") == "external-link"
    assert ep.detail.get("referrer") == "play.exe"
    assert ep.detail.get("source_in_bundle") is False
    assert "feed.example.org" in str(ep.detail.get("call_site", ""))


def test_backend_call_in_js_flagged_actionable(tmp_path: Path) -> None:
    """Type C: a CODE net-op (location=, getNetText) whose literal arg resolves to a bundled backend
    script → actionable='backend-call' — generalizing the gettext.pl case from a form to code."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    site.mkdir(parents=True)
    (site / "index.html").write_text("<html><head><script src='app.js'></script></head></html>")
    (site / "app.js").write_text(
        "function go(){ location.href='fetch.cgi?u='+x; getNetText('data.pl'); }"
    )
    (site / "fetch.cgi").write_text("#!/bin/sh backend")
    (site / "data.pl").write_text("use LWP::Simple;")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="site/index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="i"
    )
    graph = build_run_graph(kb, tmp_path)
    for t in ("site/fetch.cgi", "site/data.pl"):
        n = graph.get(t)
        assert n is not None and n.detail.get("actionable") == "backend-call", t
        assert n.detail.get("referrer") == "site/app.js"
    assert graph.get("site/data.pl").detail.get("backend_kind") == "pl"


def test_plugin_invocation_flagged_actionable(tmp_path: Path) -> None:
    """Type E: a plugin content target — <param URL=X.pwc>, DoCmd('load pkg=X.pwc'), LoadMovie('X.swf')
    → actionable='plugin-invocation'. The JS->Pulse3D/Flash spine no static tag scan sees (Flash net-art case)."""
    unpacked = tmp_path / "a.zip.unpacked"
    site = unpacked / "site"
    site.mkdir(parents=True)
    (site / "world.html").write_text('<object><param name="URL" value="loader.pwc"></object>')
    (site / "parser.js").write_text(
        "DoCmd('load pkg=birds.pwc attach=yes'); soundsM.LoadMovie(22,'buffalo.swf');"
    )
    for f in ("loader.pwc", "birds.pwc", "buffalo.swf"):
        (site / f).write_bytes(b"opaque plugin data")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="site/world.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="w"
    )
    graph = build_run_graph(kb, tmp_path)
    for t in ("site/loader.pwc", "site/birds.pwc", "site/buffalo.swf"):
        n = graph.get(t)
        assert n is not None and n.detail.get("actionable") == "plugin-invocation", t
        assert n.detail.get("method") == "plugin-load"


def test_network_nodes_capped_keeps_most_referenced(tmp_path: Path) -> None:
    """web-java regression: a member mining hundreds of endpoints must not explode the graph — the
    NETWORK nodes are capped to the most-referenced ``network_budget``, the tail dropped."""
    unpacked = tmp_path / "a.zip.unpacked"
    unpacked.mkdir(parents=True)
    # One "shared" host referenced by two members (higher in-degree → must survive the cap), plus
    # 40 unique one-off endpoints.
    oneoffs = "\n".join(f"http://host{i:03d}.example/p" for i in range(40))
    (unpacked / "index.html").write_text(f"http://shared.example/api\n{oneoffs}\n")
    (unpacked / "page2.html").write_text("http://shared.example/api\n")
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="index.html", kind="web", authority=Authority.DETERMINISTIC, evidence="x"
    )
    graph = build_run_graph(kb, tmp_path, network_budget=10)
    net = graph.network_nodes()
    assert len(net) <= 10, [n.id for n in net]
    # The twice-referenced host is load-bearing → kept; and no dangling edges to dropped nodes.
    assert any("shared.example" in n.id for n in net), [n.id for n in net]
    ids = {n.id for n in graph.nodes}
    assert all(e.src in ids and e.dst in ids for e in graph.edges)


def test_network_budget_zero_is_uncapped(tmp_path: Path) -> None:
    unpacked = tmp_path / "a.zip.unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "index.html").write_text(
        "\n".join(f"http://host{i:03d}.example/p" for i in range(30)) + "\n"
    )
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="index.html", kind="web", authority=Authority.DETERMINISTIC, evidence="x"
    )
    graph = build_run_graph(kb, tmp_path, network_budget=0)
    assert len(graph.network_nodes()) == 30


def test_builder_imports_from_binary_parse_finding() -> None:
    """A ``dependency`` finding (binary_parse) -> dll/runtime nodes + imports edges."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="play.exe imports",
            detail={
                "from": "play.exe",
                "needs": ["KERNEL32.dll", "qtmlClient.dll"],
                "format": "pe",
            },
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    graph = build_run_graph(kb, None)
    imports = [e for e in graph.edges if e.relation is EdgeRelation.IMPORTS]
    assert {e.dst for e in imports} == {"KERNEL32.dll", "qtmlClient.dll"}
    # qtmlClient.dll is recognised as the QuickTime runtime.
    qt = graph.get("qtmlClient.dll")
    assert qt is not None and qt.role is NodeRole.RUNTIME
    assert qt.detail.get("runtime") == "QuickTime"


def test_synthesis_projection_populates_layers() -> None:
    """project() fills the previously-EMPTY manifest layers from the graph (the synthesis step)."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="deps",
            detail={"from": "play.exe", "needs": ["qtmlClient.dll", "GDI32.dll"], "format": "pe"},
            evidence="PE imports",
            source_tool="pefile",
        )
    )
    kb.findings.append(
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary="play.exe PE",
            detail={"from": "play.exe", "format": "pe", "machine": 0x14C, "is_dotnet": False},
            evidence="PE header",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    # Manually add a network node (no workspace scan in this unit test).
    kb.run_graph.upsert("http://dead.example/", NodeRole.NETWORK, detail={"status": "likely-dead"})

    # BEFORE: layers are empty.
    assert kb.layers.guest.dependency_graph == []
    assert kb.layers.network.endpoints == []
    assert kb.layers.host.base_os is None

    project(kb)

    # AFTER: populated from the graph. base_os is refined from the runtime evidence:
    # QuickTime (a Director/Flash/QuickTime-era runtime) -> the Win-XP-class base VM (DESIGN §6.3).
    assert kb.layers.host.base_os == "windows-xp"
    assert kb.layers.host.arch == "x86"
    assert "QuickTime" in kb.layers.guest.runtime
    assert any("qtmlClient.dll" in d.needs for d in kb.layers.guest.dependency_graph)
    assert any("dead.example" in e.url for e in kb.layers.network.endpoints)
    assert kb.verdict  # a concise synthesis was written
    assert kb.work_kind


def test_runtime_dispatch_findings_projected_into_guest_runtime() -> None:
    """FIX 1: format/extension runtimes (Director, Java, QuickTime) named by the runtime dispatch are
    folded into ``layers.guest.runtime`` even though they never link to a PE import."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="windir-work.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    for label in (
        "Macromedia Director / Shockwave (bundled projector)",
        "Java (JVM, executable JAR)",
        "Apple QuickTime (legacy codec: QDesign/Sorenson)",
    ):
        kb.findings.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=f"required runtime: {label}",
                detail={"runtime": label, "basis": "magic bytes", "status": "open"},
                evidence="runtime-dispatch",
                source_tool="runtime-dispatch (catalog)",
            )
        )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    rts = set(kb.layers.guest.runtime)
    assert "Director/Shockwave" in rts
    assert "Java" in rts
    assert "QuickTime" in rts


def test_media_info_codec_deps_excluded_from_dependency_graph() -> None:
    """FIX 2: a ``media_info`` ``dependency`` finding (codec list, no binary ``format``) must NOT
    become a dependency_graph edge — only PE/ELF linkage (a binary ``format``) does."""
    kb = _kb()
    # media_info shape: codecs as needs, no 'from', no binary 'format'.
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="required codec(s): qdm2",
            detail={"needs": ["qdm2"], "status": "open"},
            evidence="ffprobe reported codec(s)",
            source_tool="media_info (ffprobe)",
            target_path="noize/bass1.mov",
        )
    )
    # binary_parse shape: real PE imports.
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="imports",
            detail={"from": "play.exe", "needs": ["KERNEL32.dll"], "format": "pe"},
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    all_needs = {n for d in kb.layers.guest.dependency_graph for n in d.needs}
    assert "qdm2" not in all_needs  # codec content-type must not leak
    assert "KERNEL32.dll" in all_needs  # real PE import is kept


def test_unresolved_dependency_stays_open() -> None:
    """FIX 7: a dependency whose needed lib is NOT bundled, NOT a known runtime and NOT an OS system
    DLL stays ``open`` (keeps the graph incomplete); a resolvable one is ``closed``."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="mystery",
            # KERNEL32 = system (resolves); MYSTERYLIB.dll = unknown, not in bundle (unresolved).
            detail={
                "from": "play.exe",
                "needs": ["KERNEL32.dll", "MYSTERYLIB.dll"],
                "format": "pe",
            },
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    imports_deps = [d for d in kb.layers.guest.dependency_graph if "MYSTERYLIB.dll" in d.needs]
    assert imports_deps and imports_deps[0].status == "open"  # not vacuously closed


def test_resolved_dependency_is_closed() -> None:
    """FIX 7 counterpart: all-resolvable needs (system + known runtime) -> ``closed``."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="deps",
            detail={
                "from": "play.exe",
                "needs": ["KERNEL32.dll", "qtmlClient.dll"],
                "format": "pe",
            },
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, None)
    project(kb)
    deps = [d for d in kb.layers.guest.dependency_graph if d.from_ == "play.exe"]
    assert deps and all(d.status == "closed" for d in deps)


def test_rank_nodes_degrades_gracefully() -> None:
    """rank_nodes(None) is a no-op (model unavailable); deterministic ranking still stands."""
    graph = RunGraph()
    graph.upsert("a", NodeRole.CONFIG)
    graph.get("a").important = True  # deterministic ranking
    rank_nodes(graph, None)  # no model
    assert graph.get("a").important  # unchanged
    rank_nodes(graph, ["b_not_present"])  # unknown id is ignored, no crash
    graph.upsert("c", NodeRole.DATA)
    rank_nodes(graph, ["c"])
    assert graph.get("c").important


def test_deep_read_targets_excludes_already_read_and_synthetic() -> None:
    graph = RunGraph()
    graph.upsert("cfg.txt", NodeRole.CONFIG).important = True
    graph.upsert("done.txt", NodeRole.CONFIG)
    done = graph.get("done.txt")
    done.important = True
    done.deep_read = True
    graph.upsert("__work__", NodeRole.ARCHIVE).important = True
    targets = deep_read_targets(graph, top_n=8)
    assert "cfg.txt" in targets
    assert "done.txt" not in targets  # already deep-read
    assert "__work__" not in targets  # synthetic sentinel


def test_canon_runtime_classic_mac_not_mislabeled_hypercard() -> None:
    """A classic_mac work (label contains 'HyperCard' as a substring) must NOT canonicalize to
    'HyperCard' — that mislabels a PPC APPL application. A genuine .hc 'HyperCard stack' still does.
    """
    from autopsy.domain.graph import _canon_runtime

    assert _canon_runtime("Classic Mac OS (forks / HyperCard / carriers)") == "Classic Mac OS"
    assert _canon_runtime("HyperCard stack") == "HyperCard"


def test_work_kind_vocabulary_is_broadened() -> None:
    """The broadened work_kind taxonomy: extensions, flash, director, mac, hypercard, web, java map
    to their own kinds; a native binary splits on whether a runtime is bundled."""
    from autopsy.domain.graph import _work_kind_for

    assert _work_kind_for("browser-extension", []) == "browser-extension"
    assert _work_kind_for("flash-movie", []) == "flash-interactive"
    assert _work_kind_for("director-movie", ["Director"]) == "director-shockwave"
    assert _work_kind_for("classic-mac-app", []) == "classic-mac-application"
    assert _work_kind_for("hypercard-stack", []) == "hypercard-stack"
    assert _work_kind_for("web-page", []) == "web/interactive"
    assert _work_kind_for("web-applet-host", []) == "java-applet"
    assert _work_kind_for("jar", ["JRE"]) == "java-application"
    # native binary: self-contained vs runtime-dependent
    assert _work_kind_for("windows-gui", []) == "native-executable"
    assert _work_kind_for("windows-gui", ["QuickTime"]) == "runtime-dependent-application"
    assert _work_kind_for("elf-executable", []) == "native-executable"
    # unmapped kind → generic fallback, not a crash
    assert _work_kind_for("something-new", []) == "interactive-multimedia"


def test_pagerank_ranks_and_flows_to_referenced() -> None:
    """Aider-style PageRank sets GraphNode.rank; importance flows from the entry to what it
    references, and a node NOBODY references (orphan) ranks below a referenced lib."""
    from autopsy.domain.graph import _pagerank
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    g = RunGraph()
    g.upsert("entry.exe", NodeRole.ENTRY)
    e = g.get("entry.exe")
    assert e is not None
    e.important = True
    g.upsert("lib.dll", NodeRole.DLL)
    g.upsert("orphan.dat", NodeRole.DATA)
    g.link("entry.exe", "lib.dll", EdgeRelation.IMPORTS)
    _pagerank(g)
    ranks = {n.id: n.rank for n in g.nodes}
    assert all(v >= 0.0 for v in ranks.values())
    assert ranks["lib.dll"] > ranks["orphan.dat"]


def test_network_cap_keeps_one_representative_per_cluster() -> None:
    """A grid of many URLs on one pattern must not crowd every other endpoint out of the capped graph:
    each host+path-pattern cluster keeps its best-referenced member, stamped with the cluster size."""
    from autopsy.domain.graph.edges import _cap_network_nodes

    g = RunGraph()
    g.upsert("index.html", NodeRole.ENTRY)
    grid = [f"http://grid.example/c/{i}-{i}.html" for i in range(40)]
    others = ["http://a.example/x", "http://b.example/y", "http://c.example/z"]
    for url in grid + others:
        g.upsert(url, NodeRole.NETWORK, label=url)
        g.link("index.html", url, EdgeRelation.CONNECTS)
    g.link("other.html", grid[5], EdgeRelation.CONNECTS)  # grid[5] is the best-referenced member
    _cap_network_nodes(g, 5)
    kept = {n.id for n in g.network_nodes()}
    assert len(kept) == 5
    assert set(others) <= kept and grid[5] in kept
    rep = g.get(grid[5])
    assert rep is not None and rep.detail["cluster_size"] == 40
    assert rep.detail["cluster"] == "grid.example/c/{n}-{n}.html"


def test_lookup_indexes_follow_list_replacement_and_external_appends() -> None:
    """get/upsert/link use id and edge-key indexes (a linear scan per call made one graph build
    take ~12 min); they must stay right when a caller filters or appends to the lists directly."""
    from autopsy.domain.runtime_graph import EdgeRelation, GraphNode, NodeRole, RunGraph

    g = RunGraph()
    g.upsert("a", NodeRole.ENTRY)
    g.upsert("b", NodeRole.DATA)
    g.link("a", "b", EdgeRelation.READS)
    g.link("a", "b", EdgeRelation.READS)
    assert len(g.edges) == 1
    g.nodes = [n for n in g.nodes if n.id != "b"]  # a filter replaces the list
    g.edges = []
    assert g.get("b") is None and g.get("a") is not None
    g.link("a", "b", EdgeRelation.READS)
    assert len(g.edges) == 1
    g.nodes.append(GraphNode(id="c", role=NodeRole.DATA, label="c"))  # appended past upsert
    assert g.get("c") is not None
    assert g.upsert("c", NodeRole.BINARY).role is NodeRole.BINARY and len(g.nodes) == 2
