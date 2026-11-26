"""Does the WORK use the internet? ``network_use`` (none / mentions-only / fetches), the endpoint
sentinel guard, and the plain-language lines that read it. Synthetic fixtures only."""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.domain.graph import project
from autopsy.domain.model import (
    Finding,
    IntakeReport,
    Layer,
    NetworkEndpoint,
    OpaqueSubtreeRecord,
    SourceInfo,
)
from autopsy.domain.network_profile import build_network_profile, classify_network_use
from autopsy.domain.runbook import _dead_endpoint_hosts
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.summary import build_report_summary, network_line
from autopsy.domain.url_hygiene import is_endpoint_address, member_file_ref, own_site_url


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="n", source=SourceInfo(key="local", filename="disc.zip"))
    kb.findings.extend(findings)
    return kb


def _dead_link(url: str, *, origin: str = "", method: str = "", member: str = "") -> Finding:
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"{origin or 'unjudged'} endpoint: {url}",
        detail={"url": url, "origin": origin, "method": method, "member": member},
        evidence="test",
        source_tool="investigate/test",
    )


def _graph(*links: tuple[str, str]) -> RunGraph:
    """A run graph where each ``(member, url)`` pair is a member naming an address."""
    g = RunGraph()
    for member, url in links:
        g.upsert(member, NodeRole.ASSET, label=Path(member).name)
        g.upsert(url, NodeRole.NETWORK, label=url, detail={"status": "likely-dead"})
        g.link(member, url, EdgeRelation.CONNECTS, evidence="endpoint string")
    return g


@pytest.mark.parametrize("value", ["none", "None", "n/a", "N/A - static text", "-", "", "unknown"])
def test_no_endpoint_words_are_not_addresses(value: str) -> None:
    assert not is_endpoint_address(value)


@pytest.mark.parametrize(
    "value",
    [
        "http://www.example.org/a.html",
        "www.example.org",
        "example.org/path",
        "10.0.0.5:8080",
        "localhost",
        "http://%s/cgi",
        "host-a.example.net / host-b.example.net",
    ],
)
def test_real_addresses_are_addresses(value: str) -> None:
    assert is_endpoint_address(value)


def test_offline_work_with_dtd_and_none_has_no_network_use() -> None:
    """A plist DTD (commodity namespace) + the analyst's "none" — the work does not network, and the
    reader is told so instead of 'pulls data from the internet (www…, none)'."""
    dtd = "http://www.apple.com/DTDs/PropertyList-1.0.dtd"
    kb = _kb(_dead_link("none", origin="artwork"), _dead_link(dtd, origin="observed-unjudged"))
    kb.run_graph = _graph(("x.saver/Contents/Info.plist", dtd))
    project(kb)
    assert "none" not in [e.url for e in kb.layers.network.endpoints]
    assert kb.layers.network.network_use.verdict == "none"
    s = build_report_summary(kb)
    assert not any("internet" in b for b in s.behaviours)
    assert s.network_use == "none"
    assert s.network_line.startswith("Does not use the internet")
    assert "none" not in {d["url"] for d in build_network_profile(kb)["endpoints"]}
    assert "network" not in kb.verdict


def test_text_mention_is_mentions_only() -> None:
    """A documentation-example / credit URL in a text member is named, never fetched."""
    url = "http://www.studio-example.nl"
    kb = _kb(_dead_link(url, origin="placeholder", method="N/A - static text display"))
    kb.run_graph = _graph(("Files/CREDITS.DIR", url))
    project(kb)
    use = kb.layers.network.network_use
    assert (use.verdict, use.mentioned, use.fetched) == (
        "mentions-only",
        ["www.studio-example.nl"],
        [],
    )
    assert "Does not fetch anything" in network_line(kb)
    assert not any("internet" in b for b in build_report_summary(kb).behaviours)


def test_only_namespaces_and_commodity_means_none() -> None:
    kb = _kb(
        _dead_link("http://www.w3.org/1999/02/22-rdf-syntax-ns#"),
        _dead_link("http://ns.adobe.com/xap/1.0/"),
        _dead_link("swscan.apple.com"),
    )
    kb.run_graph = _graph(("Read Me.pdf", "http://ns.adobe.com/xap/1.0/"))
    project(kb)
    assert kb.layers.network.network_use.verdict == "none"
    assert network_line(kb).startswith("Does not use the internet")
    assert build_report_summary(kb).behaviours == []
    assert _dead_endpoint_hosts(kb) == {}


def test_bundled_player_urls_belong_to_the_player_not_the_work() -> None:
    """URLs found only inside a bundled player (its About strings, its binary) are attributed to
    that component; the work itself has no network use and gets no proxy step."""
    about = "disc/Player.app/Contents/Resources/About.strings"
    binary = "disc/Player.app/Contents/MacOS/Player"
    reg = "http://www.vendor-example.com/register.html"
    ident = Finding(
        kind="identification",
        layer=Layer.GUEST,
        summary="a stack work",
        detail={"bundled_runtime_excluded": "Player.app — bundled player runtime, not the work"},
        evidence="test",
        source_tool="investigate/test",
    )
    kb = _kb(ident, _dead_link(reg, origin="observed-unjudged", member=f"unpacked:{about}:8"))
    kb.run_graph = _graph((about, reg), (binary, reg), (binary, "framework-example.org"))
    kb.opaque_subtrees = [
        OpaqueSubtreeRecord(root="disc/Player.app/Contents/Frameworks/Lib.framework", kind="lib")
    ]
    project(kb)
    use = kb.layers.network.network_use
    assert use.verdict == "none"
    assert use.components == {"Player.app": ["www.vendor-example.com", "framework-example.org"]}
    assert _dead_endpoint_hosts(kb) == {}


def test_code_fetch_makes_fetches_and_only_fetched_hosts_get_a_proxy() -> None:
    url = "http://www.artist-example.org/map/1-2.html"
    fetch = Finding(
        kind="fetch-mechanism",
        layer=Layer.NETWORK,
        summary=f"on exitFrame: gotoNetPage(→ {url})",
        detail={"host": "www.artist-example.org"},
        evidence="decompiled Lingo",
        source_tool="codesem",
    )
    credit = "http://www.credit-example.net"
    kb = _kb(fetch, _dead_link(url, origin="artwork"), _dead_link(credit))
    kb.run_graph = _graph(("movie.dir", url), ("readme.txt", credit))
    project(kb)
    use = kb.layers.network.network_use
    assert use.verdict == "fetches"
    assert use.fetched == ["www.artist-example.org"]
    assert use.mentioned == ["www.credit-example.net"]
    assert any("fetch-mechanism" in e for e in use.evidence)
    assert list(_dead_endpoint_hosts(kb)) == ["www.artist-example.org"]
    s = build_report_summary(kb)
    assert "pulls data from the internet (www.artist-example.org)" in s.behaviours
    assert "www.credit-example.net" not in " ".join(s.behaviours)


def test_analyst_judged_artwork_request_counts_as_fetch_but_not_without_a_method() -> None:
    kb = _kb(
        _dead_link("http://api.work-example.org/q", origin="artwork", method="GET"),
        _dead_link("http://text.work-example.net", origin="artwork", method="N/A - shown as text"),
    )
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://api.work-example.org/q", origin="artwork"),
        NetworkEndpoint(url="http://text.work-example.net", origin="artwork"),
    ]
    use = classify_network_use(kb)
    assert use.fetched == ["api.work-example.org"]
    assert use.mentioned == ["text.work-example.net"]


def test_member_file_names_are_no_hosts_and_the_analyst_cannot_promote_a_text_mention() -> None:
    """``count.pl`` is a CGI of the copy (``.pl`` is also a ccTLD); a page's plain mention stays a
    mention whatever the analyst's endpoint record says."""
    script = "www.site-example.org/cgi/count.pl"
    member = Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary="text/x-perl",
        evidence="magic",
        source_tool="test",
        target_path=f"/state/jobs/j/work.zip.unpacked/{script}",
    )
    credit = "http://www.credit-example.org"
    sighting = _dead_link(credit, member="www.site-example.org/about.html")
    sighting.detail["reference"] = ""  # a text reader saw it, no load/link context
    kb = _kb(
        member,
        sighting,
        _dead_link("count.pl", origin="artwork", method="GET"),
        _dead_link("http://count.pl", origin="artwork", method="GET"),
        _dead_link(credit, origin="artwork", method="GET"),
    )
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://count.pl"),
        NetworkEndpoint(url=credit),
    ]
    use = classify_network_use(kb)
    assert use.fetched == []
    assert use.mentioned == ["www.credit-example.org"]
    assert not is_endpoint_address("cgi/count.pl", [script])
    assert is_endpoint_address("http://count.pl/x", [script])  # a path: a resource on a host
    real = _dead_link("http://count.pl/feed", origin="artwork", method="GET")
    assert classify_network_use(_kb(member, real)).fetched == ["count.pl"]
    assert member_file_ref("count.pl", [script]) == script
    assert own_site_url(script) == "http://www.site-example.org/cgi/count.pl"
    assert own_site_url("disc/cgi/count.pl") == ""


def test_prompts_say_licence_strings_are_not_authorship() -> None:
    prompts = Path(__file__).resolve().parents[1] / "src" / "autopsy" / "ai" / "prompts"
    for name in ("investigate.md", "investigate-trace.md", "investigate-verify.md"):
        text = (prompts / name).read_text(encoding="utf-8")
        assert text.count("names who licensed the tool, NOT the maker or") == 2, name
    assert "names who licensed the TOOL, not the maker" in (prompts / "synthesize.md").read_text(
        encoding="utf-8"
    )


def _fetch(host: str, *, member: str = "", via: str = "") -> Finding:
    return Finding(
        kind="fetch-mechanism",
        layer=Layer.NETWORK,
        summary=f"reaches {host}",
        detail={"host": host, **({"via": via} if via else {})},
        evidence="code",
        source_tool="codesem",
        target_path=member or None,
    )


def test_binary_url_string_alone_is_not_a_fetch() -> None:
    """A URL string scanned out of a binary "needs judgment" — without the analyst it is a mention."""
    url = "http://www.engine-vendor-example.com"
    kb = _kb(_fetch("www.engine-vendor-example.com", member="app.exe", via="strings"))
    kb.layers.network.endpoints = [NetworkEndpoint(url=url)]
    use = classify_network_use(kb)
    assert (use.verdict, use.fetched) == ("mentions-only", [])


def test_a_fetch_inside_a_bundled_player_is_the_players() -> None:
    kb = _kb(_fetch("update.player-example.com", member="disc/Player.app/Contents/MacOS/Player"))
    kb.opaque_subtrees = [OpaqueSubtreeRecord(root="disc/Player.app", kind="runtime")]
    use = classify_network_use(kb)
    assert use.verdict == "none"
    assert use.components == {"Player.app": ["update.player-example.com"]}


def test_a_retained_artwork_subtree_is_no_component() -> None:
    url = "http://data.work-example.org/feed"
    kb = _kb()
    kb.opaque_subtrees = [OpaqueSubtreeRecord(root="disc/engine", kind="artwork", opaque=False)]
    kb.run_graph = _graph(("disc/engine/main.js", url))
    node = kb.run_graph.get(url)
    assert node is not None
    node.detail["references"] = {"disc/engine/main.js": "code"}  # a literal value of its code
    kb.layers.network.endpoints = [NetworkEndpoint(url=url)]
    assert classify_network_use(kb).fetched == ["data.work-example.org"]


def test_a_library_url_does_not_hide_the_works_fetch_on_the_same_host() -> None:
    kb = _kb(_dead_link("http://api.shared-example.org/work", origin="artwork", method="GET"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://api.shared-example.org/library", origin="library"),
        NetworkEndpoint(url="http://api.shared-example.org/work", origin="artwork"),
    ]
    assert classify_network_use(kb).fetched == ["api.shared-example.org"]


_PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0//EN" "http://www.w3.org/TR/xhtml1/DTD/x.dtd">
<html><head>
<link rel="stylesheet" href="http://css.load-example.org/s.css">
<meta http-equiv="refresh" content="30;url=http://refresh.load-example.org/next.html">
<style>body { background: url('http://bg.load-example.org/b.gif') }</style>
<script src="http://js.load-example.org/lib.js"></script>
<script>fetch("http://api.load-example.org/feed"); window.open("http://pop.link-example.org/");
x.open("GET", "http://xhr.load-example.org/d");
var pages = []; pages[0] = "www.table.load-example.org"; // see http://jscomment-example.org
</script>
</head><body>
<img src="http://img.load-example.org/a.gif"><iframe src="http://frame.load-example.org/"></iframe>
<embed src="http://swf.load-example.org/m.swf"><object data="http://obj.load-example.org/o"></object>
<form action="http://cgi.load-example.org/post.cgi"></form>
<a href="http://friend.link-example.org/">a friend</a>
<p>Made in 1999, see www.prose-example.org for more.</p>
<!-- old mirror: http://comment-example.org/ -->
</body></html>"""


def test_page_loads_are_fetches_links_are_opens_text_is_a_mention() -> None:
    from autopsy.domain.graph.edges import _add_network_edges

    g = RunGraph()
    g.upsert("site/index.html", NodeRole.PAGE, label="index.html")
    _add_network_edges(g, "site/index.html", _PAGE)
    kb = _kb()
    kb.run_graph = g
    project(kb)
    use = kb.layers.network.network_use
    loads = {
        f"{h}.load-example.org"
        for h in ("css", "refresh", "bg", "js", "api", "xhr", "img", "frame", "swf", "obj", "cgi")
    } | {"www.table.load-example.org"}
    assert set(use.fetched) == loads
    assert set(use.opened) == {"pop.link-example.org", "friend.link-example.org"}
    assert set(use.mentioned) == {
        "www.prose-example.org",
        "comment-example.org",
        "jscomment-example.org",
    }
    assert "www.w3.org" not in " ".join(use.fetched + use.opened + use.mentioned)
    assert use.verdict == "fetches"
    assert {"friend.link-example.org", "img.load-example.org"} <= set(_dead_endpoint_hosts(kb))


def test_links_only_is_opens_and_a_readme_link_is_documentation() -> None:
    from autopsy.domain.graph.edges import _add_network_edges

    g = RunGraph()
    g.upsert("site/index.html", NodeRole.PAGE, label="index.html")
    g.upsert("site/readme.html", NodeRole.PAGE, label="readme.html")
    _add_network_edges(g, "site/index.html", '<a href="http://out.link-example.org/x">go</a>')
    _add_network_edges(g, "site/readme.html", '<a href="http://artist-example.org">site</a>')
    doc = Finding(
        kind="authored-documentation",
        layer=Layer.GUEST,
        summary="read me",
        detail={"path": "site/readme.html"},
        evidence="test",
        source_tool="authored_docs",
    )
    kb = _kb(doc)
    kb.run_graph = g
    project(kb)
    use = kb.layers.network.network_use
    assert (use.verdict, use.opened, use.mentioned) == (
        "opens",
        ["out.link-example.org"],
        ["artist-example.org"],
    )
    assert "links out to web pages (out.link-example.org)" in build_report_summary(kb).behaviours
    assert network_line(kb).startswith("Uses the internet when the visitor follows its links")


def test_reader_tool_reference_counts_when_the_graph_capped_the_node(tmp_path: Path) -> None:
    """An address only a reader tool recorded (no graph node survived the cap) keeps how the page
    used it: a URL-table literal in an inline script is the work's; prose is a mention."""
    from autopsy.static.tools.deep_text import deep_text

    page = tmp_path / "location.html"
    page.write_text(
        '<script>\nvar u = [];\nu[0] = "www.table-example.org";\n</script>'
        "<p>see www.prose-example.net</p>"
    )
    kb = _kb()
    kb.findings.extend(deep_text(str(page), kb))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=str(f.detail["url"])) for f in kb.findings if f.kind == "dead-link"
    ]
    use = classify_network_use(kb)
    assert use.fetched == ["www.table-example.org"]
    assert use.mentioned == ["www.prose-example.net"]


@pytest.mark.parametrize(
    ("html", "kind"),
    [
        ('<!-- <img src="http://a.example-host.org/x.gif"> -->', ""),
        ('<script>// fetch("http://a.example-host.org/")\n</script>', ""),
        ('<script>/* window.open("http://a.example-host.org/") */</script>', ""),
        ('<input type="text" value="http://a.example-host.org/">', ""),
        ('<img data-src="http://a.example-host.org/x.gif">', ""),
        ('<param name="movie" value="http://a.example-host.org/m.swf">', "load"),
        # the 1990s hide-from-old-browsers wrapper is no comment: the script still runs
        ('<script><!--\nu[0] = "http://a.example-host.org/";\n//--></script>', "load"),
        ('<script>var s = "//cdn.x.org"; f = "http://a.example-host.org/";</script>', "load"),
    ],
)
def test_reference_kind_ignores_comments_and_display_values(html: str, kind: str) -> None:
    from autopsy.domain.url_hygiene import reference_kind

    assert reference_kind(html, "http://a.example-host.org/") == kind


def test_a_read_me_link_never_lends_the_work_its_link() -> None:
    """The work names the address in prose, its Read Me links it: still only a mention — also when
    the documentation member is cited in the ``label:path:line`` frame."""
    from autopsy.domain.graph.edges import _add_network_edges

    url = "http://artist-example.org"
    g = RunGraph()
    _add_network_edges(g, "site/index.html", f"<p>made by {url}</p>")
    _add_network_edges(g, "site/readme.html", f'<a href="{url}">site</a>')
    doc = Finding(
        kind="authored-documentation",
        layer=Layer.GUEST,
        summary="read me",
        detail={"path": "site/readme.html"},
        evidence="test",
        source_tool="authored_docs",
    )
    framed = _dead_link(url, member="unpacked:site/readme.html:8")
    kb = _kb(doc, framed)
    kb.findings.append(framed.model_copy(update={"detail": {**framed.detail, "reference": "link"}}))
    kb.run_graph = g
    project(kb)
    use = kb.layers.network.network_use
    assert (use.verdict, use.mentioned) == ("mentions-only", ["artist-example.org"])


@pytest.mark.parametrize(
    "html",
    [
        '<script>var accept = "image/*"; fetch("http://a.example-host.org/");</script>',
        '<script>var sep = " // "; fetch("http://a.example-host.org/");</script>',
        '<p>image/*</p><img src="http://a.example-host.org/">',
        '<style>/* bg */ body { background: url("http://a.example-host.org/") }</style>',
    ],
)
def test_comment_like_text_in_strings_or_prose_keeps_the_load(html: str) -> None:
    from autopsy.domain.url_hygiene import reference_kind

    assert reference_kind(html, "http://a.example-host.org/") == "load"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("<!-- <style>body { background:url(http://a.example-host.org/) }</style> -->", ""),
        (
            "<style>body { background:url(//cdn.x.org/b.png); x:url(http://a.example-host.org/) }"
            "</style>",
            "load",
        ),
        ("/* background:url(http://a.example-host.org/) */ body { color: red }", ""),
        ("body { background: url(http://a.example-host.org/) }", "load"),
    ],
)
def test_css_and_disabled_blocks(text: str, kind: str) -> None:
    from autopsy.domain.url_hygiene import reference_kind

    assert reference_kind(text, "http://a.example-host.org/") == kind


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ('if (a < b) { x = 1; }\n/* fetch("http://a.example-host.org/") */\n', ""),
        ('<script>go()// fetch("http://a.example-host.org/")\n</script>', ""),
        (
            "body { background: url( //cdn.x.org/b.png ); cursor: url(http://a.example-host.org/) }",
            "load",
        ),
    ],
)
def test_script_and_stylesheet_members(text: str, kind: str) -> None:
    from autopsy.domain.url_hygiene import reference_kind

    assert reference_kind(text, "http://a.example-host.org/") == kind


def _seam(url: str, mechanism: str, trigger: str) -> Finding:
    """A code-semantics seam-causal finding: ``mechanism`` holds ``url``, fired on ``trigger``."""
    host = url.split("://", 1)[-1].split("/", 1)[0]
    return Finding(
        kind="fetch-mechanism",
        layer=Layer.NETWORK,
        summary=f"on {trigger}: {mechanism}(→ {url})",
        detail={"mechanism": mechanism, "trigger": trigger, "via": "seam-causal", "host": host},
        evidence="seam-path in page.html",
        source_tool="code-semantics (tree-sitter)",
        target_path="site/page.html",
    )


def test_link_window_open_and_navigation_are_opened_not_fetched() -> None:
    use = classify_network_use(
        _kb(
            _seam("http://a.example", "link", "click"),
            _seam("http://b.example/p.html", "window.open", "inline-script"),
            _seam("http://c.example/x", "top.location.href =", "inline-script"),
            _seam("http://d.example/m", "getURL", "release"),
            _seam("http://e.example/data.txt", "getNetText", "exitFrame"),
            _seam("http://f.example/next.html", "nextPage =", "inline-script"),
        )
    )
    assert sorted(use.opened) == ["a.example", "b.example", "c.example", "d.example"]
    assert sorted(use.fetched) == ["e.example", "f.example"]
    assert use.verdict == "fetches"


def test_a_host_both_linked_and_fetched_counts_as_fetched() -> None:
    use = classify_network_use(
        _kb(
            _seam("http://a.example", "link", "click"),
            _seam("http://a.example/feed.xml", "loadVariables", "load"),
        )
    )
    assert use.fetched == ["a.example"] and use.opened == []


def test_runtime_computed_address_is_network_use_and_an_empty_review_is_no_answer() -> None:
    """A Lingo getNetText over a URL the visitor types has no literal host: the work still fetches.
    A MANDATORY endpoint review that recorded nothing passes the done gate only with the analyst's
    statement of what the network code does."""
    from autopsy.domain.model import InvestigationReport
    from autopsy.domain.phases.gates import mandatory_review_unanswered

    def op(mech: str) -> Finding:
        return Finding(
            kind="behavior",
            layer=Layer.NETWORK,
            summary=f"net navigation: {mech} (endpoint computed at runtime)",
            detail={
                "behavior_kind": "net-navigation",
                "mechanism": mech,
                "via": "code-semantics-lingo",
            },
            evidence="code",
            source_tool="codesem",
            target_path="work/movie.dcr",
        )

    review = Finding(
        kind="dependency",
        layer=Layer.NETWORK,
        summary="movie.dcr: 9 network-indicator site(s) — MANDATORY endpoint review",
        detail={"signal": "capability", "reaches_network": True, "mandate": "MUST inventory"},
        evidence="probe",
        source_tool="net_probe",
        target_path="work/movie.dcr",
    )
    kb = _kb(op("getNetText"), op("gotoNetPage"), review)
    use = classify_network_use(kb)
    assert use.verdict == "fetches" and use.fetched == []
    assert "getNetText in movie.dcr" in use.runtime_computed
    assert "computes at run time" in network_line(kb)
    assert classify_network_use(_kb(op("gotoNetPage"))).verdict == "opens"  # navigation only

    assert mandatory_review_unanswered(kb)
    kb.investigation = InvestigationReport(
        notes=[{"kind": "endpoint", "summary": "http://www...", "auto": "observed"}]
    )
    assert mandatory_review_unanswered(kb)  # an auto observation is no answer
    kb.investigation.notes.append(
        {"kind": "endpoint", "summary": "the visitor types the address; no fixed host"}
    )
    assert not mandatory_review_unanswered(kb)


def test_a_source_literal_fetches_only_as_a_code_value() -> None:
    """In source members only a literal VALUE of the code is fetched: comments, licence headers,
    package imports, prose strings, namespace URIs, template hosts and bind addresses are not."""
    from autopsy.domain.graph.edges import _add_network_edges

    g = RunGraph()
    _add_network_edges(
        g,
        "src/Main.java",
        "import java.io.*;\n// mirror: http://comment.example-host.org/\n"
        'String u = "http://code.example-host.org/feed";\n'
        'String m = "see http://prose.example-host.org for help";\n',
    )
    _add_network_edges(
        g,
        "web/app.js",
        "/*! lib v1 | (c) Someone | licence.example-host.org/license */\n"
        "var svg = '<svg xmlns=\"http://ns.example-host.org/svg\">';\n"
        'var api = "https://api.example-host.org";\n'
        'console.error("shim missing: " + "https://log.example-host.org/es5");\n',
    )
    _add_network_edges(g, "cgi/run.pl", '# http://hash.example-host.org/\nmy $u = "x";\n')
    _add_network_edges(g, "cgi/get.sh", 'wget -q "http://get.example-host.org/i?q=$1&n=2" -O x\n')
    kb = _kb(
        _seam("http://$host/x", "getDoc", "load"),
        _seam("http://0.0.0.0:80", "postNetTextURL =", "exitFrame"),
        _seam("https://msg.example-host.org/tools", "console.debug", "load"),
        _seam("http://purl.example.org/dsdl/ns/1.0", "ValidationNamespace =", "load"),
    )
    kb.run_graph = g
    project(kb)
    use = kb.layers.network.network_use
    assert sorted(use.fetched) == [
        "api.example-host.org",
        "code.example-host.org",
        "get.example-host.org",
    ]
    assert use.local == ["0.0.0.0"]
    assert use.runtime_computed == ["getDoc in page.html"]
    named = " ".join(use.fetched + use.opened)
    for h in ("comment.", "prose.", "licence.", "ns.", "hash.", "msg.", "log.", "java.io", "purl."):
        assert h not in named


def test_match_patterns_and_template_hosts_are_no_fetched_addresses() -> None:
    """Corpus regression 2026-10-07: an ad blocker's request filter (``http://*/*``) and an
    extension's ``${hostname}`` template were listed as fixed addresses the work fetches. A match
    pattern selects pages; a template is filled in at run time. Neither is a fetched host."""
    use = classify_network_use(
        _kb(
            _seam("http://*/*", "chrome.webRequest.onBeforeRequest.addListener", "load"),
            _seam(
                "*://*.example-ads.net/*", "chrome.webRequest.onBeforeRequest.addListener", "load"
            ),
            _seam("https://${hostname}/favicon.ico", "fetch", "load"),
            _seam("http://real.example-work.org/feed", "fetch", "load"),
        )
    )
    assert use.fetched == ["real.example-work.org"]
    assert "*" not in use.mentioned and "*.example-ads.net" in use.mentioned
    assert not any("$" in h or "*" in h for h in use.fetched + use.opened)


def test_the_internet_guard_reads_qualified_sentences_as_qualified() -> None:
    """The synthesis guard that still failed after every retry in a 13-work replay: a sentence about
    the hosts a work only names ("…only mentioned in documentation are not required") read as a
    blanket denial, and "records 0 hosts fetched" as a claim that it fetches."""
    from autopsy.domain.model import NetworkUse
    from autopsy.domain.network_profile import network_answer_conflict

    fetches = NetworkUse(verdict="fetches", fetched=["feed.example.org"])
    assert not network_answer_conflict(
        "Hosts that are only mentioned in documentation are not required for core functionality.",
        fetches,
    )
    assert not network_answer_conflict(
        "The linked-out hosts (a.example) are mentioned, not fetched.", fetches
    )
    assert not network_answer_conflict(
        "The four link-only hosts (b.example) are only opened when a visitor clicks, not needed.",
        fetches,
    )
    assert network_answer_conflict("The work does not need the internet.", fetches)
    assert network_answer_conflict(
        "The documentation confirms that the work does not need the internet.", fetches
    )
    quiet = NetworkUse(verdict="mentions-only")
    assert not network_answer_conflict("The analysis records 0 hosts fetched.", quiet)
    assert network_answer_conflict("It fetches its images from a server.", quiet)
    assert network_answer_conflict("It fetches remote images over HTTP/1.0.", quiet)
