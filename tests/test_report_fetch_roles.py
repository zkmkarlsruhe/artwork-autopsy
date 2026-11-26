"""The researcher report says what is fetched, by which part, and where each part runs; a reply of
"unknown" is no decision; explanations stay out of names and lists; the work's own tag mappings
survive; the brief states the start; tool names read as plain words. Synthetic fixtures only."""

from __future__ import annotations

from typing import Any

from autopsy.ai.investigate.tools import _TOOLS
from autopsy.domain.enums import AnswerStatus, Authority, Confidence, Layer
from autopsy.domain.graph import project
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    EntryPoint,
    Finding,
    IntakeReport,
    KBBundle,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.phases.gates import scope_answer_decides
from autopsy.domain.phases.synthesis import (
    answer_faults,
    bind_local_files,
    methods_only,
    report_fact_table,
    scope_decided,
)
from autopsy.report.researcher import (
    _TOOL_WORDS,
    _Glossary,
    _inline_md,
    plain,
    prose,
    render_researcher_report_html,
)

_ROOT = "/state/jobs/job-r2/site.zip.unpacked/site/"
_FAR = "pages.far-example.org"


def _f(kind: str, detail: dict[str, Any], target: str, layer: Layer = Layer.GUEST) -> Finding:
    return Finding(
        kind=kind,
        layer=layer,
        summary=kind,
        detail=detail,
        evidence="synthetic",
        source_tool="synthetic",
        confidence=Confidence.MEDIUM,
        authority=Authority.DETERMINISTIC,
        target_path=_ROOT + target,
    )


def _relay_kb() -> IntakeReport:
    """A page lists an address and hands addresses to a Perl CGI script that fetches them; the
    movies and page scripts are files of the copy."""
    kb = IntakeReport(job_id="job-r2", source=SourceInfo(key="local", filename="site.zip"))
    kb.entry_point = EntryPoint(
        path="site/index.html", kind="web-page", authority=Authority.DETERMINISTIC, evidence="x"
    )
    files = ["index.html", "pick.html", "relay.pl", "a.swf", "b.swf", "engine.js"]
    kb.findings = [_f("content-type", {"label": "x"}, m) for m in files]
    kb.findings += [
        _f(
            "fetch-mechanism",
            {"host": _FAR, "seam": f"http://{_FAR}/p.html", "mechanism": "samples[1] ="},
            "pick.html",
            Layer.NETWORK,
        ),
        _f(
            "behavior",
            {"behavior_kind": "navigation", "seam": "relay.pl?u=", "mechanism": "location.href ="},
            "pick.html",
        ),
        _f(
            "behavior",
            {"behavior_kind": "network-call", "mechanism": "use LWP::Simple"},
            "relay.pl",
        ),
    ]
    project(kb)
    kb.layers.guest.runtime = ["Flash", "Web / HTML+JS (period-browser net.art)"]
    return kb


def _doc(**by_index: str) -> SynthesisDoc:
    return SynthesisDoc(
        answers=[
            SynthesisAnswer(
                question=q, status=AnswerStatus.EVIDENCED, answer=by_index.get(f"a{i}", "x")
            )
            for i, q in enumerate(SYNTHESIS_QUESTIONS)
        ]
    )


# --- 1: what is fetched, by which file; bundled files are never fetched ---------------------------


def test_fact_table_names_the_fetching_file_and_a_local_fetch_claim_is_rejected() -> None:
    kb = _relay_kb()
    table = report_fact_table(kb)
    route = next(ln for ln in table.splitlines() if ln.strip().startswith(_FAR))
    assert "pick.html: samples[1] =" in route and "relay.pl" in route
    assert "files bundled in this copy (6; LOCAL" in table and "2 .swf" in table

    claim = "**Assets** - It fetches external scripts and media from three hosts at runtime."
    net = f"It fetches pages a visitor chooses from {_FAR} through relay.pl."
    doc = _doc(a1=f"It starts from index.html.\n* {claim}\n* It loads pages via relay.pl.", a3=net)
    use = kb.layers.network.network_use
    assert any("bundled in the copy" in f for f in answer_faults(doc, kb, use))
    assert bind_local_files(doc, kb)
    assert "external scripts" not in doc.answers[1].answer and "relay.pl" in doc.answers[1].answer
    assert not answer_faults(doc, kb, use)
    # a claim that names a host the code does fetch from is checkable, never dropped
    named = _doc(
        a1=f"It starts from index.html. It fetches external scripts from {_FAR} online.", a3=net
    )
    assert not answer_faults(named, kb, use) and not bind_local_files(named, kb)


# --- 2: a reply of "unknown" is no scope decision ----------------------------------------------


def test_an_unknown_scope_reply_is_no_decision() -> None:
    blind = "Unknown to the researcher. Answer from the contents only, marked as inferred."
    assert not scope_answer_decides(blind, [_FAR])
    assert scope_answer_decides(f"only {_FAR}", [_FAR]) and scope_answer_decides("none", [])
    kb = _relay_kb()
    kb.network_scope_required = kb.network_scoped = True
    kb.findings.append(
        _f("fidelity_risk", {"signal": "network-scope", "researcher_scope": blind}, "")
    )
    assert not scope_decided(kb)
    assert "scoped by the researcher" not in report_fact_table(kb)


# --- 3: explanations only in running prose, in a fitting position ------------------------------


def test_glossary_skips_names_lists_and_asides() -> None:
    g = _Glossary()
    assert "(software" not in g("It needs a Player 3D emulator to run.")
    assert "(software" not in g("Use a layer (e.g. a sandbox, an emulator) for it.")
    assert "(software" not in prose("* Plugin - an emulator would do.", g)
    assert "an emulator (software" in g("Without the plugin, an emulator is needed.")


# --- 4: the work's own NAME=thing mappings are kept, tool key=value is stripped -----------------


def test_tag_mappings_survive_and_tool_notation_goes() -> None:
    out = plain("Maps tags to creatures (e.g., APPLET=monkey, LI=flamingo); creator=PJ93 file.")
    assert "APPLET=monkey" in out and "LI=flamingo" in out and "creator=" not in out
    assert "&lt;NAME&gt; tags become peacocks" in _inline_md(plain("<NAME> tags become peacocks"))


# --- 5: the brief states the start, never only how it was inferred -----------------------------


def test_methods_only_start_answer_falls_back_to_entry_and_runtime() -> None:
    kb = _relay_kb()
    meta = "The sequence is inferred from the entry-point definition and the runtime list."
    kb.synthesis = _doc(a1=f"1. **Launch** - opened.\n{meta}")
    use = kb.layers.network.network_use
    assert any("must OPEN" in f for f in answer_faults(kb.synthesis, kb, use))
    assert not methods_only("The landscape is assembled from photographs.")
    assert not methods_only("According to the documentation, index.html opens the menu.")
    assert methods_only(meta)
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    brief = page[page.index("How it starts and runs") : page.index("What it needs to run")]
    assert "It starts from index.html" in brief and "Flash" in brief
    assert "relay.pl runs on a web server" in brief and "inferred from" not in brief


# --- 6: tool names in open questions read as researcher words -----------------------------------


def test_tool_failures_read_as_plain_words() -> None:
    assert {fn.__name__ for fn in _TOOLS} <= set(_TOOL_WORDS)
    out = plain("Archive status of the sample addresses — check_archive failed")
    assert out.endswith("the web archive could not be queried for these addresses")
    assert "check_archive" not in plain("Run `resolve_archive()` on it")


def test_lead_section_names_read_as_plain_words() -> None:
    out = plain("25+ internet addresses flagged in NETWORK SCOPE — researcher must judge which")
    assert "NETWORK SCOPE" not in out
    assert "flagged in the addresses too many to check one by one" in out
    assert "MANDATORY" not in plain("See the ‼ MANDATORY NETWORK REVIEW section.")


# --- 7: server scripts run on the server ----------------------------------------------------------


def test_runtime_facts_place_the_cgi_on_the_server() -> None:
    table = report_fact_table(_relay_kb())
    line = next(ln for ln in table.splitlines() if "runs on the WEB SERVER" in ln)
    assert "relay.pl (Perl CGI; requested by pick.html via location.href =" in line
    assert "use LWP::Simple" in line
    assert "engine.js" not in line
    # a text mention of a same-named file elsewhere is no request
    kb = _relay_kb()
    kb.findings += [
        _f("content-type", {"label": "x"}, "tool.py"),
        _f(
            "dead-link",
            {"url": "https://src.other-example.org/tool.py", "reference": "mention"},
            "index.html",
            Layer.NETWORK,
        ),
    ]
    assert "tool.py" not in report_fact_table(kb)


# --- round 4: install sources are not fetched; the internet answer says what kind is fetched -----


def test_plugin_install_sources_are_not_fetched_hosts() -> None:
    from autopsy.domain.network_profile import classify_network_use
    from autopsy.domain.phases.gates import runtime_provisioning_hosts
    from autopsy.domain.url_hygiene import reference_kind

    page = (
        '<object codebase="http://plug.example/get/PlayerAx.cab#version=5"></object>'
        '<embed src="w.pwx" pluginspage="http://plug.example/players"></embed>'
        '<script>var p = "http://plug.example/smart/"; trig.StartSoftwareUpdate(p, 1);'
        'var w = "http://data.example/feed.txt";</script>'
    )
    assert reference_kind(page, "http://plug.example/get/PlayerAx.cab#version=5") == "install"
    assert reference_kind(page, "http://plug.example/players") == "install"
    assert reference_kind(page, "http://plug.example/smart/") == "install"
    assert reference_kind(page, "http://data.example/feed.txt") == "load"
    # an address that only starts an installer package's name is that install source too
    assert reference_kind(page, "http://plug.example/get") == "install"
    # an archive or a version fragment alone is no install source (the work may ship as one)
    assert (
        reference_kind('<a href="http://art.example/work.sit">', "http://art.example/work.sit")
        == "link"
    )
    assert (
        reference_kind(
            '<img src="http://art.example/a.gif#version=2">', "http://art.example/a.gif#version=2"
        )
        == "load"
    )

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings = [
        _f("dead-link", {"url": u, "reference": reference_kind(page, u)}, "w.html", Layer.NETWORK)
        for u in ("http://plug.example/smart/", "http://data.example/feed.txt")
    ] + [
        # the code-semantics view of the same literal: a "mechanism" holding the address
        _f(
            "fetch-mechanism",
            {"host": "plug.example", "seam": "http://plug.example/smart/", "mechanism": "p ="},
            "w.html",
            Layer.NETWORK,
        ),
        # a catalog row naming two runtime hosts at once
        _f("dead-link", {"url": "dl.rt-example.com / rt-example.com", "origin": "runtime"}, ""),
    ]
    project(kb)
    use = classify_network_use(kb)
    assert use.fetched == ["data.example"] and use.installed == ["plug.example"]
    assert {"dl.rt-example.com", "rt-example.com"} <= runtime_provisioning_hosts(kb)


def test_internet_answer_must_say_what_kind_of_content_is_fetched() -> None:
    from autopsy.domain.phases.synthesis import bind_network_answer

    kb = _relay_kb()
    table = report_fact_table(kb)
    assert "kind: a page address handed to the server-side script" in table
    assert "kind of content fetched: 1 of 1" in table
    use = kb.layers.network.network_use
    bare = f"{_FAR} must be accessible or reconstructed to provide the necessary content."
    assert any("what kind of content" in f for f in answer_faults(_doc(a3=bare), kb, use))
    doc = _doc(a3=bare)
    assert bind_network_answer(doc, kb)
    assert "fetches whichever page it is given" in doc.answers[3].answer
    from autopsy.domain.network_profile import network_answer_conflict

    assert not network_answer_conflict(doc.answers[3].answer, use)  # the added kind is no denial
    # a page that hands addresses on may also LOAD a fixed file: that host is no sample page
    kb.findings.append(
        _f(
            "dead-link",
            {
                "url": "http://cdn.example/engine.js",
                "html_context": "script src",
                "reference": "load",
            },
            "pick.html",
            Layer.NETWORK,
        )
    )
    from autopsy.domain.phases.synthesis import bind_fetch_kind, relayed_hosts

    kb.findings.append(  # a sample address held in an array constructor is still data
        _f(
            "fetch-mechanism",
            {
                "host": "more.far-example.org",
                "seam": "http://more.far-example.org/",
                "mechanism": "Array",
            },
            "pick.html",
            Layer.NETWORK,
        )
    )
    hosts = [_FAR, "cdn.example", "more.far-example.org"]
    assert set(relayed_hosts(kb, hosts)) == {_FAR, "more.far-example.org"}
    # ... and a sentence that a fixed address is needed stands
    fixed = _doc(a3="The external hosts cdn.example must be available to load the engine.")
    assert "cdn.example must be" in bind_fetch_kind(kb, hosts, fixed.answers[3].answer)
    chosen = _doc(a3=f"It fetches pages the visitor chooses from {_FAR} through relay.pl.")
    assert not any("what kind of content" in f for f in answer_faults(chosen, kb, use))
    # naming the visitor once does not license calling the pages a need elsewhere
    both = _doc(a3=f"relay.pl fetches URLs provided by the user. {bare}")
    assert any("calls them needed" in f for f in answer_faults(both, kb, use))
    assert bind_network_answer(both, kb)
    assert "must be accessible" not in both.answers[3].answer
    assert "provided by the user" in both.answers[3].answer


def test_chosen_pages_are_no_denial_and_the_replacement_says_the_kind() -> None:
    from autopsy.domain.network_profile import network_answer_conflict
    from autopsy.domain.phases.synthesis import bind_network_answer

    kb = _relay_kb()
    use = kb.layers.network.network_use
    # the fetched pages are not fixed dependencies: true, wanted, and no denial of internet use
    kind = (
        "It uses the internet. The fetched hosts are **not fixed dependencies** for the work; "
        "they are sample or user-provided inputs."
    )
    assert not network_answer_conflict(kind, use)
    doc = _doc(a3=kind)
    assert not bind_network_answer(doc, kb) and doc.answers[3].answer == kind
    # a blanket denial is still one, even beside a word about the visitor
    for denial in (
        "The work needs no internet.",
        "It runs offline; pages are user-chosen.",
        "The work does not use the internet when the visitor interacts with it.",
    ):
        doc = _doc(a3=denial)
        assert bind_network_answer(doc, kb), denial
        line = doc.answers[3].answer
        assert "1 page on other sites through relay.pl" in line
        assert "pages the visitor chooses or sample pages" in line
        assert not network_answer_conflict(line, use)


def test_fetched_hosts_list_fixed_dependencies_first_then_chosen_pages_then_own_site() -> None:
    from autopsy.domain.summary import network_line
    from autopsy.report.researcher import network_line as row

    own, old = "www.work-example.org", "old.work-example.org"
    root = f"/state/jobs/job-r5/w.zip.unpacked/{own}/"
    kb = IntakeReport(job_id="job-r5", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings = [
        _f("content-type", {"label": "x"}, "").model_copy(update={"target_path": root + m})
        for m in ("index.html", "pick.html", "relay.pl", "eat.html")
    ]

    def net(detail: dict[str, Any], page: str, kind: str = "dead-link") -> Finding:
        return _f(kind, detail, "", Layer.NETWORK).model_copy(update={"target_path": root + page})

    kb.findings += [
        net({"url": f"http://{own}/eat.html", "reference": "load"}, "index.html"),
        net({"url": f"http://{old}/eat.html?", "reference": "load"}, "index.html"),
        # same domain, but the copy holds no file at that path: an outside dependency
        net({"url": "http://api.work-example.org/v2/eat.html", "reference": "load"}, "index.html"),
        net(
            {
                "url": "http://cdn.fixed-example.net/lib.js",
                "reference": "load",
                "html_context": "script src",
            },
            "index.html",
        ),
        net(
            {"host": _FAR, "seam": f"http://{_FAR}/p.html", "mechanism": "samples[1] ="},
            "pick.html",
            "fetch-mechanism",
        ),
        _f(
            "behavior",
            {"behavior_kind": "navigation", "seam": "relay.pl?u=", "mechanism": "location.href ="},
            "",
        ).model_copy(update={"target_path": root + "pick.html"}),
    ]
    project(kb)
    line = network_line(kb)
    assert line.startswith(
        "Uses the internet: it fetches fixed addresses from api.work-example.org, "
        "cdn.fixed-example.net;"
    )
    assert (
        line.index("cdn.fixed-example.net") < line.index("1 page on other sites") < line.index(own)
    )
    assert f"loads {own}, {old} — the work's own site (in the copy)" in line
    assert _FAR not in line
    assert row(kb).startswith("uses the internet (it fetches fixed addresses from api.work")
