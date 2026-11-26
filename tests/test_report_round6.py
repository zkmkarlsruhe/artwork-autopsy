"""Round 6 of the researcher report: an anchor is a link the visitor opens, never a fetch; the
internet answer never quotes the fact table's labels or a host count the record does not carry;
an undecided network scope keeps its representatives open until each has a verdict. Synthetic."""

from __future__ import annotations

from typing import Any

from autopsy.domain.enums import AnswerStatus, Authority, Confidence, Layer
from autopsy.domain.graph import project
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    Finding,
    IntakeReport,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.phases.synthesis import answer_faults, bind_network_answer
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.summary import network_line
from autopsy.domain.url_hygiene import reference_kind

_ROOT = "/state/jobs/job-r6/site.zip.unpacked/"


def _f(kind: str, detail: dict[str, Any], target: str, source: str = "web_probe") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.NETWORK,
        summary=kind,
        detail=detail,
        evidence="synthetic",
        source_tool=source,
        confidence=Confidence.MEDIUM,
        authority=Authority.DETERMINISTIC,
        target_path=_ROOT + target if target else "",
    )


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="job-r6", source=SourceInfo(key="local", filename="site.zip"))
    kb.findings = list(findings)
    return kb


def test_a_noframes_anchor_is_opened_but_a_source_literal_still_fetches() -> None:
    url, cgi_url = "http://browser.example", "http://data.example/feed"
    page = f'<NOFRAMES><A HREF="{url}">No frames.</A><A HREF="{cgi_url}">feed</A></NOFRAMES>'
    ref = reference_kind(page, url)
    assert ref == "link" and reference_kind(page, cgi_url) == "link"
    kb = _kb(
        *(
            _f("dead-link", {"url": u, "reference": ref, "html_context": "bare url"}, "a.html")
            for u in (url, cgi_url)
        )
    )
    g = RunGraph()
    # a script that only window.open()s the anchor's address; a CGI that holds the other literally
    g.upsert("site/engine.js", NodeRole.DATA, label="engine.js")
    g.upsert("site/get.cgi", NodeRole.DATA, label="get.cgi")
    refs = {"site/engine.js": "link"}
    g.upsert(url, NodeRole.NETWORK, label=url, detail={"endpoint_class": "code-declared"})
    g.get(url).detail["references"] = refs  # type: ignore[union-attr]
    g.upsert(cgi_url, NodeRole.NETWORK, label=cgi_url, detail={"endpoint_class": "code-declared"})
    g.get(cgi_url).detail["references"] = {"site/get.cgi": "code"}  # type: ignore[union-attr]
    g.link("site/engine.js", url, EdgeRelation.CONNECTS)
    g.link("site/get.cgi", cgi_url, EdgeRelation.CONNECTS)
    kb.run_graph = g
    project(kb)
    use = classify_network_use(kb)
    assert use.opened == ["browser.example"] and use.fetched == ["data.example"]


def _doc(net: str) -> SynthesisDoc:
    return SynthesisDoc(
        answers=[
            SynthesisAnswer(
                question=q, status=AnswerStatus.EVIDENCED, answer=net if i == 3 else "It runs."
            )
            for i, q in enumerate(SYNTHESIS_QUESTIONS)
        ]
    )


def test_internet_answer_quoting_table_labels_or_a_foreign_count_falls_back() -> None:
    kb = _kb(
        _f(
            "fetch-mechanism",
            {"host": "data.example", "seam": "http://data.example/feed", "mechanism": "fetch"},
            "site/engine.js",
        )
    )
    project(kb)
    use = classify_network_use(kb)
    assert use.fetched == ["data.example"]
    jargon = _doc("The NETWORK USE line classifies the work as fetches from data.example.")
    assert any("FACT TABLE" in f for f in answer_faults(jargon, kb, use))
    assert bind_network_answer(jargon, kb)
    assert jargon.answers[3].answer == network_line(kb)
    counted = _doc("It fetches content from sixteen hosts, among them data.example.")
    assert any("sixteen hosts" in f for f in answer_faults(counted, kb, use))
    assert bind_network_answer(counted, kb) and counted.answers[3].answer == network_line(kb)
    subset = _doc("It fetches from data.example. Two hosts supply images; twenty-one sites link.")
    assert not answer_faults(subset, kb, use) and not bind_network_answer(subset, kb)
    fine = _doc("It fetches its feed from one host, data.example; that host must be rebuilt.")
    assert not bind_network_answer(fine, kb) and "rebuilt" in fine.answers[3].answer


def test_other_answers_lose_only_their_label_sentences() -> None:
    from autopsy.domain.phases.synthesis import bind_internal_labels

    doc = _doc("It fetches nothing.")
    doc.answers[2].answer = (
        "It needs a web server with Perl.\n• Plug-in: a 3D player.\n"
        "All these details are cited from the ENTRY POINT line and SHIPPED DOCUMENTATION."
    )
    assert bind_internal_labels(doc) == 1
    assert doc.answers[2].answer == "It needs a web server with Perl.\n• Plug-in: a 3D player."


def test_the_network_verdict_enum_is_an_internal_label() -> None:
    """The verdict words quoted as a label ("classified as 'mentions-only'") never reach the reader;
    the plain verb in a sentence ("it opens a page") is no label."""
    from autopsy.domain.phases.synthesis import bind_internal_labels, internal_label

    assert internal_label("The network use is classified as 'none,' meaning nothing is fetched.")
    assert internal_label("Its network use is \u2018mentions-only\u2019.")
    assert not internal_label("It opens a page and fetches none of its images.")
    assert not internal_label("Set the proxy to 'none'. The disc is classified as a CD-ROM.")
    doc = _doc("It fetches nothing.")
    doc.answers[0].answer = "It draws lines. Its network use is classified as 'opens'."
    assert bind_internal_labels(doc) == 1 and doc.answers[0].answer == "It draws lines."


def test_an_all_list_answer_leads_with_its_first_items() -> None:
    from autopsy.report.researcher import _list_lead

    lead = _list_lead("• Server: Perl CGI.\n• Plug-in: 3D player.\n• Pages: 14 files.\n• More.")
    assert lead == "Server: Perl CGI; Plug-in: 3D player; Pages: 14 files."
