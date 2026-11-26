"""The researcher report agrees with its own record: the internet answer is bound to the network-use
classification, risks never list a host that is only named in text, the carrier is named for what
it is, documentation prose is no requirement, runtimes and file kinds carry their reader names, and
an era-default base system is not presented as the work's need. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
from typing import Any

from autopsy.domain.enums import AnswerStatus, Authority, Confidence, Layer
from autopsy.domain.graph import project
from autopsy.domain.graph.projection import _documented_requirements, specific_runtime_label
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    Finding,
    IntakeReport,
    KBBundle,
    NetworkUse,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.network_profile import network_answer_conflict, strip_mentioned_hosts
from autopsy.domain.phases.synthesis import bind_network_answer, report_fact_table
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.report.researcher import (
    inventory,
    is_disc,
    plain,
    render_researcher_report_html,
)

_HOST = "www.artist-example.org"
_DENIAL = (
    "No parts of the internet need to be reconstructed. The count of internet addresses the work "
    "contacts is 0, so it does not rely on external network resources."
)


def _f(kind: str, detail: dict[str, Any], *, target: str | None = None, **kw: Any) -> Finding:
    return Finding(
        kind=kind,
        layer=kw.pop("layer", Layer.GUEST),
        summary=kw.pop("summary", kind),
        detail=detail,
        evidence="synthetic",
        source_tool=kw.pop("source_tool", "synthetic"),
        confidence=Confidence.MEDIUM,
        authority=Authority.DETERMINISTIC,
        target_path=target,
    )


def _fetching_kb(filename: str = "site.zip") -> IntakeReport:
    """A web work whose code fetches one host; the behaviour map is still empty (as mid-run)."""
    url = f"http://{_HOST}/data/1.html"
    kb = IntakeReport(job_id="job-c", source=SourceInfo(key="local", filename=filename))
    kb.findings = [
        _f(
            "fetch-mechanism",
            {"host": _HOST},
            layer=Layer.NETWORK,
            summary=f"on load: fetch(→ {url})",
        ),
        _f("dead-link", {"url": url, "origin": "artwork"}, layer=Layer.NETWORK),
    ]
    g = RunGraph()
    g.upsert("site/index.html", NodeRole.PAGE, label="index.html")
    g.upsert(url, NodeRole.NETWORK, label=url, detail={"status": "likely-dead"})
    g.link("site/index.html", url, EdgeRelation.CONNECTS, evidence="endpoint string")
    kb.run_graph = g
    project(kb)
    return kb


def _doc(network_answer: str) -> SynthesisDoc:
    return SynthesisDoc(
        answers=[
            SynthesisAnswer(
                question=q,
                status=AnswerStatus.EVIDENCED,
                answer=network_answer if "internet" in q else "x",
            )
            for q in SYNTHESIS_QUESTIONS
        ]
    )


# --- 1: the internet answer is bound to the network-use classification ------------------------


def test_fact_table_states_network_use_and_a_denial_is_replaced() -> None:
    kb = _fetching_kb()
    assert not kb.behavior_map.nodes  # synthesis runs before the map is lifted onto the KB
    table = report_fact_table(kb)
    assert "network use (AUTHORITATIVE" in table and "fetches" in table and _HOST in table
    assert "endpoints (AUTHORITATIVE count" not in table

    use = kb.layers.network.network_use
    assert network_answer_conflict(_DENIAL, use)
    assert not network_answer_conflict(f"It loads data from {_HOST}; which is needed is open.", use)
    assert not network_answer_conflict("No servers need to be reconstructed: all are live.", use)
    assert not network_answer_conflict("The work cannot run offline.", use)
    assert network_answer_conflict(
        "It fetches its texts from a remote server.", NetworkUse(verdict="mentions-only")
    )

    doc = _doc(_DENIAL)
    assert bind_network_answer(doc, kb)
    answer = next(a for a in doc.answers if "internet" in a.question)
    assert _HOST in answer.answer and "count" not in answer.answer
    assert doc.contradictions[-1].topic == "network"
    assert not bind_network_answer(doc, kb)  # the replaced answer agrees


def test_a_contradicting_network_answer_is_sent_back_to_the_model() -> None:
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from autopsy.ai import pydanticai as p
    from autopsy.config import Settings

    turns: list[int] = []

    def reply(messages: Any, info: Any) -> ModelResponse:
        turns.append(1)
        net = _DENIAL if len(turns) == 1 else f"It fetches pages from {_HOST} while it runs."
        answers = [
            {
                "question": q,
                "status": "answered-evidenced",
                "answer": net if "internet" in q else "It opens the start page.",
            }
            for q in SYNTHESIS_QUESTIONS
        ]
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"answers": answers})])

    r = p.PydanticAIReasoner(Settings())
    r._model = lambda *_a, **_k: FunctionModel(reply)  # type: ignore[method-assign]
    doc = asyncio.run(r.synthesize(_fetching_kb(), "facts", SYNTHESIS_QUESTIONS))
    assert len(turns) == 2
    assert _HOST in next(a.answer for a in doc.answers if "internet" in a.question)


def test_an_old_record_shows_the_classification_not_the_denial() -> None:
    kb = _fetching_kb()
    kb.synthesis = _doc(_DENIAL)
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    brief = page[page.index("The work in brief") : page.index("</section>")]
    assert "is 0" not in brief and _HOST in brief


# --- 2: risks in reader words, mentioned-only hosts are no dependency -------------------------


def test_scope_risk_reads_plainly_and_named_hosts_are_dropped() -> None:
    legacy = (
        "25 fetched network endpoint(s) in 25 cluster(s) across 16 host(s) exceed the auto-eval "
        "threshold — a researcher must scope which are artwork-essential"
    )
    assert plain(legacy) == (
        "the work fetches pages from 16 web hosts while it runs (25 addresses); which of these "
        "the work needs is open"
    )
    assert plain("3 network endpoint(s)") == "3 internet addresses"
    use = NetworkUse(verdict="fetches", fetched=[_HOST], mentioned=["docs.module-example.no"])
    risk = f"dead dependencies: {_HOST}, docs.module-example.no, other.example/players/ links"
    longer = NetworkUse(verdict="fetches", fetched=["example.com.au"], mentioned=["example.com"])
    assert strip_mentioned_hosts("server example.com.au is gone", longer) == (
        "server example.com.au is gone"
    )
    assert (
        strip_mentioned_hosts(risk, use)
        == f"dead dependencies: {_HOST}, other.example/players/ links"
    )


# --- 3: the carrier word --------------------------------------------------------------------------


def test_a_web_copy_is_no_disc_and_a_disc_image_is() -> None:
    web = render_researcher_report_html(KBBundle(manifest=_fetching_kb("site.zip")), date="d")
    assert "disc" not in web.lower() and "What is in the copy" in web
    disc = render_researcher_report_html(KBBundle(manifest=_fetching_kb("cd.iso")), date="d")
    assert "What is on the disc" in disc


def test_finder_metadata_in_a_zip_is_no_disc() -> None:
    """Corpus regression 2026-10-07: zips made on a Mac (``.DS_Store`` / ``__MACOSX`` sidecars)
    read "documentation shipped on the disc". Finder metadata is no carrier; a volume's own HFS
    catalog or a disc image is."""
    root = "/state/jobs/job-x/work.zip.unpacked"
    kb = IntakeReport(job_id="job-x", source=SourceInfo(key="local", filename="work.zip"))
    kb.findings = [_f("finder-layout", {"scope": "volume", "carrier": "appledouble"}, target=root)]
    assert is_disc(kb) is False
    kb.findings = [_f("finder-layout", {"scope": "volume", "carrier": "hfs-catalog"}, target=root)]
    assert is_disc(kb) is True
    kb.findings = [_f("content-type", {}, target="/state/jobs/job-x/cd.bin.unpacked/Read Me")]
    assert is_disc(kb) is True


# --- 4: documentation prose naming a software is no requirement --------------------------------


def test_prose_naming_a_software_is_no_requirement() -> None:
    kb = IntakeReport(job_id="job-r", source=SourceInfo(key="local", filename="w.zip"))
    hints = [
        {"sentence": "A Java applet shows up as a monkey.", "kinds": ["software"]},
        {"sentence": "Requires QuickTime 3 or later.", "kinds": ["software"], "requirement": True},
    ]
    kb.findings = [_f("authored-documentation", {"path": "about.html", "requirements": hints})]
    assert [r.value for r in _documented_requirements(kb)] == ["Requires QuickTime 3 or later."]


# --- 5 + 6: runtime and file-kind names, the era-default base system ---------------------------


def test_runtime_family_narrows_flash_is_no_program_and_default_os_is_no_need() -> None:
    family = "Interpreted script (Perl / Python / Ruby / shell / Tcl / Lua)"
    kb = _fetching_kb()
    kb.findings += [
        _f("runtime", {"runtime": family, "module_id": "script_interpreter"}, target="site/a.pl"),
        _f("behavior", {"via": "code-semantics-perl"}, target="site/a.pl"),
        _f(
            "content-type",
            {"group": "executable", "label": "swf"},
            target="site/m.swf",
            source_tool="magika 1.0",
        ),
    ]
    assert specific_runtime_label(kb, family) == "Perl (interpreted script)"
    assert specific_runtime_label(kb, "Java") == "Java"
    kinds = {k for k, _n, _note in inventory(kb)}
    assert "Flash movies" in kinds and "programs" not in kinds

    kb.layers.guest.runtime = [family]
    kb.layers.host.base_os = "windows-xp"
    kb.layers.host.base_vm_rationale = "runtime-module era_os_hint → windows-xp (supply-the-engine)"
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    needs = page[page.index("4. What it needs to run") : page.index("5. What is at risk")]
    assert "Perl (interpreted script)" in needs and "Ruby" not in needs
    assert "none named by the work" in needs and "not a requirement of the work" in needs
    assert "NOT an operating system the work names" in report_fact_table(kb)


# --- 7: a file is not silently left unclassified ----------------------------------------------


def test_classify_tolerates_loose_output_and_falls_back_on_invalid_output() -> None:
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from autopsy.ai import pydanticai as p
    from autopsy.config import Settings

    calls: dict[str, int] = {"bad": 0, "good": 0}

    def bad(messages: Any, info: Any) -> ModelResponse:
        calls["bad"] += 1  # never valid: no ``kind`` / ``summary``
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"response": [{}]})])

    def good(messages: Any, info: Any) -> ModelResponse:
        calls["good"] += 1  # loose but usable: payload as a bare string, a numeric confidence
        item = {"kind": "runtime", "summary": "a CGI script", "detail": "perl", "confidence": 1}
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"response": [item]})])

    s = Settings()
    s.llm.alias_fast_fallbacks = "fast-fallback"
    r = p.PydanticAIReasoner(s)
    r._model = lambda _c, alias=None: FunctionModel(good if alias else bad)  # type: ignore[method-assign]
    out = asyncio.run(r.classify("site/a.pl", _fetching_kb()))
    assert calls["bad"] == 1 + p._CLASSIFY_OUTPUT_RETRIES and calls["good"] == 1
    assert out[0].detail == {"value": "perl"} and out[0].summary == "a CGI script"


def test_a_stubborn_network_answer_keeps_the_rest_of_the_synthesis() -> None:
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from autopsy.ai import pydanticai as p
    from autopsy.config import Settings

    def reply(messages: Any, info: Any) -> ModelResponse:
        answers = [
            {
                "question": q,
                "status": "answered-evidenced",
                "answer": _DENIAL if "internet" in q else "kept",
            }
            for q in SYNTHESIS_QUESTIONS
        ]
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {"answers": answers})])

    r = p.PydanticAIReasoner(Settings())
    r._model = lambda *_a, **_k: FunctionModel(reply)  # type: ignore[method-assign]
    kb = _fetching_kb()
    doc = asyncio.run(r.synthesize(kb, "facts", SYNTHESIS_QUESTIONS))
    assert [a.answer for a in doc.answers][:3] == ["kept"] * 3
    assert bind_network_answer(doc, kb) and _HOST in doc.answers[3].answer
