"""Unknowns are objects with a status (open / partial / answered) that carries across analyst
sessions: recorded via ``record_unknown`` (or ``note_finding(kind="unknown")``), resolved with
citations via ``resolve_unknown``, seeded into the next session, and filtered out of its prompt once
answered. Legacy manifests (unknowns as plain strings) load unchanged."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from jinja2 import Environment, FileSystemLoader, select_autoescape

from autopsy.ai.investigate import (
    InvestigationDeps,
    _InvestigationOutput,
    _partial_report,
    _to_report,
    note_finding,
    record_unknown,
    resolve_unknown,
)
from autopsy.ai.investigate.prompts import _finalize_prompt, _user_prompt
from autopsy.ai.investigate.report import _carried_unknowns
from autopsy.ai.investigate.tools.accumulator import _twin_unknown
from autopsy.domain.model import IntakeReport, InvestigationReport, SourceInfo, Unknown
from autopsy.domain.summary import build_report_summary
from autopsy.report.report_html import _unknown_li

_TPL = Path(__file__).resolve().parents[1] / "src" / "autopsy" / "web" / "templates"
#: The unknowns of the P3 bench run 2 (2026-10-15, follow-up session on a CD-ROM work): four
#: carried questions set answered, two of them by prose only, one near-duplicate, one session note.
_RUN2 = Path(__file__).resolve().parent / "data" / "run2-unknowns.json"


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


def _ctx(tmp_path: Path, kb: IntakeReport | None = None) -> SimpleNamespace:
    (tmp_path / "main.ls").write_text("on startMovie\n  getNetText(url)\nend\n")
    return SimpleNamespace(
        deps=InvestigationDeps(kb=kb or _kb(), roots=[("bundle", tmp_path.resolve())])
    )


def test_legacy_string_unknowns_load_as_open() -> None:
    inv = InvestigationReport.model_validate({"unknowns": ["is the API dead?"]})
    assert inv.unknowns == [Unknown(question="is the API dead?")]
    assert inv.unknowns[0].status == "open"
    kb = IntakeReport.model_validate_json(
        _kb().model_copy(update={"investigation": inv}).model_dump_json()
    )
    assert kb.investigation is not None and kb.investigation.unknowns == inv.unknowns


def test_note_finding_unknown_forwards_to_record_unknown(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    assert note_finding(ctx, "unknown", "what does blob.bin do?") == "noted"
    assert note_finding(ctx, "risk", "not an unknown") == "noted"
    assert [u.question for u in ctx.deps.unknowns] == ["what does blob.bin do?"]
    assert record_unknown(ctx, "what does blob.bin do?") == "already recorded"


def test_resolve_unknown_needs_citation_and_a_known_question(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    record_unknown(ctx, "Which host does main.ls fetch?", "revival needs it", "read main.ls")
    assert "needs at least one citation" in resolve_unknown(ctx, "Which host", "answered")
    assert "status must be" in resolve_unknown(ctx, "Which host", "done", ["bundle:main.ls:2"])
    missing = resolve_unknown(ctx, "no such question", "partial")
    assert isinstance(missing, dict) and next(iter(missing)) == "untrusted"
    assert missing["open_unknowns"] == ["Which host does main.ls fetch?"]
    assert resolve_unknown(ctx, "which HOST", "answered", ["bundle:main.ls:2"]) == "updated"
    u = ctx.deps.unknowns[0]
    assert (u.status, u.answered_by, u.next_lead) == (
        "answered",
        ["bundle:main.ls:2"],
        "read main.ls",
    )


def test_report_grounds_answered_by_and_downgrades_unbacked_answers(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    record_unknown(ctx, "Which host does main.ls fetch?")
    resolve_unknown(ctx, "Which host", "answered", ["bundle:main.ls:2"])
    out = _InvestigationOutput(
        unknowns=[
            "a plain string from a weak model",
            "Which host does main.ls fetch?",  # bare restatement must not reopen it
            {"question": "Is the CD key checked?", "status": "answered", "answered_by": ["x:9"]},
        ]
    )
    report = _to_report(out, ctx.deps, steps=1, model_name="test")
    by_q = {u.question: u for u in report.unknowns}
    host = by_q["Which host does main.ls fetch?"]
    assert (host.status, host.answered_by) == ("answered", ["bundle:main.ls:2"])
    assert by_q["a plain string from a weak model"].status == "open"
    faked = by_q["Is the CD key checked?"]
    assert (faked.status, faked.answered_by) == ("partial", [])
    assert "x:9" in report.grounding["citations_hallucinated"]


def test_status_carries_into_the_next_session(tmp_path: Path) -> None:
    kb = _kb()
    kb.investigation = InvestigationReport(
        unknowns=[
            Unknown(question="open one"),
            Unknown(question="settled", status="answered", answered_by=["bundle:main.ls:2"]),
            Unknown(question="session incomplete: gateway down"),
        ]
    )
    carried = _carried_unknowns(kb)
    assert [u.question for u in carried] == ["open one", "settled"]
    ctx = _ctx(tmp_path, kb)
    ctx.deps.unknowns = carried
    resolve_unknown(ctx, "open one", "partial", ["bundle:main.ls:1"])
    report = _partial_report(ctx.deps, "died")
    by_q = {u.question: u for u in report.unknowns}
    assert by_q["open one"].status == "partial"
    # a citation grounded in the prior session is not re-checked against this session's reads
    assert by_q["settled"].answered_by == ["bundle:main.ls:2"]
    # the death is meta: grounding carries it, the unknowns do not
    assert "session incomplete: died" not in by_q and report.grounding["died"] == "died"


def test_prompts_hide_answered_unknowns() -> None:
    kb = _kb()
    kb.investigation = InvestigationReport(
        unknowns=[Unknown(question="still open?"), Unknown(question="settled?", status="answered")]
    )
    deps = InvestigationDeps(kb=kb, roots=[])
    prompt = _user_prompt(kb, deps)
    assert "still open?" in prompt and "settled?" not in prompt
    deps.unknowns = [Unknown(question="still open?", status="partial")]
    assert "RECORDED UNKNOWNS" in _finalize_prompt(kb, deps, None)
    assert "[partial] still open?" in _finalize_prompt(kb, deps, None)


def test_reports_show_question_status_and_citations() -> None:
    u = Unknown(question="Which <host>?", status="answered", answered_by=["bundle:main.ls:2"])
    li = _unknown_li(u)
    assert "Which &lt;host&gt;?" in li and "[answered]" in li and "bundle:main.ls:2" in li
    kb = _kb()
    kb.investigation = InvestigationReport(unknowns=[u, Unknown(question="open?")])
    assert [x.question for x in build_report_summary(kb).unknowns] == ["open?"]
    env = Environment(loader=FileSystemLoader(str(_TPL)), autoescape=select_autoescape())
    tpl = env.get_template("_report.html")
    base = {"status": "done", "job_id": "j", "runbook": None, "suggestions": None}
    for unknowns in ([u.model_dump()], ["legacy string unknown"]):
        manifest = {"investigation": {"what_it_is": "x", "unknowns": unknowns}}
        html = tpl.render(manifest=manifest, **base)
        assert ("bundle:main.ls:2" in html and ">answered<" in html) or (
            "legacy string unknown" in html
        )


def test_answered_needs_a_line_citation_prose_becomes_a_note(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    record_unknown(ctx, "Which host does main.ls fetch?")
    prose = 'bundle:main.ls: "getNetText(url)" fetches the host'
    reply = resolve_unknown(ctx, "Which host", "answered", [prose])
    assert isinstance(reply, dict) and reply["status"] == "updated as partial"
    u = ctx.deps.unknowns[0]
    assert (u.status, u.answered_by, u.notes) == ("partial", [], [prose])
    # a line locator into a file that does not exist is no answer either
    reply = resolve_unknown(ctx, "Which host", "answered", ["bundle:ghost.ls:3"])
    assert reply["status"] == "updated as partial"
    assert reply["citations_not_found"] == ["bundle:ghost.ls:3"]
    assert resolve_unknown(ctx, "Which host", "answered", ["bundle:main.ls:2"]) == "updated"
    u = ctx.deps.unknowns[0]
    assert u.status == "answered" and "bundle:main.ls:2" in u.answered_by
    report = _partial_report(ctx.deps, "died")
    host = report.unknowns[0]
    # the report keeps the real locator, drops + counts the ghost, keeps the prose as a note
    assert (host.status, host.answered_by, host.notes) == (
        "answered",
        ["bundle:main.ls:2"],
        [prose],
    )
    assert report.grounding["citations_hallucinated"] == ["bundle:ghost.ls:3"]


def test_report_downgrades_a_prose_only_answer_to_partial(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    out = _InvestigationOutput(
        unknowns=[
            {
                "question": "Which runtime path is primary?",
                "status": "answered",
                "answered_by": ["unpacked:Read Me.pdf: SYSTEM REQUIREMENTS states OS X 10.4.11+"],
            }
        ]
    )
    report = _to_report(out, ctx.deps, steps=1, model_name="test")
    u = report.unknowns[0]
    assert (u.status, u.answered_by) == ("partial", [])
    assert u.notes == ["unpacked:Read Me.pdf: SYSTEM REQUIREMENTS states OS X 10.4.11+"]
    assert report.grounding["citations_hallucinated"] == []  # prose is unverified, not invented
    assert "unverified notes: unpacked:Read Me.pdf" in _unknown_li(u)


def test_session_notes_are_never_unknowns_and_legacy_ones_move_to_grounding() -> None:
    legacy = {
        "unknowns": [
            "3 investigation citation(s) failed grounding — no file matches them — and were dropped",
            {"question": "session incomplete: gateway down", "status": "open"},
            "is the API dead?",
        ],
        "grounding": {"citations_hallucinated": ["x:1"]},
    }
    inv = InvestigationReport.model_validate(legacy)
    assert [u.question for u in inv.unknowns] == ["is the API dead?"]
    assert inv.grounding["citations_hallucinated"] == ["x:1"]
    assert len(inv.grounding["session_notes"]) == 2
    # a re-load keeps them where they are (no duplication into session_notes)
    again = InvestigationReport.model_validate_json(inv.model_dump_json())
    assert again.grounding["session_notes"] == inv.grounding["session_notes"]
    # the web report renders the raw manifest dict: a legacy session note is not listed there
    env = Environment(loader=FileSystemLoader(str(_TPL)), autoescape=select_autoescape())
    html = env.get_template("_report.html").render(
        manifest={"investigation": {"what_it_is": "x", "unknowns": legacy["unknowns"]}},
        status="done",
        job_id="j",
        runbook=None,
        suggestions=None,
    )
    assert "is the API dead?" in html
    assert "failed grounding" not in html and "session incomplete" not in html


def test_run2_near_duplicate_is_folded_distinct_questions_are_not(tmp_path: Path) -> None:
    run2 = [Unknown.model_validate(u) for u in json.loads(_RUN2.read_text())]
    conflict, execution = run2[3], run2[4]
    assert conflict.question.startswith("Platform conflict")
    assert execution.question.startswith("Platform execution path")
    assert _twin_unknown(execution.question, run2[:4]) == conflict
    # none of the other run-2 questions restates another
    for i, u in enumerate(run2[:4]):
        assert _twin_unknown(u.question, [v for j, v in enumerate(run2[:4]) if j != i]) is None
    distinct = [
        "Which host does main.ls fetch?",
        "Which host does intro.ls fetch?",
        "Which port does main.ls open?",
        "Network fetch in main.ls: which host does the getNetText call in the startup handler "
        "contact when the user clicks the map?",
        "Network fetch in intro.ls: which host does the getNetText call in the startup handler "
        "contact when the user clicks the map?",
        "Which runtime path is primary: the OS X Carbon player or Classic 68k?",
    ]
    for i, q in enumerate(distinct):
        others = [Unknown(question=o) for j, o in enumerate(distinct) if j != i]
        assert _twin_unknown(q, others) is None, q
    # record_unknown points the model at the existing one instead of adding
    ctx = _ctx(tmp_path)
    ctx.deps.unknowns = [conflict]
    reply = record_unknown(ctx, execution.question, execution.why_it_matters)
    assert isinstance(reply, dict) and next(iter(reply)) == "untrusted"
    assert reply["existing_question"] == conflict.question
    assert reply["existing_status"] == "answered" and "resolve_unknown" in reply["how_to_update"]
    assert ctx.deps.unknowns == [conflict]


def test_run2_replay_through_report_grounding(tmp_path: Path) -> None:
    """Replay of run 2: the four carried questions plus the session-2 output. Carried citations
    stay as they are; a new prose-only answer drops to partial; the near-duplicate folds into the
    question it restates; the session note does not reach the unknowns."""
    run2 = json.loads(_RUN2.read_text())
    kb = _kb()
    kb.investigation = InvestigationReport.model_validate({"unknowns": run2[:4]})
    ctx = _ctx(tmp_path, kb)
    ctx.deps.unknowns = _carried_unknowns(kb)
    fresh = {  # a new question, answered the way run 2 answered #3: prose, no line
        "question": "Which stack is the entry: HOME STACK?",
        "status": "answered",
        "answered_by": [
            'shipped documentation Read Me.pdf: "double-click on the icon HOME STACK"',
            "Read Me.pdf: publisher authority identifies HOME STACK as entry",
        ],
    }
    out = _InvestigationOutput(unknowns=[*run2[4:], fresh])
    report = _to_report(out, ctx.deps, steps=1, model_name="test")
    qs = [u.question for u in report.unknowns]
    assert len(qs) == 5 and not any("failed grounding" in q for q in qs)
    assert not any(q.startswith("Platform execution path") for q in qs)
    by_q = {u.question: u for u in report.unknowns}
    platform = by_q[run2[3]["question"]]
    assert platform.status == "answered"  # carried, not re-validated
    assert platform.why_it_matters == run2[4]["why_it_matters"]  # the restatement's detail kept
    entry = by_q["Which stack is the entry: HOME STACK?"]
    assert entry.status == "partial" and entry.answered_by == [] and len(entry.notes) == 2
