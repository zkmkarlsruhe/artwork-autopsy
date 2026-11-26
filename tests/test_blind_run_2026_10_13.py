"""Regressions from the 2026-10-13 blind runs of four CD-ROMs (fixtures trimmed from the runs' own
records: runner logs, artifacts.json, researcher reports).

1. investigate stall: the analyst re-called ``entry candidates`` until the session was forced to
   finalize; a running total of repeats ended a working session; the stopped explorer's reasoning
   never reached the finalizer.
2. a single ``_SCSIDispatch`` in a Director projector and a HyperStudio NBA library file were
   reported as hardware "seen in the files".
3. a quoted book's publisher inside the content was listed as the CD-ROM's publisher.
4. a model's hedge about its own inference was rendered as an open question.
5. synthesis answers split into question + answer entries landed in the wrong report fields.
"""

from __future__ import annotations

from types import SimpleNamespace

from autopsy.ai.investigate import tools as tools_mod
from autopsy.ai.investigate.deps import KEEP_LAST_TOOL_TURNS, InvestigationDeps
from autopsy.ai.investigate.prompts import _finalize_prompt
from autopsy.ai.investigate.tools import graph
from autopsy.domain.enums import AnswerStatus
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    Finding,
    IntakeReport,
    JobStatus,
    Layer,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)

_CD02 = "/state/jobs/j/cd-02.zip.unpacked/WorkOneDisc1.iso.unpacked"
_CD03 = "/state/jobs/j/cd-03.zip.unpacked/WORKTWO.iso.unpacked"


def _kb(name: str = "cd-02.zip") -> IntakeReport:
    return IntakeReport(
        job_id="j", source=SourceInfo(key="local", filename=name), status=JobStatus.RUNNING
    )


# ---------------------------------------------------------------------------
# 1. investigate stall loop
# ---------------------------------------------------------------------------

_CANDS = [
    {"id": "WorkOneDisc1.iso.unpacked/Work One", "score": 9.0},
    {"id": "WorkOneDisc1.iso.unpacked/For 8 Mb RAM", "score": 9.0},
]


def _graph_ctx() -> SimpleNamespace:
    d = InvestigationDeps(kb=_kb(), roots=[])
    d.graph_accessors = {"entry_candidates": lambda: _CANDS, "get_node": lambda id: {"id": id}}
    return SimpleNamespace(deps=d)


def test_a_repeat_of_a_result_the_model_can_no_longer_see_gets_the_result_again() -> None:
    """Work one: entry candidates at step 1, again 9 minutes and dozens of calls later — by then the
    first result was stubbed out of the history, and "use that result" pointed at nothing."""
    ctx = _graph_ctx()
    cands = tools_mod.repeat_guard(graph.entry_candidates)
    node = tools_mod.repeat_guard(graph.get_node)
    assert cands(ctx) == {"untrusted": True, "result": _CANDS}
    for i in range(KEEP_LAST_TOOL_TURNS + 1):
        node(ctx, f"Files/S_{i:03d}.DIR")
    assert cands(ctx) == {"untrusted": True, "result": _CANDS}  # delivered again, not folded
    folded = cands(ctx)
    assert folded["status"] == "repeat" and "final_result" in folded["note"]


def test_repeats_between_real_reads_never_end_a_working_session(monkeypatch) -> None:
    """Work two: eight repeats over half an hour, each between fresh reads, ended the session."""
    monkeypatch.setattr(tools_mod, "KEEP_LAST_TOOL_TURNS", 10_000)  # every result still visible
    ctx = _graph_ctx()
    cands = tools_mod.repeat_guard(graph.entry_candidates)
    node = tools_mod.repeat_guard(graph.get_node)
    cands(ctx)
    for i in range(tools_mod._MAX_SHORT_CIRCUITS * 2):
        assert cands(ctx)["status"] == "repeat"
        node(ctx, f"COREENNES/stack {i}")
    assert not ctx.deps.force_finalize


def test_a_stuck_streak_still_ends_the_session() -> None:
    ctx = _graph_ctx()
    cands = tools_mod.repeat_guard(graph.entry_candidates)
    cands(ctx)
    for _ in range(tools_mod._MAX_SHORT_CIRCUITS):
        cands(ctx)
    assert ctx.deps.force_finalize


def test_a_stopped_explorer_hands_its_reasoning_to_the_finalizer() -> None:
    from autopsy.ai.investigate.tools.accumulator import think

    ctx = _graph_ctx()
    think(ctx, "Boot chain: Work One plays H_INTRO.DIR, which plays H_HOME00.DIR")  # type: ignore[arg-type]
    prompt = _finalize_prompt(ctx.deps.kb, ctx.deps, explorer_out=None)
    assert "EXPLORER REASONING" in prompt and "H_HOME00.DIR" in prompt


# ---------------------------------------------------------------------------
# 2. hardware risks need evidence the work drives a device
# ---------------------------------------------------------------------------


def _hw(path: str, target: str, bus: str, **detail: object) -> Finding:
    return Finding(
        kind="hardware",
        layer=Layer.HOST,
        summary=f"{target}: talks to a {bus}",
        detail={
            "target": target,
            "bus": bus,
            "bus_label": {"scsi": "SCSI", "serial": "serial port"}[bus],
            "platform": "mac68k",
            "devices": [],
            "device_labels": [],
            "fidelity": "x",
            **detail,
        },
        evidence="e",
        source_tool="hardware_bus (python)",
        target_path=path,
    )


def test_one_scsi_trap_in_a_projector_or_an_unused_nba_is_no_hardware() -> None:
    from autopsy.domain.graph.projection import _peripherals_from_findings, project

    kb = _kb()
    one_trap = {"traps": 1, "driver_names": [], "device_strings": []}
    kb.findings += [
        _hw(f"{_CD02}/._Work One", "Work One", "scsi", **one_trap),
        _hw(f"{_CD02}/._For 8 Mb RAM", "For 8 Mb RAM", "scsi", **one_trap),
        _hw(
            f"{_CD03}/NBAs/._VboxL",
            "VboxL",
            "serial",
            traps=0,
            driver_names=[".AIn", ".AOut", ".BIn", ".BOut"],
            device_strings=["NBA VboxL failed to initialize serial port driver."],
        ),
        Finding(
            kind="format",
            layer=Layer.GUEST,
            summary="VboxL: Mac file type 'NBAs' / creator 'HSTU'",
            detail={"type_code": "NBAs", "creator_code": "HSTU"},
            evidence="e",
            source_tool="mac_resource (python/struct)",
            target_path=f"{_CD03}/NBAs/VboxL",
        ),
        # the installation case: the work's own externals call the SCSI Manager seven times
        _hw("/b/bp/._ext_a", "ext_a", "scsi", traps=7, driver_names=[], device_strings=[]),
    ]
    assert _peripherals_from_findings(kb) == ["SCSI (used by ext_a)"]
    project(kb)
    observed = [r.note for r in kb.fidelity_risks if r.basis == "observed"]
    assert [n for n in observed if "SCSI" in n or "serial" in n] == ["SCSI, used by ext_a: x"]


# ---------------------------------------------------------------------------
# 3. publisher lines from the credits page only
# ---------------------------------------------------------------------------


def _clue(value: str, member: str, quote: str, role: str) -> dict[str, str]:
    return {
        "value": value,
        "source": "Director text member",
        "member": f"WorkOneDisc1.iso.unpacked/Files/{member}",
        "quote": quote,
        "role": role,
    }


def test_a_quoted_books_publisher_is_not_the_works() -> None:
    from autopsy.report.researcher import _identity_rows

    kb = _kb()
    nai = "The Example Design Institute (Ontwerpinstituut)"
    kb.findings.append(
        Finding(
            kind="identity-clues",
            layer=Layer.GUEST,
            summary="identity clues",
            detail={
                "publishers": [
                    _clue(nai, "A_BOUT.DIR", f"Publisher / {nai}", "Publisher"),
                    _clue(
                        "Books",
                        "S_HEI150.DIR",
                        "translation published by Penguin / Books.",
                        "translation published by Penguin",
                    ),
                ],
                "credits": [
                    _clue(
                        "Studio Alpha Interactive Publishing, Amsterdam",
                        "A_BOUT.DIR",
                        "Concept, Editing, Design & Production / Studio Alpha Interactive "
                        "Publishing, Amsterdam",
                        "Concept, Editing, Design & Production",
                    ),
                    _clue("Jules Marshall, Arie Altena", "A_BOUT.DIR", "x", "Editing"),
                    _clue(
                        "Kyoto Shoin",
                        "C_ONF000.DIR",
                        "published by Kyoto Shoin in 1993, ISBN 4-7636-3218-3",
                        "published by",
                    ),
                    _clue(
                        "Penguin",
                        "S_HEI150.DIR",
                        "translation published by Penguin",
                        "published by",
                    ),
                ],
            },
            evidence="e",
            source_tool="identity_clues",
        )
    )
    assert [v for v, _s, _c in _identity_rows(kb)["publisher"]] == [nai]


def test_without_a_credits_page_a_name_fragment_is_still_dropped() -> None:
    from autopsy.report.researcher import _work_publishers

    frag = _clue("Books", "S_HEI150.DIR", "q", "translation published by Penguin")
    real = _clue("Penguin", "S_HEI150.DIR", "q", "published by")
    assert _work_publishers([frag, real], "") == [real]


# ---------------------------------------------------------------------------
# 4. a model's hedge is no open question
# ---------------------------------------------------------------------------


def test_a_hedge_about_the_inference_is_not_asked() -> None:
    from autopsy.report.researcher import assumption_question

    hedge = (
        "The sequence of operations is inferred from the presence of interactive multimedia "
        "elements and the typical structure of such applications. The exact sequence of "
        "interactions and transitions is not detailed in the provided information."
    )
    assert assumption_question(hedge) == ""
    assert (
        assumption_question("The intro plays once before the home screen.")
        == "Is it right that the intro plays once before the home screen?"
    )


# ---------------------------------------------------------------------------
# 5. each answer under its own question
# ---------------------------------------------------------------------------

_CD01_SPLIT = [
    ("What does the artwork do?", ""),
    (
        "1",
        "The bundle is a classic Mac Director movie that fetches data from www.artist-example.org.",
    ),
    ("How does it work, and how does it run — its sequence over time?", ""),
    ("2", "1. The ISO is mounted on Mac OS 9. 2. A user double-clicks a projector."),
    ("What are the technical details needed to rebuild it?", ""),
    ("3", "A Classic Mac OS 9 environment and the Director runtime."),
    ("What parts of the internet must be reconstructed for it to run?", ""),
    ("4", "The work fetches data from the host www.artist-example.org at runtime."),
]


def _split_doc() -> SynthesisDoc:
    return SynthesisDoc(
        job_id="j",
        answers=[
            SynthesisAnswer(question=q, status=AnswerStatus.ASSUMED, answer=a)
            for q, a in _CD01_SPLIT
        ],
    )


def test_split_question_and_answer_entries_align_to_the_four_questions() -> None:
    from autopsy.domain.phases.synthesis import align_answers

    doc = align_answers(_split_doc())
    assert [a.question for a in doc.answers] == list(SYNTHESIS_QUESTIONS)
    assert (
        "artist-example.org" in doc.answers[0].answer
        and "Director runtime" in doc.answers[2].answer
    )
    assert doc.answers[3].answer.startswith("The work fetches")


def test_the_report_shows_a_stored_split_record_under_the_right_titles() -> None:
    from autopsy.report.researcher import brief_html

    kb = _kb("cd-01.zip")
    kb.synthesis = _split_doc()
    out = brief_html(kb)
    does = out.split("<h3>What the work does</h3>")[1].split("<h3>")[0]
    net = out.split("<h3>Does it need the internet?</h3>")[1]
    assert "Not known yet" not in does and "Director movie" in does
    assert "double-clicks" not in net


def test_the_validator_sends_back_a_split_or_off_topic_answer_set() -> None:
    from autopsy.domain.network_profile import classify_network_use
    from autopsy.domain.phases.synthesis import answer_faults, network_wording_fault

    kb = _kb("cd-01.zip")
    use = classify_network_use(kb)
    assert any("one per question" in f for f in answer_faults(_split_doc(), kb, use))
    steps = "1. The ISO is mounted on Mac OS 9. 2. A user double-clicks a projector."
    assert network_wording_fault(steps, kb, use)
