"""Synthesis answers the four questions as a CONVERSATION, and reports what does not hold up.

The failure this phase exists for: a report asserting "uncontrolled network calls" while its own
network layer said "No outbound endpoints detected". Both sentences were correctly produced by
their own phase; nothing was ever in a position to read both.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from autopsy.domain import pipeline as _pipeline
from autopsy.domain.context import seed_context
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    AnswerStatus,
    Authority,
    Confidence,
    Contradiction,
    Finding,
    IntakeReport,
    JobContext,
    Layer,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.phases.synthesis import report_fact_table
from autopsy.domain.ports import Limits


def _kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    seed_context(
        kb,
        JobContext(
            year="1994",
            network_notes="no IP network — MIDI over the serial port links the two machines",
            host_os="mac-system-7",
        ),
    )
    return kb


# --- the deterministic half ------------------------------------------------


def test_fact_table_puts_the_human_record_against_the_derived_claims() -> None:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="capability",
            layer=Layer.NETWORK,
            summary="app.rsrc: network-active binary — 9 net-operation site(s)",
            evidence="strings",
            source_tool="content-scan",
        )
    )
    table = report_fact_table(kb)
    assert "CONSERVATOR RECORD" in table
    assert "no IP network" in table
    # the three network stages are counted separately, which is what lets a judge tell them apart
    assert "network use (AUTHORITATIVE, classified from the work's code" in table
    assert "network CAPABILITY (primitives present, no endpoint): 1" in table
    # the authoritative label exists because the verdict sentence carries an older copy of the
    # same number, and four of six works had the panel report that gap as a contradiction
    assert "staleness, not a contradiction" in table


def test_fact_table_reports_what_was_not_examined() -> None:
    """Coverage limits belong next to the claims, not in a footnote nobody reads."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="path-truncated",
            layer=Layer.GUEST,
            summary="deep-read: stopped",
            detail={"phase": "deep-read", "dropped": 120, "resumable": True},
            evidence="budget",
            source_tool="finding-budget",
        )
    )
    table = report_fact_table(kb)
    assert "WHAT WAS NOT EXAMINED" in table
    assert "deep-read" in table and "120" in table
    assert "still open" in table


def test_fact_table_is_empty_handed_on_an_empty_kb() -> None:
    """No network, no year, no findings: the table says so rather than inventing sections."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    table = report_fact_table(kb)
    assert "CONSERVATOR RECORD" not in table
    assert "network use (AUTHORITATIVE, classified from the work's code" in table


# --- the conversation ------------------------------------------------------


@dataclass
class _Reasoner:
    """Answers OPEN until the researcher has replied, then EVIDENCED — the loop under test."""

    calls: int = 0
    tables: list[str] = field(default_factory=list)
    contradictions: list[Contradiction] = field(default_factory=list)

    async def synthesize(
        self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
    ):
        self.calls += 1
        self.tables.append(fact_table)
        answered = "researcher" in fact_table.lower()
        return SynthesisDoc(
            job_id=kb.job_id,
            answers=[
                SynthesisAnswer(
                    question=q,
                    status=AnswerStatus.EVIDENCED if answered else AnswerStatus.OPEN,
                    answer="because the researcher said so" if answered else "",
                    researcher_question="" if answered else f"what about: {q}",
                )
                for q in questions
            ],
            contradictions=self.contradictions,
        )


@dataclass
class _Host:
    answers: list[str]
    asked: list[str] = field(default_factory=list)
    _interactive: bool = True

    def interactive(self) -> bool:
        return self._interactive

    def ask(self, question: str) -> str | None:
        self.asked.append(question)
        return self.answers.pop(0) if self.answers else None


class _Ctx:
    def __init__(self, kb: IntakeReport, reasoner: _Reasoner, host: _Host, passes: int = 1) -> None:
        self.kb = kb
        self.reasoner = reasoner
        self._host = host
        self.progress = None
        # one pass by default so the conversation assertions count rounds, not draws; the union
        # behaviour has its own test below
        self.limits = Limits(synthesis_passes=passes)

    @property
    def ask(self):
        return self._host.ask if self._host.interactive() else None


def _run(kb: IntakeReport, reasoner: _Reasoner, host: _Host) -> None:
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, host)))


def test_open_answers_are_put_to_the_researcher_and_reasked() -> None:
    """The point of the phase: a gap becomes a question, the reply becomes evidence, and the
    questions are answered again WITH the reply in the table."""
    kb, reasoner = _kb(), _Reasoner()
    host = _Host(answers=["it ran the NY variant"] * len(SYNTHESIS_QUESTIONS))

    _run(kb, reasoner, host)

    assert host.asked, "no gap was put to the researcher"
    assert reasoner.calls == 2, "the questions were not re-answered after the reply"
    assert "researcher" in reasoner.tables[1], "the reply was not in the rebuilt fact table"
    assert kb.synthesis is not None
    assert all(a.status is AnswerStatus.EVIDENCED for a in kb.synthesis.answers)
    assert kb.synthesis.rounds == 1


def test_researcher_replies_enter_the_kb_as_human_authority() -> None:
    kb, reasoner = _kb(), _Reasoner()
    _run(kb, reasoner, _Host(answers=["the calibration file is settings3&4"] * 4))

    replies = [f for f in kb.findings if f.source_tool.startswith("synthesis")]
    assert replies
    assert all(f.authority is Authority.HUMAN for f in replies)


def test_headless_leaves_the_questions_open_and_carrying_their_questions() -> None:
    """No researcher: the honest record is an open question with the ask attached — not a
    confident answer and not a blank."""
    kb, reasoner = _kb(), _Reasoner()
    host = _Host(answers=[], _interactive=False)

    _run(kb, reasoner, host)

    assert host.asked == []
    assert reasoner.calls == 1
    assert kb.synthesis is not None
    assert all(a.status is AnswerStatus.OPEN for a in kb.synthesis.answers)
    assert all(a.researcher_question for a in kb.synthesis.answers)


def test_silence_stops_the_loop_instead_of_asking_into_the_void() -> None:
    kb, reasoner = _kb(), _Reasoner()
    host = _Host(answers=[])  # interactive, but nobody replies

    _run(kb, reasoner, host)

    assert host.asked, "it should have tried once"
    assert reasoner.calls == 1, "it kept asking with nobody answering"
    assert kb.synthesis.rounds == 0


def test_contradictions_become_findings() -> None:
    """A contradiction has to reach the report and the gate, not sit in a field nobody reads."""
    kb = _kb()
    reasoner = _Reasoner(
        contradictions=[
            Contradiction(
                topic="network",
                claim_a="understand.md claims runtime-computed endpoints",
                claim_b="the conservator recorded no IP network",
                believed="the conservator record",
            )
        ]
    )
    _run(kb, reasoner, _Host(answers=["yes"] * 4))

    flagged = [f for f in kb.findings if f.kind == "report-contradiction"]
    assert len(flagged) == 1
    assert "no IP network" in flagged[0].summary
    assert flagged[0].detail["topic"] == "network"


def test_rounds_are_bounded() -> None:
    """A researcher who answers everything on a pathological bundle still terminates."""

    @dataclass
    class _AlwaysOpen(_Reasoner):
        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    SynthesisAnswer(
                        question=q, status=AnswerStatus.OPEN, researcher_question="still unclear"
                    )
                    for q in questions
                ],
            )

    kb = _kb()
    kb.budgets.max_rounds = 2
    reasoner = _AlwaysOpen()
    _run(kb, reasoner, _Host(answers=["more"] * 50))

    assert reasoner.calls == 1 + kb.budgets.max_rounds
    assert kb.synthesis.rounds == kb.budgets.max_rounds


def test_stub_reasoner_reports_open_not_silence() -> None:
    """With no model wired, every question is OPEN. An empty answer list would read as
    'nothing to report', which is the one thing it must not imply."""
    from autopsy.ai.pydanticai import StubReasoner

    kb = _kb()
    doc = asyncio.run(StubReasoner().synthesize(kb, "", SYNTHESIS_QUESTIONS))
    assert len(doc.answers) == len(SYNTHESIS_QUESTIONS)
    assert all(a.status is AnswerStatus.OPEN for a in doc.answers)


def test_the_four_questions_are_the_contract() -> None:
    assert len(SYNTHESIS_QUESTIONS) == 4
    assert any("do" in q for q in SYNTHESIS_QUESTIONS)
    assert any("run" in q for q in SYNTHESIS_QUESTIONS)
    assert any("rebuild" in q for q in SYNTHESIS_QUESTIONS)
    assert any("internet" in q for q in SYNTHESIS_QUESTIONS)


def test_confidence_import_is_used() -> None:
    """Guard the fixture imports stay honest (ruff would flag an unused one)."""
    assert Confidence.MEDIUM


def test_catalog_template_steps_are_marked_as_such() -> None:
    """A runbook step is folded from a recipe keyed on the runtime FAMILY and carries generic
    illustrations. Measured on the same fact table: a strong model read them as examples, a weaker
    one turned "e.g. sadam, CNMAT-OSC, cv.jit" into required externals for a 1994 work. Marking
    the line costs one prefix."""
    from autopsy.domain.model import Runbook, RunbookStep

    kb = _kb()
    runbook = Runbook(
        title="t",
        steps=[RunbookStep(layer=Layer.GUEST, text="Install Max at the era-matching major")],
    )
    table = report_fact_table(kb, runbook)
    assert "[CATALOG TEMPLATE, not a finding]" in table


# --- multiple passes -------------------------------------------------------


def test_contradictions_are_unioned_across_passes() -> None:
    """Contradiction-finding is sampling-limited, not capability-limited. Measured: four passes of
    ONE model over ONE unchanged fact table returned 2-4 contradictions each — the same two every
    time, six distinct across the set. A single pass reports a draw, so the phase takes several and
    unions them."""

    @dataclass
    class _Varying(_Reasoner):
        draws: list[list[Contradiction]] = field(default_factory=list)

        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            drawn = self.draws[(self.calls - 1) % len(self.draws)]
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    SynthesisAnswer(question=q, status=AnswerStatus.EVIDENCED, answer="x")
                    for q in questions
                ],
                contradictions=drawn,
            )

    kb = _kb()
    reasoner = _Varying(
        draws=[
            [
                Contradiction(
                    topic="era",
                    claim_a="the runtime label names Jitter",
                    claim_b="the year is 1994",
                    believed="the conservator record",
                )
            ],
            [
                Contradiction(
                    topic="modules",
                    claim_a="HyperCard appears in the runtime modules",
                    claim_b="nothing else in the report mentions HyperCard",
                    believed="neither — flag for review",
                )
            ],
            [  # SAME conflict, worded completely differently — the case text similarity missed
                Contradiction(
                    topic="era",
                    claim_a="Jitter was not released until 2002",
                    claim_b="this work is dated 1994 by its conservator",
                    believed="the 1994 dating",
                )
            ],
        ]
    )
    _run_ctx = _Ctx(kb, reasoner, _Host(answers=[]), passes=3)
    asyncio.run(_pipeline._synthesis(_run_ctx))

    assert reasoner.calls == 3
    found = kb.synthesis.contradictions
    assert len(found) == 2, f"expected the union minus the restatement, got {found}"
    assert {c.topic for c in found} == {"era", "modules"}


def test_a_failed_pass_does_not_lose_the_others() -> None:
    """One bad draw (a gateway 400) must not discard what the other passes found."""

    @dataclass
    class _Flaky(_Reasoner):
        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("gateway 400")
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    SynthesisAnswer(question=q, status=AnswerStatus.EVIDENCED) for q in questions
                ],
                contradictions=[Contradiction(topic=f"t{self.calls}", claim_a="a", claim_b="b")],
            )

    kb = _kb()
    reasoner = _Flaky()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]), passes=3)))

    assert reasoner.calls == 3
    assert len(kb.synthesis.contradictions) == 2


def test_panel_varies_the_model_per_pass() -> None:
    """Passes must go to DIFFERENT models when a panel is configured. Measured: four passes of one
    model found 6 distinct contradictions (2 in every run); four of another found the same 3 every
    time, and neither family found the other's. Repeating one model samples its blind spots too."""

    @dataclass
    class _PanelReasoner(_Reasoner):
        seen: list[str | None] = field(default_factory=list)

        def synthesis_panel(self) -> list[str]:
            return ["zkm/a", "zkm/b", "zkm/c"]

        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            self.seen.append(alias)
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    SynthesisAnswer(question=q, status=AnswerStatus.EVIDENCED) for q in questions
                ],
                contradictions=[
                    Contradiction(topic=str(alias), claim_a=f"only {alias}", claim_b="sees this")
                ],
            )

    kb, reasoner = _kb(), _PanelReasoner()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]), passes=1)))

    assert reasoner.seen == ["zkm/a", "zkm/b", "zkm/c"], "the panel was not used"
    assert len(kb.synthesis.contradictions) == 3, "per-model findings were not unioned"
    assert any("zkm/a" in t for t in kb.phase_trace)


def test_no_panel_falls_back_to_repeating_the_default() -> None:
    """An unconfigured deployment still gets the variance benefit, just without model diversity."""
    kb, reasoner = _kb(), _Reasoner()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]), passes=3)))
    assert reasoner.calls == 3


def test_panel_passes_run_at_once_and_fold_in_panel_order() -> None:
    """The passes are independent draws over one table: all three are in flight at once, and the
    answers still come from the later pass on a tie, as in a sequential run."""

    @dataclass
    class _Slow(_Reasoner):
        in_flight: int = 0
        peak: int = 0

        def synthesis_panel(self) -> list[str]:
            return ["zkm/a", "zkm/b", "zkm/c"]

        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
            await asyncio.sleep(0.2 if alias != "zkm/c" else 0.05)  # c finishes first
            self.in_flight -= 1
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    SynthesisAnswer(question=q, status=AnswerStatus.EVIDENCED, answer=str(alias))
                    for q in questions
                ],
                contradictions=[Contradiction(topic=str(alias), claim_a="a", claim_b="b")],
            )

    kb, reasoner = _kb(), _Slow()
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, _Host(answers=[]), passes=1)))
    assert reasoner.peak == 3, "the panel passes ran one after another"
    assert [c.topic for c in kb.synthesis.contradictions] == ["zkm/a", "zkm/b", "zkm/c"]
    # tie → the later pass (the internet answer "zkm/c" names no network use and is replaced)
    assert {a.answer for a in kb.synthesis.answers[:3]} == {"zkm/c"}
