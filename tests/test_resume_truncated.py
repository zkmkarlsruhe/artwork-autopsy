"""A truncated path is offered back to the researcher, and the phase they pick runs again.

The per-phase budget stops one phase following a path forever. That is right by default and wrong
whenever the cut path was the interesting one — and only a human can tell those apart. So the
decision goes to them, and "yes" re-runs that one phase with a second budget.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest

from autopsy.domain import pipeline as _pipeline
from autopsy.domain.model import Authority, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.findings import _add_findings


@dataclass
class _Host:
    """Minimal SessionHost stand-in: the researcher's answers, in order."""

    answers: list[str]
    asked: list[str] = field(default_factory=list)
    _interactive: bool = True

    def interactive(self) -> bool:
        return self._interactive

    def ask(self, question: str) -> str | None:
        self.asked.append(question)
        return self.answers.pop(0) if self.answers else None


def _kb_with_truncation(phase: str = "deep-read", dropped: int = 120) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(
        Finding(
            kind="path-truncated",
            layer=Layer.GUEST,
            summary=f"{phase}: stopped after 8000 finding(s)",
            detail={
                "phase": phase,
                "dropped": dropped,
                "budget": 8000,
                "sample": ["m/one", "m/two"],
                "resumable": True,
            },
            evidence=f"per-phase finding budget reached in {phase}",
            source_tool="finding-budget",
        )
    )
    return kb


class _Ctx:
    """Only the attributes ``_resume_truncated`` touches."""

    def __init__(self, kb: IntakeReport, host: _Host) -> None:
        self.kb = kb
        self._host = host

    @property
    def ask(self):
        return self._host.ask if self._host.interactive() else None


def test_researcher_yes_grants_budget_and_reruns_the_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    kb = _kb_with_truncation()
    host = _Host(answers=["yes, follow it"])
    ran: list[str] = []

    async def _fake_deep_read(ctx) -> None:
        ran.append("deep-read")

    plan = [p for p in _pipeline._pipeline_plan() if p.name == "deep-read"]
    monkeypatch.setattr(
        _pipeline,
        "_pipeline_plan",
        lambda: [
            plan[0].__class__(
                "deep-read", _fake_deep_read, reads=plan[0].reads, writes=plan[0].writes
            )
        ],
    )

    asyncio.run(_pipeline._resume_truncated(_Ctx(kb, host)))

    assert ran == ["deep-read"], "the phase the researcher chose was not re-run"
    assert kb.findings_budget_bonus["deep-read"] > 0
    answer = next(f for f in kb.findings if f.kind == "researcher-answer")
    assert answer.authority is Authority.HUMAN
    trunc = next(f for f in kb.findings if f.kind == "path-truncated")
    assert trunc.detail["resumed"] == "resumed"


def test_researcher_no_closes_it_without_rerunning(monkeypatch: pytest.MonkeyPatch) -> None:
    kb = _kb_with_truncation()
    host = _Host(answers=["no, that is runtime noise"])
    ran: list[str] = []

    async def _fake(ctx) -> None:
        ran.append("x")

    plan = [p for p in _pipeline._pipeline_plan() if p.name == "deep-read"]
    monkeypatch.setattr(
        _pipeline,
        "_pipeline_plan",
        lambda: [plan[0].__class__("deep-read", _fake, reads=plan[0].reads, writes=plan[0].writes)],
    )

    asyncio.run(_pipeline._resume_truncated(_Ctx(kb, host)))

    assert ran == []
    assert "deep-read" not in kb.findings_budget_bonus
    assert "declined" in kb.findings[0].detail["resumed"]


def test_headless_leaves_the_truncation_open() -> None:
    """No researcher attached: nothing is resumed AND nothing is quietly closed. An open
    truncation in the report is the honest state."""
    kb = _kb_with_truncation()
    host = _Host(answers=[], _interactive=False)

    asyncio.run(_pipeline._resume_truncated(_Ctx(kb, host)))

    assert host.asked == []
    assert not kb.findings[0].detail.get("resumed")
    assert any("left OPEN" in t for t in kb.phase_trace)


def test_pre_plan_phase_is_reported_not_offered() -> None:
    """``static-1`` runs before the plan against a freshly staged workspace — re-running it means
    re-unpacking the bundle, a different decision. It must not be offered as a cheap resume."""
    kb = _kb_with_truncation(phase="static-1")
    host = _Host(answers=["yes"])

    asyncio.run(_pipeline._resume_truncated(_Ctx(kb, host)))

    assert host.asked == []
    assert kb.findings[0].detail["resumed"] == "not-resumable"


def test_a_resumed_phase_cannot_double_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-running a phase is only safe because the fold is content-deduped."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    monkeypatch.setattr(_pipeline, "_DEFAULT_MAX_FINDINGS", 100)
    batch = [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"s{i}",
            evidence="e",
            source_tool="t",
            target_path=f"m/{i}",
        )
        for i in range(10)
    ]
    assert _add_findings(kb, batch, phase="deep-read") == 10
    assert _add_findings(kb, batch, phase="deep-read") == 0
    assert kb.findings_by_phase["deep-read"] == 10
