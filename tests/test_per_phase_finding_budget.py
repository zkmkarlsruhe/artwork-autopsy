"""The finding budget binds per PHASE, and a hit budget is a resumable lead.

Measured on two real bundles before this change: ``static-1`` alone folded 8001 and 8002 findings
into an 8000 KB-wide cap, so every later phase spent the run living off the identity exemption.
A cap meant to stop ONE phase following a path forever instead rewarded whichever phase ran first.
"""

from __future__ import annotations

import pytest

from autopsy.domain import pipeline as _pipeline
from autopsy.domain.model import (
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.phases.findings import _add_findings


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


@pytest.fixture
def small_cap(monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(_pipeline, "_DEFAULT_MAX_FINDINGS", 10)
    return 10


def _bulk(n: int, offset: int = 0) -> list[Finding]:
    return [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"s{i + offset}",
            evidence="e",
            source_tool="t",
            target_path=f"m/{i + offset}",
        )
        for i in range(n)
    ]


def test_one_phase_cannot_spend_another_phases_budget(kb: IntakeReport, small_cap: int) -> None:
    """The regression that motivated this: a front-running enumerator starving the interpreters."""
    assert _add_findings(kb, _bulk(25), phase="static-1") == small_cap
    assert _add_findings(kb, _bulk(25, 100), phase="code-semantics") == small_cap
    assert kb.findings_by_phase == {"static-1": small_cap, "code-semantics": small_cap}


def test_truncation_is_recorded_as_a_resumable_finding(kb: IntakeReport, small_cap: int) -> None:
    """A budget hit must say WHICH path stopped and roughly how much is left, so synthesis can put
    it to the researcher as a decision instead of burying it in a log line."""
    _add_findings(kb, _bulk(25), phase="deep-read")
    trunc = [f for f in kb.findings if f.kind == "path-truncated"]
    assert len(trunc) == 1
    assert trunc[0].detail["phase"] == "deep-read"
    assert trunc[0].detail["dropped"] >= 15
    assert trunc[0].detail["resumable"] is True
    assert trunc[0].detail["sample"], "no sample — nothing to resume from"


def test_one_truncation_record_per_phase(kb: IntakeReport, small_cap: int) -> None:
    """Repeated over-budget batches raise the count instead of littering the KB."""
    _add_findings(kb, _bulk(25), phase="deep-read")
    _add_findings(kb, _bulk(25, 500), phase="deep-read")
    trunc = [f for f in kb.findings if f.kind == "path-truncated"]
    assert len(trunc) == 1
    assert trunc[0].detail["dropped"] >= 40


def test_human_authority_folds_past_an_exhausted_phase(kb: IntakeReport, small_cap: int) -> None:
    """The researcher's answer is the least re-derivable input; a budget aimed at the most
    re-derivable one must not evict it."""
    _add_findings(kb, _bulk(25), phase="investigate")
    answer = Finding(
        kind="researcher-answer",
        layer=Layer.GUEST,
        summary="the NY variant is the installed one",
        evidence="answered by the researcher in the job chat",
        source_tool="ask_researcher (human-in-the-loop)",
        confidence=Confidence.MEDIUM,
        authority=Authority.HUMAN,
    )
    assert _add_findings(kb, [answer], phase="investigate") == 1


def test_global_ceiling_still_guards_a_runaway(kb: IntakeReport, small_cap: int) -> None:
    """Per-phase budgets must not add up to no limit at all."""
    for i in range(12):
        _add_findings(kb, _bulk(30, i * 1000), phase=f"phase-{i}")
    assert len(kb.findings) <= small_cap * 4 + 20  # ceiling + the per-phase truncation records


def test_the_cap_warning_is_logged_once_per_job_and_phase(
    kb: IntakeReport, small_cap: int, caplog: pytest.LogCaptureFixture
) -> None:
    """A capped phase keeps folding batches; the warning said so for every batch (1751 lines in one
    verify run). Once per job and phase, the count stays in the truncation record."""
    import logging

    kb.job_id = "job-cap-once"
    with caplog.at_level(logging.WARNING, logger="autopsy.domain.phases.findings"):
        for i in range(5):
            _add_findings(kb, _bulk(25, 100 * i), phase="static-1")
    assert sum("finding cap" in r.getMessage() for r in caplog.records) == 1
    trunc = next(f for f in kb.findings if f.kind == "path-truncated")
    assert trunc.detail["dropped"] == 5 * 25 - small_cap
