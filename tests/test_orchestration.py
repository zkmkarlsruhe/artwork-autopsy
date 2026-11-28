"""Engine + plan-validation self-checks for the intra-job scheduler (domain/orchestration/)."""

from __future__ import annotations

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import IntakeReport, JobStatus, SourceInfo
from autopsy.domain.orchestration import (
    Phase,
    PhaseCtx,
    PipelineCancelled,
    PlanError,
    run_plan,
    validate_plan,
)
from autopsy.domain.ports import NullSessionHost


class _CancelAfter(NullSessionHost):
    """Headless host that reports cancelled once ``n`` cancel-checks have passed."""

    def __init__(self, n: int) -> None:
        super().__init__()
        self._left = n

    def cancelled(self) -> bool:
        if self._left <= 0:
            return True
        self._left -= 1
        return False


def _ctx(host: NullSessionHost | None = None) -> PhaseCtx:
    kb = IntakeReport(
        job_id="t",
        source=SourceInfo(key="local", filename="t.zip"),
        status=JobStatus.RUNNING,
    )
    return PhaseCtx(
        kb=kb,
        workspace=None,  # unused by these phases
        limits=None,
        host=host or NullSessionHost(),
        reasoner=None,
        storage=None,
        analysis=STATIC_ANALYSIS,
    )


def _mark(name: str) -> Phase:
    return Phase(name=name, run=lambda ctx: ctx.emit(name))


@pytest.mark.asyncio
async def test_runs_phases_in_order() -> None:
    ctx = _ctx()
    kb = await run_plan([_mark("a"), _mark("b"), _mark("c")], ctx)
    assert list(kb.phase_trace) == ["a", "b", "c"]


@pytest.mark.asyncio
async def test_awaits_async_phase_bodies() -> None:
    async def slow(ctx: PhaseCtx) -> None:
        ctx.emit("async")

    ctx = _ctx()
    kb = await run_plan([_mark("sync"), Phase("async", slow)], ctx)
    assert list(kb.phase_trace) == ["sync", "async"]


@pytest.mark.asyncio
async def test_cancel_stops_between_phases() -> None:
    # cancelled becomes true before the 2nd phase → only the first runs, PARTIAL propagates.
    ctx = _ctx(_CancelAfter(1))
    with pytest.raises(PipelineCancelled):
        await run_plan([_mark("first"), _mark("second"), _mark("third")], ctx)
    assert list(ctx.kb.phase_trace) == ["first"]


@pytest.mark.asyncio
async def test_cancel_inside_the_last_phase_still_marks_the_run_cancelled() -> None:
    # a per-item loop breaks on the stop and its phase returns normally; with no next boundary the
    # engine's closing check must still raise, or the run reads as complete.
    ctx = _ctx(_CancelAfter(1))
    with pytest.raises(PipelineCancelled):
        await run_plan([_mark("only")], ctx)
    assert list(ctx.kb.phase_trace) == ["only"]


def test_validate_accepts_valid_topological_order() -> None:
    plan = [
        Phase("static", lambda c: None, writes=frozenset({"findings", "entry_point"})),
        Phase(
            "graph",
            lambda c: None,
            reads=frozenset({"findings", "entry_point"}),
            writes=frozenset({"run_graph"}),
        ),
        Phase(
            "deep-read",
            lambda c: None,
            reads=frozenset({"run_graph"}),
            writes=frozenset({"findings"}),
        ),  # accretion of an already-established field
    ]
    validate_plan(plan, inputs={"job", "source"})


def test_validate_rejects_read_before_write() -> None:
    plan = [
        Phase(
            "graph", lambda c: None, reads=frozenset({"findings"}), writes=frozenset({"run_graph"})
        ),
        Phase("static", lambda c: None, writes=frozenset({"findings"})),
    ]
    with pytest.raises(PlanError, match=r"reads.*findings"):
        validate_plan(plan)
