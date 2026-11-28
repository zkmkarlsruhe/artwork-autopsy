"""Partial-on-kill checkpoint (2026-09-08 sweep §5): a child killed at the wall clock used to
write NOTHING — artifacts land only at the very end of a run, so a big bundle lost the whole
analysis. The engine now flushes manifest.json + behavior-map.json after every phase (and the
analyst loop after every session) through an injected, guarded callback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.kb import build_kb
from autopsy.domain.model import IntakeReport, JobStatus, SourceInfo
from autopsy.domain.orchestration import Phase, PhaseCtx, run_plan
from autopsy.domain.ports import NullSessionHost
from autopsy.report.artifacts import write_checkpoint


def _kb() -> IntakeReport:
    return IntakeReport(
        job_id="t",
        source=SourceInfo(key="local", filename="t.zip"),
        status=JobStatus.RUNNING,
    )


def _ctx(kb: IntakeReport, cb) -> PhaseCtx:
    return PhaseCtx(
        kb=kb,
        workspace=None,  # unused by these phases
        limits=None,
        host=NullSessionHost(),
        reasoner=None,
        storage=None,
        checkpoint_cb=cb,
        analysis=STATIC_ANALYSIS,
    )


def _mark(name: str) -> Phase:
    return Phase(name=name, run=lambda ctx: ctx.emit(name))


@pytest.mark.asyncio
async def test_engine_checkpoints_after_every_phase() -> None:
    kb = _kb()
    seen: list[int] = []
    await run_plan([_mark("a"), _mark("b")], _ctx(kb, cb=lambda k: seen.append(id(k))))
    assert len(seen) == 2  # one flush per phase
    assert all(s == id(kb) for s in seen)  # the LIVE kb, not a copy


@pytest.mark.asyncio
async def test_a_failing_checkpoint_never_kills_the_run() -> None:
    kb = _kb()

    def boom(_kb: IntakeReport) -> None:
        raise OSError("disk full")

    out = await run_plan([_mark("a")], _ctx(kb, cb=boom))
    assert out is kb and list(kb.phase_trace) == ["a"]  # completed despite the failing flush


def test_write_checkpoint_writes_the_record_files(tmp_path: Path) -> None:
    from autopsy.domain.behavior import build_behavior_map

    kb = _kb()
    write_checkpoint(tmp_path, build_kb(kb), behavior_map=build_behavior_map(kb))
    manifest = json.loads((tmp_path / "manifest.checkpoint.json").read_text())
    assert manifest  # the killed-run fallback the artifacts API reads
    assert (tmp_path / "behavior-map.checkpoint.json").is_file()
    # the FINAL record's names are never touched by a checkpoint — a rerun's early
    # checkpoint must not clobber a previous run's completed analysis
    assert not (tmp_path / "manifest.json").exists()
    assert not (tmp_path / "behavior-map.json").exists()
    # deliberately NOT written by a checkpoint (report render shells out to graphviz)
    assert not (tmp_path / "report.html").exists()


def test_final_artifacts_supersede_and_remove_the_checkpoint(tmp_path: Path) -> None:
    from autopsy.domain.runbook import build_runbook, build_suggestions
    from autopsy.report.artifacts import write_artifacts

    kb = _kb()
    write_checkpoint(tmp_path, build_kb(kb))
    write_artifacts(tmp_path, build_kb(kb), build_runbook(kb), build_suggestions(kb))
    assert (tmp_path / "manifest.json").is_file()
    assert not (tmp_path / "manifest.checkpoint.json").exists()
    assert not (tmp_path / "behavior-map.checkpoint.json").exists()


def test_artifacts_from_disk_falls_back_to_the_checkpoint(tmp_path: Path) -> None:
    """The killed-run case: no final record, checkpoint present -> served, flagged."""
    from autopsy.api.deps import _artifacts_from_disk

    class _Storage:
        def reports_path(self, job_id: str) -> str:
            return str(tmp_path)

    kb = _kb()
    write_checkpoint(tmp_path, build_kb(kb))
    out = _artifacts_from_disk(_Storage(), "t")
    assert out is not None and out["checkpoint"] is True
    # and a final record wins over the checkpoint
    from autopsy.domain.runbook import build_runbook, build_suggestions
    from autopsy.report.artifacts import write_artifacts

    write_artifacts(tmp_path, build_kb(kb), build_runbook(kb), build_suggestions(kb))
    out = _artifacts_from_disk(_Storage(), "t")
    assert out is not None and out["checkpoint"] is False
