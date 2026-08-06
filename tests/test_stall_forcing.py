"""Convergence forcing: a looping/non-converging analyst (observed: qwen3.6-27b ran 122 steps
re-treading, never finalizing) must be stopped — no human watches an autonomous run. When yield
(findings + recorded endpoints) stays flat for _STALL_FORCE_WINDOWS consecutive self-check windows,
``force_finalize`` is set so the loop breaks and the partial doctrine composes the report. A PRODUCTIVE
run adds yield every window (the counter resets) and is never cut off."""

from __future__ import annotations

from autopsy.ai.investigate import (
    _SELF_EVAL_EVERY,
    _SELF_EVAL_MIN_NEW,
    _STALL_FORCE_WINDOWS,
    InvestigationDeps,
    _EndpointOut,
    _self_eval_notice,
)
from autopsy.domain.model import IntakeReport, SourceInfo


def _deps() -> InvestigationDeps:
    return InvestigationDeps(
        kb=IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip")), roots=[]
    )


def _run_window(deps: InvestigationDeps, w: int) -> None:
    """Fire the self-check for window ``w`` (self_eval_notice is due once per _SELF_EVAL_EVERY steps)."""
    deps.tool_calls = w * _SELF_EVAL_EVERY
    _self_eval_notice(deps)


def test_stall_forces_finalize_after_consecutive_zero_yield_windows() -> None:
    deps = _deps()
    for w in range(1, _STALL_FORCE_WINDOWS + 1):  # every window adds no new findings → re-treading
        _run_window(deps, w)
    assert deps.stall_windows == _STALL_FORCE_WINDOWS
    assert deps.force_finalize is True


def test_productive_window_resets_the_stall_counter() -> None:
    deps = _deps()
    _run_window(deps, 1)
    _run_window(deps, 2)
    assert deps.stall_windows == 2 and deps.force_finalize is False
    # a window that adds real findings resets the detector — a long productive run is never forced
    deps.notes.extend({"kind": "note", "summary": f"f{i}"} for i in range(_SELF_EVAL_MIN_NEW))
    _run_window(deps, 3)
    assert deps.stall_windows == 0 and deps.force_finalize is False


def test_recorded_endpoints_count_as_progress() -> None:
    """Recording endpoints (record_endpoint) is yield too — a model busy finalizing endpoints, even
    if it stops calling note_finding, must NOT be mistaken for a stall."""
    deps = _deps()
    _run_window(deps, 1)
    assert deps.stall_windows == 1
    deps.recorded_endpoints.extend(
        _EndpointOut(value=f"http://e{i}/") for i in range(_SELF_EVAL_MIN_NEW)
    )
    _run_window(deps, 2)
    assert deps.stall_windows == 0 and deps.force_finalize is False
