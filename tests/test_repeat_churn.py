"""A repeated real tool call is not progress (2026-09-08 sweep).

The loop deliberately has no step cap and no default deadline — the design decision is that an
analysis runs until the picture is coherent. What keeps a pathological model from running forever
is the idle-node detector, and it keys on ``progress_calls``: any evidence-touching tool advanced
it. So a model that kept re-issuing the SAME call (deep-reading one member over and over, or
alternating between two) reset the detector on every turn and could churn at full LLM cost while
the loop believed it was advancing. Nothing is capped here — the call still runs and still returns
its evidence; it just stops counting as forward motion.
"""

from autopsy.ai.investigate import deps as deps_mod
from autopsy.ai.investigate.deps import InvestigationDeps
from autopsy.ai.investigate.tools.accumulator import _checkpoint

# read through the module so this file also COLLECTS against the pre-fix code and the tests below
# fail on behaviour rather than on an import error
_PROGRESS_WINDOW = getattr(deps_mod, "_PROGRESS_WINDOW", 12)
_MAX_REPEATS_IN_WINDOW = getattr(deps_mod, "_MAX_REPEATS_IN_WINDOW", 4)


def _deps():
    from autopsy.domain.model import IntakeReport, JobStatus, SourceInfo

    kb = IntakeReport(
        job_id="j", source=SourceInfo(key="local", filename="b.zip"), status=JobStatus.RUNNING
    )
    return InvestigationDeps(kb=kb, roots=[])


def test_distinct_calls_all_count_as_progress():
    d = _deps()
    for i in range(_PROGRESS_WINDOW * 2):
        _checkpoint(d, f"deep-reading member-{i}.exe (decompile)")
    assert d.progress_calls == _PROGRESS_WINDOW * 2


def test_the_same_call_stops_counting_as_progress():
    d = _deps()
    for _ in range(_PROGRESS_WINDOW * 2):
        _checkpoint(d, "deep-reading app.exe (decompile)")
    assert d.tool_calls == _PROGRESS_WINDOW * 2, "the call still runs — nothing is capped"
    assert d.progress_calls == _MAX_REPEATS_IN_WINDOW, (
        "a repeated call kept advancing progress, so the idle detector never sees the churn"
    )


def test_two_calls_alternating_also_run_out():
    """Consecutive-only detection would miss this; the window is what catches it."""
    d = _deps()
    for i in range(_PROGRESS_WINDOW * 2):
        _checkpoint(d, f"deep-reading {'a' if i % 2 else 'b'}.exe (decompile)")
    assert d.progress_calls < _PROGRESS_WINDOW * 2


def test_reflective_tools_still_do_not_count():
    d = _deps()
    _checkpoint(d, "thinking: what is this", progress=False)
    _checkpoint(d, "check_messages", progress=False)
    assert (d.tool_calls, d.progress_calls) == (2, 0)


def test_a_model_that_moves_on_recovers_its_progress_credit():
    d = _deps()
    for _ in range(_PROGRESS_WINDOW):
        _checkpoint(d, "deep-reading app.exe (decompile)")
    spent = d.progress_calls
    for i in range(_PROGRESS_WINDOW):
        _checkpoint(d, f"unpacking data-{i}.cab")
    assert d.progress_calls == spent + _PROGRESS_WINDOW


def test_graph_lookups_are_distinct_calls_and_repeats_end_the_session():
    """Graph lookups of different nodes are different calls (regression: unlabelled, every one read
    as "(unlabelled)" and 49 of them as repeats), and identical repeats the guard short-circuits end
    the session after a ceiling instead of running on (regression: done -> done-partial)."""
    from types import SimpleNamespace

    from autopsy.ai.investigate import tools as tools_mod
    from autopsy.ai.investigate.tools import graph

    d = _deps()
    d.graph_accessors = {"get_node": lambda id: {"id": id}}  # type: ignore[assignment]
    ctx = SimpleNamespace(deps=d)
    for i in range(_PROGRESS_WINDOW * 2):
        graph.get_node(ctx, f"member-{i}.dat")  # type: ignore[arg-type]
    assert d.progress_calls == _PROGRESS_WINDOW * 2

    guarded = tools_mod.repeat_guard(graph.get_node)
    for _ in range(tools_mod._MAX_SHORT_CIRCUITS):
        assert not d.force_finalize
        guarded(ctx, "same.dat")
    assert d.short_circuited == tools_mod._MAX_SHORT_CIRCUITS - 1 and not d.force_finalize
    assert guarded(ctx, "same.dat")["status"] == "repeat"
    assert d.force_finalize
