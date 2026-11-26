"""The scheduler engine — run a plan, and check a plan.

Deliberately tiny. ``run_plan`` is a for-loop with a cancel checkpoint between phases; ``validate_plan``
is a single forward pass proving read-before-write. No threading, no futures — the pipeline is
sequential-by-nature (see the package docstring), so the value is ordering + cancellation, not
parallelism.
"""

from __future__ import annotations

import inspect
from collections.abc import Iterable
from typing import TYPE_CHECKING

from autopsy.domain.orchestration.context import _CANCEL_PROBE

if TYPE_CHECKING:
    from autopsy.domain.model import IntakeReport
    from autopsy.domain.orchestration.context import PhaseCtx
    from autopsy.domain.orchestration.phase import Phase


class PlanError(ValueError):
    """A plan is not a valid topological sort — a phase reads a KB field no earlier phase (nor a
    declared input) produces. Raised at build time by :func:`validate_plan`, never mid-run."""


def validate_plan(plan: Iterable[Phase], *, inputs: Iterable[str] = ()) -> None:
    """Assert every phase's ``reads`` are satisfied by a declared ``input`` or an earlier phase's
    ``writes``. Catches a reorder that breaks a data dependency before a single phase runs.

    ``inputs`` are the KB fields present before the first phase (e.g. ``job``, ``source`` seeded at
    construction). A phase that both reads and writes the same field (accretion — ``findings``) is
    fine once any earlier phase or input has established it.
    """
    available: set[str] = set(inputs)
    for phase in plan:
        missing = phase.reads - available
        if missing:
            raise PlanError(
                f"phase {phase.name!r} reads {sorted(missing)} not produced by any earlier "
                f"phase or declared input (available: {sorted(available)})"
            )
        available |= phase.writes


async def run_plan(plan: Iterable[Phase], ctx: PhaseCtx) -> IntakeReport:
    """Run each phase in order, checking cancellation between phases, and return the accumulated KB.

    A phase body may be sync or async; an awaitable result is awaited. Cancellation propagates as
    :class:`~autopsy.domain.orchestration.context.PipelineCancelled` for the caller to turn into a
    PARTIAL — the engine does not swallow it.
    """
    token = _CANCEL_PROBE.set(ctx.host.cancelled)  # per-item loops inside a phase poll this
    try:
        for phase in plan:
            ctx.check_cancel()
            result = phase.run(ctx)
            if inspect.isawaitable(result):
                await result
            # flush the record so far — a wall-clock kill between phases keeps everything up to here
            ctx.checkpoint()
        # a per-item loop in the LAST phase (or a resume-truncated re-run) breaks on a stop and
        # returns normally — with no next boundary, this check is what marks the run cancelled
        ctx.check_cancel()
    finally:
        _CANCEL_PROBE.reset(token)
    return ctx.kb
