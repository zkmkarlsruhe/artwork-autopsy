"""The intra-job phase scheduler — a thin, framework-free engine that sequences the pipeline's
phases from a declared plan instead of a hand-written call chain.

The pipeline is sequential-by-nature (``kb.findings`` / ``kb.phase_trace`` are append-targets of
nearly every phase, so there is almost no independent parallelism to exploit — see
runtime-architecture-review). This module therefore does NOT try to extract parallelism. What it
buys is three things the old 600-line ``run_pipeline`` did by hand and incompletely:

1. **Declared ordering.** Each :class:`Phase` names what it ``reads`` and ``writes`` on the KB, so
   the ordering is a checkable topological sort (:func:`validate_plan`) instead of implicit
   statement order — a reorder that breaks a data dep fails loudly at build time, not at runtime.
2. **Centralized cancellation.** :meth:`PhaseCtx.check_cancel` runs between every phase, closing the
   gap where a researcher stop mid-``static-1`` / mid-``deep-read`` was not observed until the next
   hand-wired checkpoint.
3. **One context object.** :class:`PhaseCtx` carries the KB + limits + host + ports, so a phase fn
   takes ``ctx`` rather than a bespoke kwarg list threaded by the caller.

Loop nodes (the deep-read<->build-graph fixpoint, the analyst session loop) are ordinary phases
whose ``run`` contains the loop internally — the engine stays dumb, no loop-orchestration DSL.
"""

from __future__ import annotations

from autopsy.domain.orchestration.context import PhaseCtx, PipelineCancelled, cancel_requested
from autopsy.domain.orchestration.engine import PlanError, run_plan, validate_plan
from autopsy.domain.orchestration.phase import Phase

__all__ = [
    "Phase",
    "PhaseCtx",
    "PipelineCancelled",
    "PlanError",
    "cancel_requested",
    "run_plan",
    "validate_plan",
]
