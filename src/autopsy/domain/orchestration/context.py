"""The one context object every phase receives — the KB it mutates plus the injected ports and
run-level limits/host. Mirrors exactly the locals ``run_pipeline`` destructures today, so the
cutover is a mechanical swap of ``_phase(kb, workspace, reasoner=…, limits=…)`` calls for
``phase.run(ctx)``.

Framework-free (charter): only stdlib + domain ports/models. The concrete adapters (PydanticAI
reasoner, routed deep-reader, runtime dispatcher, storage, session host) arrive already built from
the entry point and are held here behind their Protocols.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from autopsy.domain.analysis_ports import AnalysisTools

if TYPE_CHECKING:
    from autopsy.domain.model import IntakeReport, Job
    from autopsy.domain.phases.dispatch import RuntimeDispatcher
    from autopsy.domain.ports import (
        DeepReader,
        Limits,
        Progress,
        Reasoner,
        SessionHost,
        Storage,
    )


class PipelineCancelled(Exception):
    """Raised by :meth:`PhaseCtx.check_cancel` when the researcher requested a cooperative stop.

    The engine lets it propagate; the caller (``run_pipeline``) catches it to compose a PARTIAL from
    the KB accumulated so far. The deterministic head phases never caught cancellation before — this
    is the seam that makes a mid-``static-1`` / mid-``deep-read`` stop actually take effect.
    """


#: The running plan's cooperative-stop probe. Set by :func:`~autopsy.domain.orchestration.engine.
#: run_plan` for the duration of the plan, so a long per-item loop anywhere below a phase (eval
#: grading, synthesis passes, per-file deep reads) can honour a stop without a ``cancel`` parameter
#: threaded through every port signature. ``to_thread`` copies the context, so threads see it too.
_CANCEL_PROBE: ContextVar[Callable[[], bool] | None] = ContextVar("cancel_probe", default=None)


def cancel_requested() -> bool:
    """Whether the running plan's cooperative stop was requested — the one call a long per-item
    loop makes between items. On True the loop BREAKS and its phase returns what it has finished
    (a graded contract, a read file is kept); the engine's next phase-boundary check then raises
    :class:`PipelineCancelled`. False outside a plan (no probe) and when the probe itself fails (a
    store blip must not read as a stop)."""
    probe = _CANCEL_PROBE.get()
    if probe is None:
        return False
    try:
        return bool(probe())
    except Exception:
        return False


def job_time_left() -> float | None:
    """Seconds until the runner stops this job (``AUTOPSY_JOB_DEADLINE``, epoch seconds), or
    ``None`` when the job has no deadline (a standalone run, a test)."""
    try:
        return float(os.environ["AUTOPSY_JOB_DEADLINE"]) - time.time()
    except (KeyError, ValueError):
        return None


@contextmanager
def time_boxed(seconds: float) -> Iterator[None]:
    """Within the block, :func:`cancel_requested` also turns True once ``seconds`` have passed —
    the per-item loops below a phase stop and the phase keeps what it finished. The researcher's
    own stop still counts; the plan's phase-boundary check sees only that one, so the time box
    ends one phase, never the run."""
    inner = _CANCEL_PROBE.get()
    deadline = time.monotonic() + seconds

    def _probe() -> bool:
        return time.monotonic() >= deadline or bool(inner is not None and inner())

    token = _CANCEL_PROBE.set(_probe)
    try:
        yield
    finally:
        _CANCEL_PROBE.reset(token)


@dataclass(slots=True)
class PhaseCtx:
    """Everything a phase needs, in one injected value. ``kb`` is the single mutated deliverable;
    everything else is read-only run configuration or an injected port."""

    kb: IntakeReport
    workspace: Path
    limits: Limits
    host: SessionHost
    #: injected adapters (built at the entry point; a phase uses only the ones it needs)
    reasoner: Reasoner
    storage: Storage
    analysis: AnalysisTools
    deep_reader: DeepReader | None = None
    dispatcher: RuntimeDispatcher | None = None
    #: STEP-1.5 preflight already confirmed out-of-band (async/store path)
    confirmed: bool = False
    #: read-only run config the phases consume (set once by the caller before the plan runs).
    #: ``job`` = the intake job (dispatch reads ``job.context.runtime``; the analyst keys evidence on
    #: ``job.job_id``). ``members`` = the working member list AFTER the pre-plan opaque-subtree filter
    #: — stable for the rest of the run (quick-pass/dispatch/code-semantics/causal only READ it), so it
    #: is run config here, not mutable working state.
    job: Job | None = None
    members: list[str] = field(default_factory=list)
    #: best-effort partial-record flush (jobs layer injects it; domain stays framework-free).
    #: Receives the live KB; called by the engine after every phase and by the analyst loop after
    #: every session, so a child killed at the wall clock (SIGTERM/SIGKILL/OOM) still leaves a
    #: readable record on disk.
    checkpoint_cb: Callable[[IntakeReport], None] | None = None
    _checkpoint_warned: bool = False

    @property
    def progress(self) -> Progress:
        return self.host.progress

    def interactive(self) -> bool:
        return self.host.interactive()

    # --- human-in-the-loop channels, INTERACTIVE-gated exactly as run_pipeline used to gate them:
    # a non-interactive host exposes the callables but the pipeline must treat them as absent (None)
    # so the scope gates + circle-check run headless (rely on convergence, flag + record).
    @property
    def cancel(self) -> Callable[[], bool]:
        """The cooperative-stop probe (a bound host method; never None — a null host reports False)."""
        return self.host.cancelled

    @property
    def ask(self) -> Callable[[str], str | None] | None:
        return self.host.ask if self.host.interactive() else None

    @property
    def guidance(self) -> Callable[[], list[str]] | None:
        return self.host.drain_guidance if self.host.interactive() else None

    @property
    def recall_scope(self) -> Callable[[], str | None] | None:
        return self.host.recall_scope if self.host.interactive() else None

    @property
    def remember_scope(self) -> Callable[[str], None] | None:
        return self.host.remember_scope if self.host.interactive() else None

    def check_cancel(self) -> None:
        """Raise :class:`PipelineCancelled` if a cooperative stop was requested. Called by the engine
        between phases; a phase with a long internal loop may also call it between iterations."""
        if self.host.cancelled():
            raise PipelineCancelled

    def checkpoint(self) -> None:
        """Flush the record so far — GUARDED: a checkpoint failure must never affect the run
        (the final ``write_artifacts`` at job end remains the authoritative write). Failures are
        LOGGED (once per run at warning) — a silently dead checkpoint (read-only dir, ENOSPC)
        would otherwise disable the whole partial-on-kill guarantee invisibly."""
        if self.checkpoint_cb is None:
            return
        try:
            self.checkpoint_cb(self.kb)
        except Exception as exc:
            if not self._checkpoint_warned:
                self._checkpoint_warned = True
                logging.getLogger(__name__).warning(
                    "checkpoint flush failing (%s) — partial-on-kill record will be stale", exc
                )

    def emit(self, message: str) -> None:
        """Append to the KB phase-trace (which mirrors to the live ``Progress`` sink via the
        ``_ObservedTrace`` wrapper the entry point installs). One call site instead of scattered
        ``kb.phase_trace.append``."""
        self.kb.phase_trace.append(message)
