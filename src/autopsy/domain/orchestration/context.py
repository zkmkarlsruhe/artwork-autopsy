"""The one context object every phase receives — the KB it mutates plus the injected ports and
run-level limits/host. Mirrors exactly the locals ``run_pipeline`` destructures today, so the
cutover is a mechanical swap of ``_phase(kb, workspace, reasoner=…, limits=…)`` calls for
``phase.run(ctx)``.

Framework-free (charter): only stdlib + domain ports/models. The concrete adapters (PydanticAI
reasoner, routed deep-reader, runtime dispatcher, storage, session host) arrive already built from
the entry point and are held here behind their Protocols.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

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

    def emit(self, message: str) -> None:
        """Append to the KB phase-trace (which mirrors to the live ``Progress`` sink via the
        ``_ObservedTrace`` wrapper the entry point installs). One call site instead of scattered
        ``kb.phase_trace.append``."""
        self.kb.phase_trace.append(message)
