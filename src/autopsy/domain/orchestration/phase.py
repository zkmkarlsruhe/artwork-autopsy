"""A phase descriptor — a name, the callable that runs it, and the KB fields it reads/writes.

The ``reads``/``writes`` sets are not decoration: :func:`autopsy.domain.orchestration.engine.
validate_plan` uses them to prove the plan is a valid topological sort (every field a phase reads is
produced by an earlier phase or is a declared run input). They are the machine-checkable form of the
phase-dependency table that used to live only in a design doc.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from autopsy.domain.orchestration.context import PhaseCtx

#: A phase body: takes the shared context, mutates ``ctx.kb`` in place. May be sync or async — the
#: engine awaits the result if it is awaitable, so both styles coexist without wrappers.
PhaseFn = Callable[["PhaseCtx"], "Awaitable[None] | None"]


@dataclass(frozen=True, slots=True)
class Phase:
    """One step of the pipeline.

    ``name`` uses the progress vocabulary (``static-1 | quick-pass | dispatch | graph | deep-read |
    investigate | compose`` …) so telemetry keying is unchanged. ``reads``/``writes`` name KB
    attributes (``findings``, ``run_graph``, ``entry_point``, ``layers``, ``decompile_results`` …).
    ``optional`` marks a phase whose absence is not a data-dependency error (e.g. an enrich pass that
    only runs when a channel is wired).
    """

    name: str
    run: PhaseFn
    reads: frozenset[str] = field(default_factory=frozenset)
    writes: frozenset[str] = field(default_factory=frozenset)
    optional: bool = False
