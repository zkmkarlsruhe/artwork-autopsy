"""DISPATCH phase — runtime-module dispatch over the bundle (module-split-review §P3 ``dispatch.py``).

DECLARED runtime routes straight to the module(s); else detection over every member loads ALL matching
modules and composes their payloads. The concrete dispatcher lives OUTSIDE ``domain/`` (it reads the
yaml catalog) and is INJECTED through the :class:`RuntimeDispatcher` seam. Also holds the
:class:`_ObservedTrace` progress mirror that the orchestrator wraps ``kb.phase_trace`` with.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from autopsy.domain.model import Finding, IntakeReport, Job
from autopsy.domain.phases._shared import _member_target
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.ports import Progress


class _ObservedTrace(list[str]):
    """``phase_trace`` list that mirrors every append to a ``Progress`` sink.

    Zero-diff observation: the 20+ existing ``kb.phase_trace.append(...)`` sites become live
    progress events without touching them (job-orchestration-design.md §5). The emit is guarded —
    telemetry can never fail the pipeline.
    """

    def __init__(self, items: list[str], progress: Progress) -> None:
        super().__init__(items)
        self._progress = progress

    def append(self, item: str) -> None:
        super().append(item)
        try:
            phase, _, rest = item.partition(":")
            # Messages already carry their phase as a prefix ("static-1: …", "think: …");
            # an unprefixed message falls back to the generic pipeline phase.
            self._progress.emit(phase.strip() if rest else "pipeline", item)
        except Exception:
            pass  # best-effort telemetry, never control flow


class RuntimeDispatcher(Protocol):
    """The runtime-module dispatch seam (``runtime-modules-design.md`` §2-3) — INJECTED, not imported.

    The concrete dispatcher (``autopsy.runtime.dispatch``) reads the yaml catalog, so it lives
    OUTSIDE ``domain/`` to keep the domain framework-free (charter). The pipeline calls it through
    this thin callable: given the job's (member_id, abspath) list, the accumulated KB, and the
    conservator's DECLARED runtime, it returns finished ``Finding`` objects (runtime / suggestion /
    fidelity / dead-link) that re-enter the build-graph + projection like any other tool's output.
    """

    def __call__(
        self,
        members: list[tuple[str, str]],
        kb: IntakeReport,
        *,
        declared: str | None,
    ) -> list[Finding]:
        """Dispatch the runtime modules over a job's members → finished Findings."""
        ...


def _dispatch_phase(
    kb: IntakeReport,
    job: Job,
    workspace: Path,
    members: list[str],
    *,
    dispatcher: RuntimeDispatcher | None,
) -> int:
    """Runtime-module dispatch over the whole bundle (``runtime-modules-design.md`` §2-3).

    DECLARED runtime (``job.context.runtime`` / a KB description) routes straight to the module(s);
    else detection over every member loads ALL matching modules and composes their payloads. The
    dispatcher returns finished Findings (runtime / suggestion / fidelity / dead-link) which fold
    into the KB (deduped) and re-enter the next build-graph + projection. This is the SOLE runtime
    detector — the catalog dispatch is pure-Python (parse-never-execute), so there is no separate
    deterministic tool behind it. Skipped (a no-op, never a crash) only when no dispatcher is
    injected, which happens only in tests that drive the pipeline without one.
    """
    if dispatcher is None:
        kb.phase_trace.append(
            "dispatch: no runtime dispatcher injected — skipped (no runtime findings)"
        )
        return 0
    targets = [(rel, _member_target(workspace, rel)) for rel in members]
    declared = job.context.runtime
    try:
        new = dispatcher(targets, kb, declared=declared)
    except Exception as exc:  # graceful degradation — dispatch must never crash the pipeline
        kb.phase_trace.append(f"dispatch: FAILED ({exc}) — degraded, no runtime findings this run")
        return 0
    added = _add_findings(kb, new, phase="dispatch")
    module_ids = sorted({str(f.detail.get("module_id")) for f in new if f.kind == "runtime"})
    kb.phase_trace.append(
        f"dispatch: {len(module_ids)} module(s) {module_ids} "
        f"(declared={declared or '-'}), {added} new finding(s)"
    )
    return added
