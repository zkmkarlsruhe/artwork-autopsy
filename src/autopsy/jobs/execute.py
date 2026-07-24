"""Execute one job in THIS process — the child half of subprocess-per-job.

The exact analysis body the taskiq worker ran (reasoner/deep-reader construction →
``run_pipeline`` → artifact composition → ``write_artifacts``), factored out of the queue engine
so the runner's child (``autopsy run-job``) and any future engine share one implementation. The
returned dict is the result SUMMARY the job store keeps; the artifacts live on disk.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from autopsy.artifacts import write_artifacts
from autopsy.config import Settings
from autopsy.domain.kb import build_kb
from autopsy.domain.model import Finding, IntakeReport, Job, JobStatus, KBDoc
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import Progress
from autopsy.domain.preflight import PreflightReport
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.reason.pydanticai import PydanticAIReasoner, StubReasoner
from autopsy.reason.routing import build_routing_deep_reader_from_settings
from autopsy.reason.understand import LLMUnderstander, StubUnderstander, render_understand_md
from autopsy.runtime.dispatch import dispatch as _catalog_dispatch
from autopsy.storage import build_storage

_log = logging.getLogger(__name__)


def job_timeout(settings: Settings) -> int:
    """The runner's runaway ceiling for a job (seconds). ``0`` = NEVER auto-kill: the analyst runs
    until SOLVED/CONVERGED or the researcher cancels, and a circle-check that stalls is idle+free.
    A kill loses work, so the default (``budgets.max_job_runtime_s = 0``) disables it; a positive
    value is a last-resort backstop only."""
    return settings.budgets.max_job_runtime_s


#: STEP 1.5 preflight artifacts, side-by-side with the deliverables in the reports dir. The report
#: is what the UI/drive reads to render the confirm card; the marker is the researcher's YES —
#: written by the confirm endpoint, read here so the resumed run skips the gate.
_PREFLIGHT_JSON = "preflight.json"
_CONFIRM_MARKER = "preflight.confirmed"


def write_preflight(reports_path: str, pf: PreflightReport) -> None:
    """Persist the :class:`PreflightReport` next to the deliverables (the pause is durable — the UI
    reads this to render the confirm card; a runner restart mid-pause must not lose it)."""
    root = Path(reports_path)
    root.mkdir(parents=True, exist_ok=True)
    (root / _PREFLIGHT_JSON).write_text(json.dumps(asdict(pf), indent=2), encoding="utf-8")


def read_preflight(reports_path: str) -> dict[str, Any] | None:
    """The persisted preflight report as a dict (API/UI read), or None if none was written."""
    p = Path(reports_path) / _PREFLIGHT_JSON
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def confirm_marker_path(reports_path: str) -> Path:
    """The researcher's YES marker (written by the confirm endpoint, read by the resumed run)."""
    return Path(reports_path) / _CONFIRM_MARKER


def _dispatch_runtimes(
    members: list[tuple[str, str]], kb: IntakeReport, *, declared: str | None
) -> list[Finding]:
    """The yaml-catalog dispatcher as the pipeline's ``RuntimeDispatcher`` (yaml stays out of domain/)."""
    return _catalog_dispatch(members, kb, declared=declared).findings


async def execute_job(
    job: Job,
    settings: Settings,
    *,
    progress: Progress | None = None,
    cancel: Callable[[], bool] | None = None,
    ask: Callable[[str], str | None] | None = None,
    guidance: Callable[[], list[str]] | None = None,
    on_terminal: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run the full analysis for ``job``; persist artifacts; return the result summary.

    STEP 1.5 preflight is two-phase on this (async, store-backed) path: the FIRST run unpacks, runs
    ``preflight()``, persists ``preflight.json``, and — if it flags a possible bundled runtime and
    the researcher has not yet confirmed — returns a ``status='awaiting-confirmation'`` summary
    WITHOUT the expensive analysis (the caller records the pause). The confirm endpoint drops the
    ``preflight.confirmed`` marker and requeues the job; this RESUME run sees the marker, passes
    ``confirmed=True``, and continues over the already-unpacked workspace.

    Bring-your-own-AI: ``job.llm_api_key`` (if set) overrides the server LLM key for THIS run — the
    whole job then runs on the caller's LiteLLM key (billed to their group), gateway + aliases unchanged.
    """
    if job.llm_api_key:  # BYO-AI: swap only the key; base_url + tier aliases stay the server's
        settings = settings.model_copy(
            update={"llm": settings.llm.model_copy(update={"api_key": job.llm_api_key})}
        )
    storage = build_storage(settings)
    reports_path = storage.reports_path(job.job_id)
    confirmed = confirm_marker_path(reports_path).exists()
    key = settings.llm.api_key
    use_llm = bool(key) and key != "sk-nokey"
    # Report the reasoner choice + WHY without ever logging the key value (present / absent / sentinel).
    why_reasoner = (
        "api key present" if use_llm else ("no api key" if not key else "key == sk-nokey")
    )
    _log.info(
        "job %s: reasoner=%s (%s), storage=%s",
        job.job_id,
        "PydanticAIReasoner" if use_llm else "StubReasoner",
        why_reasoner,
        type(storage).__name__,
    )
    reasoner = PydanticAIReasoner(settings) if use_llm else StubReasoner()
    deep_reader = build_routing_deep_reader_from_settings(settings)

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        deep_reader=deep_reader,
        dispatcher=_dispatch_runtimes,
        member_cap=settings.budgets.max_static1_members,
        static_workers=settings.budgets.max_static_workers,
        node_budget=settings.budgets.max_graph_nodes,
        network_budget=settings.budgets.max_network_nodes,
        auto_network_cap=settings.budgets.max_auto_network_endpoints,
        progress=progress,
        max_sessions=settings.investigate.max_sessions,
        ask_interval_s=settings.budgets.ask_interval_s,
        cancel=cancel,
        ask=ask,
        guidance=guidance,
        on_preflight=lambda pf: write_preflight(reports_path, pf),
        confirmed=confirmed,
    )

    # STEP 1.5 PAUSE — preflight flagged a possible bundled runtime and no confirm marker yet. The
    # expensive analysis did NOT run; report the pause so the caller rests the job at
    # awaiting-confirmation. The persisted preflight.json is what the UI/drive render.
    if kb.status == JobStatus.AWAITING_CONFIRMATION:
        pf = read_preflight(reports_path) or {}
        _log.info(
            "job %s: preflight PAUSE — %d installer item(s), %s/%s members under installers",
            job.job_id,
            len(pf.get("installers") or {}),
            pf.get("installer_members"),
            pf.get("total_members"),
        )
        return {
            "status": JobStatus.AWAITING_CONFIRMATION.value,
            "verdict": kb.verdict,
            "preflight": pf,
            "phase_trace": list(kb.phase_trace),
            "reports_path": reports_path,
        }

    # Commit the TERMINAL status to the store NOW — BEFORE the slow understand-narration (an LLM
    # call) + artifact write. A SIGKILL during those (the runner's cooperative-stop grace, e.g. a
    # huge-KB partial that outruns the window) then KEEPS this done-partial: fail_if_active won't
    # overwrite an already-terminal row. The final store.finish refines the result with the written
    # artifacts. Guarded — an early-commit failure must never sink the run.
    if on_terminal is not None:
        with contextlib.suppress(Exception):
            on_terminal(
                {
                    "status": kb.status.value,
                    "verdict": kb.verdict,
                    "work_kind": kb.work_kind,
                    "confidence": kb.confidence.value,
                    "entry_point": kb.entry_point.path if kb.entry_point else None,
                    "phase_trace": list(kb.phase_trace),
                    "reports_path": reports_path,
                    "partial_committed_early": True,
                }
            )

    kb_bundle = build_kb(kb)
    runbook = build_runbook(kb)
    suggestions = build_suggestions(kb)

    understander = LLMUnderstander(settings) if use_llm else StubUnderstander()
    understand_md = render_understand_md(await understander.narrate(kb))
    kb_bundle.docs.append(KBDoc(name="70-understand.md", title="Understand", body=understand_md))

    written = write_artifacts(
        storage.reports_path(job.job_id),
        kb_bundle,
        runbook,
        suggestions,
        understand_md=understand_md,
    )

    # Typed stage-1 handoff: on an artwork drive, record the result + base-VM pick in drive.yaml
    # (vmctl_core AnalysisRef) so the vmctl workbench reads a schema, not a scraped path. Duck-typed
    # so local/s3 runs never import the drive backend (and its vmctl_core dependency).
    finalize = getattr(storage, "finalize_analysis", None)
    if finalize is not None:
        finalize(
            job.job_id,
            status=kb.status.value,
            base_suggestion=suggestions.suggested_base_vm.pick,
        )

    manifest = kb_bundle.manifest
    endpoint_count = sum(1 for f in kb.findings if f.kind == "dead-link")
    _log.info(
        "job %s: %s — %d finding(s), %d endpoint(s), verdict=%s",
        job.job_id,
        kb.status.value,
        len(kb.findings),
        endpoint_count,
        manifest.verdict,
    )
    return {
        "status": kb.status.value,
        "verdict": manifest.verdict,
        "work_kind": manifest.work_kind,
        "confidence": manifest.confidence.value,
        "entry_point": manifest.entry_point.path if manifest.entry_point else None,
        "phase_trace": list(kb.phase_trace),
        "written": written,
        "reports_path": storage.reports_path(job.job_id),
    }
