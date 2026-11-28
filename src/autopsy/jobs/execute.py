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
from dataclasses import asdict
from pathlib import Path
from typing import Any

from autopsy.ai.throttle import LEDGER, model_trace
from autopsy.ai.understand import LLMUnderstander, StubUnderstander, render_understand_md
from autopsy.composition import compose_pipeline, reasoner_reason, translate_artist_notes_if
from autopsy.config import Settings
from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.kb import build_kb
from autopsy.domain.model import Job, JobStatus, KBDoc
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import SessionHost
from autopsy.domain.preflight import PreflightReport
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import (
    PDF_NAMES,
    export_pdf_bounded,
    write_artifacts,
    write_checkpoint,
)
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


def _job_settings(job: Job, settings: Settings) -> Settings:
    if job.llm_api_key:  # BYO-AI: swap only the key; base_url + tier aliases stay the server's
        settings = settings.model_copy(
            update={"llm": settings.llm.model_copy(update={"api_key": job.llm_api_key})}
        )
    return settings


async def execute_job(
    job: Job,
    settings: Settings,
    *,
    host: SessionHost,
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
    settings = _job_settings(job, settings)
    storage = build_storage(settings)
    reports_path = storage.reports_path(job.job_id)
    confirmed = confirm_marker_path(reports_path).exists()
    comp = compose_pipeline(settings)
    use_llm = comp.use_llm
    # Report the reasoner choice + WHY without ever logging the key value (present/absent/sentinel).
    _log.info(
        "job %s: reasoner=%s (%s), storage=%s",
        job.job_id,
        "PydanticAIReasoner" if use_llm else "StubReasoner",
        reasoner_reason(settings, use_llm=use_llm),
        type(storage).__name__,
    )
    # Each LLM retry/fallback also lands in the live phase log, not only the final trace.
    LEDGER.sink = lambda msg: host.progress.emit("llm", msg)
    kb = await run_pipeline(
        job,
        reasoner=comp.reasoner,
        storage=storage,
        deep_reader=comp.deep_reader,
        dispatcher=comp.dispatcher,
        analysis=comp.analysis,
        limits=comp.limits,
        host=host,
        confirmed=confirmed,
        # partial-on-kill: flush manifest+behavior-map between phases/sessions so a child killed
        # at the wall clock still leaves a readable record (PhaseCtx.checkpoint guards failures).
        # The behavior map is built HERE for each flush — the pipeline only lifts it onto the KB
        # in its final tail, so without this every mid-run checkpoint would carry the empty map.
        checkpoint=lambda kb_now: write_checkpoint(
            storage.reports_path(job.job_id),
            build_kb(kb_now),
            behavior_map=build_behavior_map(kb_now),
        ),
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

    # FINAL checkpoint — the pipeline tail (project + behavior map + DONE status + artist-hand)
    # ran AFTER the last per-phase flush, so without this a SIGKILL before the artifact write below
    # would leave a checkpoint whose status still said "running" with an empty map, forever.
    # kb.behavior_map is populated now, so no separate lift is needed.
    with contextlib.suppress(Exception):
        write_checkpoint(storage.reports_path(job.job_id), build_kb(kb))

    # ORDER: a complete record on disk FIRST, the terminal status after it. The deterministic
    # record (template understand doc, no LLM) is written, THEN the status is committed, THEN the
    # LLM stage (artist-note translation + narration) rewrites the record. A SIGKILL during the LLM
    # stage (the runner's cooperative-stop grace) keeps the terminal status AND a full provisional
    # record; a death before the first write leaves the row non-terminal for the runner to
    # reconcile. Measured on the bench (before): status committed first, then 41-48 min in the
    # template's flow enumeration before manifest.json existed. A failure is reported as
    # ``artifacts-failed`` with the stage it hit — never a silent terminal row without a record.
    rp = storage.reports_path(job.job_id)
    # A cancelled run skips the LLM stage too (translation + narration are minutes of model calls the
    # researcher just said no to): the deterministic record is the final one and gets its PDF.
    if use_llm and host.cancelled():
        use_llm = False
        kb.phase_trace.append("understand: LLM narration skipped — cancelled by researcher")
    stage = "deterministic record"
    written: list[str] = []
    try:
        kb_bundle = build_kb(kb)
        runbook = build_runbook(kb)
        suggestions = build_suggestions(kb)
        understand_md = render_understand_md(await StubUnderstander().narrate(kb))
        kb_bundle.docs.append(
            KBDoc(name="70-understand.md", title="Understand", body=understand_md)
        )
        kb.phase_trace.extend(model_trace())  # which model answered + every retry/fallback
        # The PDF is rendered once, from the FINAL record: with the LLM narration still to come
        # this write is provisional and the second one below exports it.
        written = write_artifacts(
            rp, kb_bundle, runbook, suggestions, understand_md=understand_md, pdf=not use_llm
        )
        if use_llm:
            # Guarded — an early-commit failure must never sink the run.
            with contextlib.suppress(Exception):
                host.on_terminal(
                    {
                        "status": kb.status.value,
                        "verdict": kb.verdict,
                        "work_kind": kb.work_kind,
                        "confidence": kb.confidence.value,
                        "entry_point": kb.entry_point.path if kb.entry_point else None,
                        "phase_trace": list(kb.phase_trace),
                        "reports_path": reports_path,
                        "written": written,
                        "artifacts": "provisional",  # the LLM narration is still to come
                    }
                )
            stage = "LLM narration"
            translate_artist_notes_if(kb, settings, use_llm=use_llm)
            kb_bundle = build_kb(kb)  # re-rendered: the translations land in the artist-hand doc
            understand_md = render_understand_md(await LLMUnderstander(settings).narrate(kb))
            kb_bundle.docs.append(
                KBDoc(name="70-understand.md", title="Understand", body=understand_md)
            )
            kb.phase_trace.extend(model_trace())  # the narration's own calls
            written = write_artifacts(
                rp, kb_bundle, runbook, suggestions, understand_md=understand_md
            )
    except Exception as exc:
        _log.exception("job %s: artifact write failed (%s)", job.job_id, stage)
        if written and use_llm:
            # The narration failed after the provisional record: that record is now the final
            # one, so it gets its PDF here (the provisional write skipped it).
            if err := export_pdf_bounded(rp):
                _log.warning("job %s: report PDFs not written: %s", job.job_id, err)
            written += [n for n in PDF_NAMES if (Path(rp) / n).is_file()]
        return {
            # No record on disk -> the job FAILED; a provisional record keeps the analysis status.
            "status": kb.status.value if written else JobStatus.FAILED.value,
            "verdict": kb.verdict,
            "work_kind": kb.work_kind,
            "phase_trace": list(kb.phase_trace),
            "reports_path": reports_path,
            "written": written,
            "artifacts": "provisional" if written else "failed",
            "artifacts_error": f"{stage}: {type(exc).__name__}: {exc}"[:2000],
        }

    # Typed stage-1 handoff: on an artwork drive, record the result + base-VM pick in drive.yaml
    # (vmctl_core AnalysisRef) so the vmctl workbench reads a schema, not a scraped path. Duck-typed
    # so local/s3 runs never import the drive backend (and its vmctl_core dependency).
    # Best-effort: the record is on disk and the status committed; a drive.yaml write failure must
    # not turn a finished job into "failed".
    finalize = getattr(storage, "finalize_analysis", None)
    if finalize is not None:
        try:
            finalize(
                job.job_id,
                status=kb.status.value,
                base_suggestion=suggestions.suggested_base_vm.pick,
            )
        except Exception as exc:
            _log.warning("job %s: drive handoff not written: %s", job.job_id, exc)
            kb.phase_trace.append(f"finalize: drive handoff not written — {exc}")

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
