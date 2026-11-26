"""Job lifecycle + views for the HTMX UI: upload+enqueue, the polled live/report view, and the
STEP-1.5 preflight confirm / cancel.

- ``POST /ui/jobs``                upload + optional intake context -> a queued job, live fragment.
- ``POST /ui/jobs/{id}/rerun``     the same upload again (superseding), with more intake context.
- ``GET  /ui/jobs/{id}``           the polled live view: phase log while running, report when done.
- ``POST /ui/jobs/{id}/confirm``   STEP 1.5 proceed: drop the confirm marker + requeue, resume polling.
- ``POST /ui/jobs/{id}/cancel``    cooperative cancel (or decline a preflight pause), resume polling.
"""

from __future__ import annotations

import asyncio
import shutil
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

from autopsy.domain.model import Job, JobContext, JobStatus, SourceInfo
from autopsy.web.deps import (
    _POLL_SECONDS,
    DONT_KNOW,
    StorageDep,
    StoreDep,
    _render_live,
    _report_diagrams,
    _report_record,
    _report_summary,
    templates,
)

router = APIRouter()


def _error(request: Request, job_id: str, message: str, status_code: int) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "_error.html", {"job_id": job_id, "message": message}, status_code=status_code
    )


def _live_pushed(request: Request, job_id: str) -> HTMLResponse:
    """The live fragment, with ``/?job=<id>`` pushed into the address bar: a reload or a shared
    link reopens THIS job."""
    return templates.TemplateResponse(
        request,
        "_live.html",
        {"job_id": job_id, "poll_seconds": _POLL_SECONDS, "dont_know": DONT_KNOW},
        headers={"HX-Push-Url": f"/?job={job_id}"},
    )


def _intake_context(
    base: JobContext | None,
    context: str | None,
    title: str | None,
    artist: str | None,
    year: str | None,
) -> JobContext:
    """The web intake: ONE free-text field (what the researcher already knows) plus the optional
    title/artist/year. Entry point and platform are never asked — autopsy works them out and asks
    in the chat. A re-run keeps whatever else the job was submitted with (API fields)."""
    fields = {
        "text": (context or "").strip() or None,
        "title": (title or "").strip() or None,
        "artist": (artist or "").strip() or None,
        "year": (year or "").strip() or None,
    }
    return base.model_copy(update=fields) if base is not None else JobContext(**fields)


@router.post("/ui/jobs", response_class=HTMLResponse)
async def ui_create_job(
    request: Request,
    storage: StorageDep,
    file: Annotated[UploadFile, File()],
    mode: Annotated[str, Form()] = "intake",
    context: Annotated[str | None, Form()] = None,
    title: Annotated[str | None, Form()] = None,
    artist: Annotated[str | None, Form()] = None,
    year: Annotated[str | None, Form()] = None,
    offline_identity: Annotated[bool, Form()] = False,
) -> HTMLResponse:
    """Upload ONE .zip + optional intake context -> a queued job row, return the live fragment.

    Same staging as ``POST /jobs`` (streamed, byte-capped, zip-only, basename-only) into the job
    WORKSPACE — the dir the pipeline's unpack step reads, for every storage backend. A refused
    upload answers with a readable message fragment, never raw JSON."""
    from autopsy.api.deps import stage_upload

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    try:
        filename = await stage_upload(request, request.app.state.settings, storage, file, job_id)
    except HTTPException as exc:
        return _error(request, "", f"Upload refused. {exc.detail}", exc.status_code)
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename=filename, members=0),
        mode=mode,
        workspace=storage.workspace_path(job_id),
        status=JobStatus.QUEUED,
        context=_intake_context(None, context, title, artist, year),
        offline_identity=offline_identity,
    )
    try:
        await request.app.state.submit(job)  # the API's submission path (409 on active dup)
    except HTTPException as exc:
        return _error(request, job_id, str(exc.detail), exc.status_code)
    return _live_pushed(request, job_id)


def _clear_previous_run(workspace: Path, reports: Path) -> None:
    """A re-run analyses THIS upload from scratch: the last run's unpacked trees and record go
    (the preflight YES stays — same upload, already confirmed). Mirrors the drive staging rule."""
    from autopsy.jobs.execute import confirm_marker_path

    for stale in workspace.glob("*.unpacked"):
        shutil.rmtree(stale, ignore_errors=True)
    keep = confirm_marker_path(str(reports))
    for item in reports.iterdir() if reports.is_dir() else ():
        if item == keep:
            continue
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item, ignore_errors=True)
        else:
            item.unlink(missing_ok=True)


@router.post("/ui/jobs/{job_id}/rerun", response_class=HTMLResponse)
async def ui_rerun_job(
    request: Request,
    job_id: str,
    storage: StorageDep,
    store: StoreDep,
    context: Annotated[str | None, Form()] = None,
    title: Annotated[str | None, Form()] = None,
    artist: Annotated[str | None, Form()] = None,
    year: Annotated[str | None, Form()] = None,
    offline_identity: Annotated[bool, Form()] = False,
) -> HTMLResponse:
    """Analyse a finished job's SAME upload again with more context — no re-upload. The re-run
    SUPERSEDES the job (same id, as on a drive): accepted as staging, the previous run's trees and
    record cleared, then released to the queue. A job still in flight is refused (409)."""
    from autopsy.api.routes.artifacts import _report_pending

    row = await asyncio.to_thread(store.get_job, job_id)
    grace = float(request.app.state.settings.jobstore.graceful_stop_s)
    if row is not None and _report_pending(row, grace):
        # the finished run's child is still writing its final record into the dir a re-run clears
        return _error(
            request, job_id, "the result is still being written — try again in a few minutes", 409
        )
    old = await asyncio.to_thread(_payload_or_none, store, job_id)
    if old is None:
        return _error(request, job_id, "this analysis is unknown — upload the .zip again", 404)
    bundle = Path(storage.workspace_path(job_id)) / old.source.filename
    if not bundle.is_file():
        return _error(request, job_id, "the original upload is gone — upload the .zip again", 404)
    job = old.model_copy(
        update={
            "status": JobStatus.QUEUED,
            "context": _intake_context(old.context, context, title, artist, year),
            "offline_identity": offline_identity,
        }
    )
    try:
        await request.app.state.submit(job, claimable=False)
    except HTTPException as exc:
        return _error(request, job_id, str(exc.detail), exc.status_code)
    try:
        await asyncio.to_thread(
            _clear_previous_run, Path(job.workspace), Path(storage.reports_path(job_id))
        )
    except Exception as exc:  # accepted but not cleanable — fail the row, never leave it parked
        await asyncio.to_thread(store.fail_if_active, job_id, f"re-run staging failed: {exc}")
        return _error(request, job_id, f"re-run staging failed: {exc}", 500)
    if not await asyncio.to_thread(store.release_staged, job_id):
        return _error(request, job_id, "the re-run could not be queued — try again", 500)
    return _live_pushed(request, job_id)


def _payload_or_none(store: Any, job_id: str) -> Job | None:
    """The stored job (its intake context pre-fills the re-run form); None when unavailable."""
    try:
        payload: Job | None = store.get_payload(job_id)
        return payload
    except Exception:
        return None


def _pdf_pending(row: dict[str, Any], disk: dict[str, Any], manifest: dict[str, Any]) -> bool:
    """A terminal job whose record is still PROVISIONAL (the LLM narration runs after the early
    commit) gets its report.pdf only with the final record — the card keeps polling until then.
    Not when the export already reported a failure (it would poll forever)."""
    result = row.get("result") or {}
    return (
        not (disk.get("reports") or {}).get("report.pdf")
        and isinstance(result, dict)
        and result.get("artifacts") == "provisional"
        and not any(
            str(t).startswith("report.pdf: not written") for t in manifest.get("phase_trace") or []
        )
    )


@router.get("/ui/jobs/{job_id}", response_class=HTMLResponse)
async def ui_job_view(
    request: Request, job_id: str, storage: StorageDep, store: StoreDep
) -> HTMLResponse:
    """The HTMX-polled live view: REAL phase log while running, report card when done."""
    from autopsy.api import _artifacts_from_disk

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        return templates.TemplateResponse(
            request, "_error.html", {"job_id": job_id}, status_code=404
        )

    # Done → render the report card FROM DISK artifacts (job-store model), now WITH the
    # behavior-map + run-graph diagrams (understand-layer pictures merged in).
    if row["status"] in ("done", "done-partial", "failed"):
        disk = await asyncio.to_thread(_artifacts_from_disk, storage, job_id)
        payload = await asyncio.to_thread(_payload_or_none, store, job_id)
        rerun = {
            "ctx": payload.context if payload is not None else None,
            "offline": payload is not None and payload.offline_identity,
            "error": row["error"],
        }
        if disk is not None:
            manifest = (disk.get("kb") or {}).get("manifest") or {}
            return templates.TemplateResponse(
                request,
                "_report.html",
                {
                    "job_id": job_id,
                    "manifest": manifest,
                    "summary": _report_summary(manifest),
                    **_report_diagrams(manifest),
                    "runbook": disk.get("runbook") or {},
                    "suggestions": disk.get("suggestions") or {},
                    "status": row["status"],
                    "reports": disk.get("reports") or {},
                    "pdf_pending": _pdf_pending(row, disk, manifest),
                    **await asyncio.to_thread(_report_record, storage, job_id, manifest),
                    **rerun,
                },
            )
        # Terminal but NO report on disk (a job that failed early, or artifacts missing): a static
        # notice with NO polls. It must NOT fall through to the live view — the live view's /head
        # poll returns the terminal-reload trigger for a terminal job, which re-loads this view
        # every 2s = a full-screen redraw loop (the 'still blinking' bug).
        return templates.TemplateResponse(
            request,
            "_terminal.html",
            {"job_id": job_id, "status": row["status"], **rerun},
        )

    # STEP 1.5 PAUSE → the preflight review fragment (confirm / cancel), NOT the live poller.
    if row["status"] == "awaiting-confirmation":
        from autopsy.jobs.execute import read_preflight

        pf = (row.get("result") or {}).get("preflight") or await asyncio.to_thread(
            read_preflight, storage.reports_path(job_id)
        )
        return templates.TemplateResponse(
            request, "_preflight.html", {"job_id": job_id, "preflight": pf}
        )

    # In flight (or finished-without-artifacts) — the polling fragment, now with the LIVE
    # phase log + member counts from the job store (job-orchestration-design.md §5) AND the
    # researcher <-> analyst chat panel (human-in-the-loop).
    return await _render_live(request, store, job_id)


@router.post("/ui/jobs/{job_id}/confirm", response_class=HTMLResponse)
async def ui_confirm_job(
    request: Request, job_id: str, storage: StorageDep, store: StoreDep
) -> HTMLResponse:
    """STEP 1.5 proceed: drop the confirm marker + requeue the paused job, then resume polling."""
    from autopsy.jobs.execute import confirm_marker_path

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is not None and row["status"] == "awaiting-confirmation":
        # Marker BEFORE requeue: a runner must not claim the resume before the YES is durable.
        await asyncio.to_thread(confirm_marker_path(storage.reports_path(job_id)).touch)
        await asyncio.to_thread(store.resume, job_id)
    return await _render_live(request, store, job_id)


@router.post("/ui/jobs/{job_id}/cancel", response_class=HTMLResponse)
async def ui_cancel_job(request: Request, job_id: str, store: StoreDep) -> HTMLResponse:
    """Cancel: a queued job ends at once; otherwise flag a running analyst (it composes a partial) or DECLINE a preflight
    pause (ends the job terminally). Either way, resume polling to show the outcome."""
    from autopsy.api.routes.jobs import CANCELLED_QUEUED

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is not None and not await asyncio.to_thread(
        store.cancel_queued, job_id, CANCELLED_QUEUED
    ):
        await asyncio.to_thread(store.request_cancel, job_id)
        if row["status"] == "awaiting-confirmation":
            await asyncio.to_thread(
                store.fail_if_active,
                job_id,
                "preflight declined — re-upload the artwork's own files (not the bundled runtime)",
            )
    return await _render_live(request, store, job_id)
