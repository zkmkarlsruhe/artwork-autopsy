"""Job lifecycle + views for the HTMX UI: upload+enqueue, the polled live/report view, and the
STEP-1.5 preflight confirm / cancel.

- ``POST /ui/jobs``                upload + optional intake context -> a queued job, live fragment.
- ``GET  /ui/jobs/{id}``           the polled live view: phase log while running, report when done.
- ``POST /ui/jobs/{id}/confirm``   STEP 1.5 proceed: drop the confirm marker + requeue, resume polling.
- ``POST /ui/jobs/{id}/cancel``    cooperative cancel (or decline a preflight pause), resume polling.
"""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse

from autopsy.domain.model import Job, JobStatus, SourceInfo
from autopsy.web.deps import (
    _POLL_SECONDS,
    StorageDep,
    StoreDep,
    _render_live,
    _report_diagrams,
    _report_summary,
    templates,
)

router = APIRouter()


@router.post("/ui/jobs", response_class=HTMLResponse)
async def ui_create_job(
    request: Request,
    storage: StorageDep,
    file: Annotated[UploadFile, File()],
    mode: Annotated[str, Form()] = "intake",
    context: Annotated[str | None, Form()] = None,
    host_os: Annotated[str | None, Form()] = None,
    runtime: Annotated[str | None, Form()] = None,
    year: Annotated[str | None, Form()] = None,
    artist: Annotated[str | None, Form()] = None,
    title: Annotated[str | None, Form()] = None,
    peripherals: Annotated[str | None, Form()] = None,
    network_notes: Annotated[str | None, Form()] = None,
    intended_behaviour: Annotated[str | None, Form()] = None,
) -> HTMLResponse:
    """Upload + optional intake context -> store -> a queued job row, return the live fragment."""
    from fastapi import HTTPException

    from autopsy.api import build_context
    from autopsy.atomicio import write_bytes_atomic

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    # Sanitize to a BASENAME (a ``../../`` filename would otherwise escape the job
    # dir / make _resolve raise a 500) and stage the bundle in the job WORKSPACE —
    # the exact dir the pipeline's unpack step reads. The old flat
    # ``jobs/<id>/<filename>`` put-key only coincided with the workspace under
    # LocalStorage; DriveStorage jobs found no bundle to unpack (mirrors POST /jobs).
    filename = Path(file.filename or "upload.bin").name or "upload.bin"
    data = await file.read()
    workspace = Path(storage.workspace_path(job_id))
    await asyncio.to_thread(write_bytes_atomic, workspace / filename, data)
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename=filename, members=0),
        mode=mode,
        workspace=storage.workspace_path(job_id),
        status=JobStatus.QUEUED,
        context=build_context(
            context,
            host_os,
            runtime,
            year,
            artist,
            title,
            peripherals,
            network_notes,
            intended_behaviour,
        ),
    )
    try:
        await request.app.state.submit(job)  # the API's submission path (409 on active dup)
    except HTTPException as exc:
        # HTMX swaps whatever comes back into the page — render a fragment, not raw JSON.
        return templates.TemplateResponse(
            request,
            "_error.html",
            {"job_id": job_id, "message": exc.detail},
            status_code=exc.status_code,
        )
    return templates.TemplateResponse(
        request,
        "_live.html",
        {"job_id": job_id, "poll_seconds": _POLL_SECONDS},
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
                },
            )
        # Terminal but NO report on disk (a job that failed early, or artifacts missing): a static
        # notice with NO polls. It must NOT fall through to the live view — the live view's /head
        # poll returns the terminal-reload trigger for a terminal job, which re-loads this view
        # every 2s = a full-screen redraw loop (the 'still blinking' bug).
        return templates.TemplateResponse(
            request,
            "_terminal.html",
            {"job_id": job_id, "status": row["status"], "error": row["error"]},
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
    """Cooperative cancel: flag a running analyst (it composes a partial) or DECLINE a preflight
    pause (ends the job terminally). Either way, resume polling to show the outcome."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is not None:
        await asyncio.to_thread(store.request_cancel, job_id)
        if row["status"] == "awaiting-confirmation":
            await asyncio.to_thread(
                store.fail_if_active,
                job_id,
                "preflight declined — re-upload the artwork's own files (not the bundled runtime)",
            )
    return await _render_live(request, store, job_id)
