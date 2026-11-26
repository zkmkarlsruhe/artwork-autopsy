"""Job lifecycle: upload+enqueue, live status, the incremental event tail, and cooperative cancel.

- ``POST /jobs``               multipart upload -> store -> a queued job row (202).
- ``GET  /jobs/{id}``          LIVE status: state machine + phase log + member progress (polled).
- ``GET  /jobs/{id}/events``   incremental progress tail (``?after=<event id>``).
- ``POST /jobs/{id}/cancel``   cooperative cancel (or decline a preflight pause).
"""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from autopsy.api.deps import (
    _PUBLIC_STATUS,
    SettingsDep,
    StorageDep,
    StoreDep,
    SubmitDep,
    build_context,
    stage_upload,
)
from autopsy.domain.model import Job, JobStatus, SourceInfo

router = APIRouter()


# -- POST /jobs : upload -> store -> enqueue (DESIGN §0/§2) -----------------
@router.post("/jobs")
async def create_job(
    request: Request,
    settings: SettingsDep,
    storage: StorageDep,
    submit: SubmitDep,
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
    offline_identity: Annotated[bool, Form()] = False,
) -> JSONResponse:
    """Accept ONE curated ``.zip`` + optional intake context, store it, enqueue an analysis job.

    The ``context`` free text + structured fields (host_os/runtime/year/... — DESIGN §9.1) are
    carried as HUMAN-authority priors the pipeline seeds before static-1.
    """
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    # Streamed, byte-capped, zip-only, basename-only — into ``<workspace>/<filename>``, where the
    # pipeline's unpack step reads it (``workspace_path()`` is the working dir for every backend).
    filename = await stage_upload(request, settings, storage, file, job_id)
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
        offline_identity=offline_identity,
    )
    await submit(job)
    return JSONResponse({"job_id": job_id, "status": JobStatus.QUEUED.value}, status_code=202)


# -- GET /jobs/{id} : LIVE status + phase log + member progress ------------
@router.get("/jobs/{job_id}")
async def get_job(job_id: str, storage: StorageDep, store: StoreDep) -> dict[str, Any]:
    """The polled live view: state machine + the event-derived phase log WHILE running.

    This is the "no more silent hour" endpoint (job-orchestration-design.md §5): queued,
    claimed/running with real phases and member counts, and the result summary once terminal.
    """
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")

    # The TAIL, not the head — a chatty job must show its latest phases + freshest counts.
    events = await asyncio.to_thread(store.events_tail, job_id)
    status = _PUBLIC_STATUS.get(row["status"], row["status"])
    out: dict[str, Any] = {
        "job_id": job_id,
        "status": status,
        "attempt": row["attempt"],
        "submitted_at": str(row["submitted_at"]),
        "started_at": str(row["claimed_at"]) if row["claimed_at"] else None,
        "finished_at": str(row["finished_at"]) if row["finished_at"] else None,
        "error": row["error"],
        "phase_log": [e["message"] for e in events],
    }
    # The freshest member-scan counts (static-1 progress bar fodder).
    for e in reversed(events):
        if e["members_total"] is not None:
            out["progress"] = {"done": e["members_done"], "total": e["members_total"]}
            break
    result = row["result"]
    if result:
        out["summary"] = {
            "verdict": result.get("verdict", ""),
            "work_kind": result.get("work_kind", ""),
            "confidence": result.get("confidence", ""),
            "entry_point": result.get("entry_point"),
        }
    if result:
        # The status turns terminal on the deterministic record; the LLM narration and the PDFs
        # follow (minutes). ``pdf_ready`` says when the report PDFs are on disk.
        if result.get("artifacts"):
            out["artifacts"] = result["artifacts"]
        out["pdf_ready"] = await asyncio.to_thread(_pdfs_written, storage.reports_path(job_id))
    # STEP 1.5 PAUSE — surface the preflight report inline so the UI/drive can render the
    # confirm card straight off the poll (result summary first, disk as the durable fallback).
    if row["status"] == JobStatus.AWAITING_CONFIRMATION.value:
        from autopsy.jobs.execute import read_preflight

        pf = (result or {}).get("preflight") or await asyncio.to_thread(
            read_preflight, storage.reports_path(job_id)
        )
        if pf:
            out["preflight"] = pf
    return out


def _pdfs_written(reports_path: str) -> bool:
    from autopsy.report.artifacts import PDF_NAMES

    return all((Path(reports_path) / n).is_file() for n in PDF_NAMES)


# -- GET /jobs/{id}/events : incremental progress tail (polling UIs) -------
@router.get("/jobs/{job_id}/events")
async def get_events(job_id: str, store: StoreDep, after: int = 0) -> dict[str, Any]:
    """Events with ``id > after`` — a UI polls with the last id it saw and appends the delta."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
    events = await asyncio.to_thread(store.events, job_id, after_id=after)
    return {
        "job_id": job_id,
        "status": _PUBLIC_STATUS.get(row["status"], row["status"]),
        "events": [
            {
                "id": e["id"],
                "ts": str(e["ts"]),
                "phase": e["phase"],
                "message": e["message"],
                "done": e["members_done"],
                "total": e["members_total"],
            }
            for e in events
        ],
    }


#: The terminal note of a job cancelled before any runner started it.
CANCELLED_QUEUED = "cancelled by the researcher before the analysis started"


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, store: StoreDep) -> dict[str, Any]:
    """Cancel. A job no runner has claimed yet ends at once (terminal ``failed``). A RUNNING (capless) analyst polls the flag and composes a partial; an
    awaiting-confirmation job is the researcher DECLINING the preflight — ended terminally with
    the decline note (the upload should be re-done with the artwork's own files)."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
    if await asyncio.to_thread(store.cancel_queued, job_id, CANCELLED_QUEUED):
        return {"job_id": job_id, "status": JobStatus.FAILED.value, "cancelled": True}
    await asyncio.to_thread(store.request_cancel, job_id)
    if row["status"] == JobStatus.AWAITING_CONFIRMATION.value:
        await asyncio.to_thread(
            store.fail_if_active,
            job_id,
            "preflight declined — re-upload the artwork's own files (not the bundled runtime)",
        )
        return {"job_id": job_id, "status": JobStatus.FAILED.value, "cancelled": True}
    return {
        "job_id": job_id,
        "status": _PUBLIC_STATUS.get(row["status"], row["status"]),
        "cancel_requested": True,
    }
