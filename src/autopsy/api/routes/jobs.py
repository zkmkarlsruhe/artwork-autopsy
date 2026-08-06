"""Job lifecycle: upload+enqueue, live status, the incremental event tail, and cooperative cancel.

- ``POST /jobs``               multipart upload -> store -> a queued job row (202).
- ``GET  /jobs/{id}``          LIVE status: state machine + phase log + member progress (polled).
- ``GET  /jobs/{id}/events``   incremental progress tail (``?after=<event id>``).
- ``POST /jobs/{id}/cancel``   cooperative cancel (or decline a preflight pause).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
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
)
from autopsy.atomicio import UploadTooLarge, stream_bytes_atomic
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
) -> JSONResponse:
    """Accept a multipart upload + optional intake context, store it, enqueue an analysis job.

    The ``context`` free text + structured fields (host_os/runtime/year/... — DESIGN §9.1) are
    carried as HUMAN-authority priors the pipeline seeds before static-1.
    """
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    max_upload = settings.storage.max_upload_bytes
    # Sanitize the client-supplied filename to a BASENAME — never trust it as a path (a
    # ``../../`` filename would otherwise escape the job dir; the storage guard is the backstop).
    filename = Path(file.filename or "upload.bin").name or "upload.bin"
    # Fast reject on a declared oversize body (the header can lie — the streamed cap below is the
    # real backstop), so a hostile client learns 413 before sending a single byte.
    declared = request.headers.get("content-length")
    if declared and max_upload > 0 and int(declared) > max_upload:
        raise HTTPException(status_code=413, detail=f"upload exceeds {max_upload}-byte ceiling")
    # STREAM the multipart body to disk in bounded chunks — never ``await file.read()`` the whole
    # upload into RAM (a large/hostile bundle would OOM the API). The write is atomic (temp file
    # + fsync + os.replace) and aborts the moment the byte cap is crossed. Staged where the
    # pipeline's unpack step reads it: ``<workspace>/<filename>`` (``workspace_path()`` is the
    # local working dir for EVERY backend — local scratch, s3 scratch, artwork-drive unpacked).
    workspace = Path(storage.workspace_path(job_id))

    async def _chunks() -> AsyncIterator[bytes]:
        while chunk := await file.read(1024 * 1024):
            yield chunk

    try:
        await stream_bytes_atomic(workspace / filename, _chunks(), max_bytes=max_upload)
    except UploadTooLarge as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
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


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, store: StoreDep) -> dict[str, Any]:
    """Cooperative cancel. A RUNNING (capless) analyst polls the flag and composes a partial; an
    awaiting-confirmation job is the researcher DECLINING the preflight — ended terminally with
    the decline note (the upload should be re-done with the artwork's own files)."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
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
