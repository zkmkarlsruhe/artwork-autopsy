"""``POST /jobs/drive`` — submit an artwork already staged on a drive by id (the drive IS the job).

For the sibling vmctl workbench (research-vm-controller research/68): the bundle is ALREADY on disk
in the drive's ``artwork/`` dir, so submission is by id, not upload. Requires storage backend
'drive'. ``job_id == artwork_id``, so a re-run supersedes the previous analysis of the same artwork.
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from autopsy.api.deps import StorageDep, SubmitDep, _ensure_store, build_context
from autopsy.domain.model import Job, JobStatus, SourceInfo

router = APIRouter()


@router.post("/jobs/drive")
async def create_drive_job(
    payload: dict[str, Any],
    request: Request,
    storage: StorageDep,
    submit: SubmitDep,
) -> JSONResponse:
    from autopsy.storage.drive import DriveStorage

    if not isinstance(storage, DriveStorage):
        raise HTTPException(status_code=409, detail="storage backend is not 'drive'")
    artwork_id = str(payload.get("artwork_id") or "").strip()
    if not artwork_id:
        raise HTTPException(status_code=422, detail="artwork_id required")
    # Validate WITHOUT touching the workspace: a rejected resubmission (409 below) must not
    # have mutated a live run's working tree (codex CX5 P1). Staging happens only after the
    # store accepted the job.
    try:
        filename = storage.resolve_bundle(artwork_id, payload.get("filename") or None)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    # Resolve the (Postgres) store only NOW — after the cheap backend/arg/bundle checks — so a
    # non-drive backend 409s instantly instead of blocking on a store connection. StoreDep as an
    # eager Depends would connect BEFORE the 409 above (the api-split regression this fixes).
    store = await _ensure_store(request.app)
    job = Job(
        job_id=artwork_id,
        source=SourceInfo(key="local", filename=filename, members=0),
        mode=str(payload.get("mode") or "intake"),
        workspace=storage.workspace_path(artwork_id),
        status=JobStatus.QUEUED,
        context=build_context(
            payload.get("context"),
            payload.get("host_os"),
            payload.get("runtime"),
            payload.get("year"),
            payload.get("artist"),
            payload.get("title"),
            payload.get("peripherals"),
            payload.get("network_notes"),
            payload.get("intended_behaviour"),
        ),
        offline_identity=payload.get("offline_identity") in (True, "true", "1", "on"),
        llm_api_key=str(payload.get("llm_api_key") or "") or None,  # BYO-AI: caller's LiteLLM key
    )
    # Accept as STAGING (duplicate-blocking, not claimable), stage the bundle, then release
    # to queued — a runner can never claim a job whose bundle is still being staged.
    await submit(job, claimable=False)
    try:
        await asyncio.to_thread(storage.stage_bundle, artwork_id, filename)
    except Exception as exc:  # accepted but unstageable — fail the row, never leave it parked
        msg = f"staging failed: {exc}"
        await asyncio.to_thread(store.fail_if_active, artwork_id, msg)
        raise HTTPException(status_code=500, detail=msg) from exc
    released = await asyncio.to_thread(store.release_staged, artwork_id)
    if not released:
        # The stale sweep expired this staging row mid-copy (or something failed it) — a 202
        # here would promise a run that will never happen (CX7 P1).
        row = await asyncio.to_thread(store.get_job, artwork_id)
        detail = (row or {}).get("error") or "staging row vanished"
        raise HTTPException(status_code=500, detail=f"staging not released: {detail}")
    return JSONResponse(
        {"job_id": artwork_id, "filename": filename, "status": JobStatus.QUEUED.value},
        status_code=202,
    )
