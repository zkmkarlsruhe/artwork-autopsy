"""STEP 1.5 preflight: read the persisted report + confirm the pause.

  - ``GET  /jobs/{id}/preflight``  the persisted :class:`PreflightReport` for a paused/run job.
  - ``POST /jobs/{id}/confirm``    the researcher's YES — drop the marker + requeue the paused job.

(The decline path is ``POST /jobs/{id}/cancel`` in ``jobs.py``.)
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException

from autopsy.api.deps import _PUBLIC_STATUS, StorageDep, StoreDep
from autopsy.domain.model import JobStatus

router = APIRouter()


@router.get("/jobs/{job_id}/preflight")
async def get_preflight(job_id: str, storage: StorageDep, store: StoreDep) -> dict[str, Any]:
    """The persisted :class:`PreflightReport` for a paused (or already-run) job.

    The UI/drive render this to put the "we found a possible bundled runtime — proceed?"
    question to the researcher. 404 if the job never reached preflight (nothing written)."""
    from autopsy.jobs.execute import read_preflight

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
    pf = await asyncio.to_thread(read_preflight, storage.reports_path(job_id))
    if pf is None:
        raise HTTPException(status_code=404, detail="no preflight report for this job")
    return {
        "job_id": job_id,
        "status": _PUBLIC_STATUS.get(row["status"], row["status"]),
        "awaiting_confirmation": row["status"] == JobStatus.AWAITING_CONFIRMATION.value,
        "preflight": pf,
    }


@router.post("/jobs/{job_id}/confirm")
async def confirm_preflight(job_id: str, storage: StorageDep, store: StoreDep) -> dict[str, Any]:
    """The researcher's YES at STEP 1.5: drop the confirm marker and requeue the paused job. The
    resumed child sees the marker, skips the gate, and analyses over the already-unpacked
    workspace (an installer CAN be the artwork — this never rejected, it only asked)."""
    from autopsy.jobs.execute import confirm_marker_path

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
    if row["status"] != JobStatus.AWAITING_CONFIRMATION.value:
        raise HTTPException(
            status_code=409,
            detail=f"job is not awaiting confirmation (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
        )
    # Marker BEFORE requeue: a runner must never claim the resume before the YES is durable.
    await asyncio.to_thread(confirm_marker_path(storage.reports_path(job_id)).touch)
    resumed = await asyncio.to_thread(store.resume, job_id)
    return {"job_id": job_id, "status": JobStatus.QUEUED.value, "resumed": resumed}
