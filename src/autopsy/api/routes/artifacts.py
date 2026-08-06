"""``GET /jobs/{id}/artifacts`` — the three deliverables: KB docs + manifest · Runbook · Suggestions
(DESIGN §6)."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from autopsy.api.deps import _PUBLIC_STATUS, StorageDep, _artifacts_from_disk, _ensure_store

router = APIRouter()


@router.get("/jobs/{job_id}/artifacts")
async def get_artifacts(job_id: str, request: Request, storage: StorageDep) -> dict[str, Any]:
    """Return the three artifacts: KB (docs + manifest) · Runbook · Suggestions (DESIGN §6).

    The DISK record (``write_artifacts`` under ``analysis/``) is the single source — the job
    store keeps only the result summary. The STORE row gates freshness first (codex CX5 P2):
    a superseding rerun leaves the previous run's ``analysis/`` on disk until the new child
    overwrites it, so an in-flight row must 409 instead of serving the stale record. A job the
    store doesn't know (pre-store analyses on old drives) still serves from disk; unknown
    everywhere is 404. A finished job's artifacts survive any restart (disk + Postgres).
    """
    # Freshness gate BEST-EFFORT (codex CX6 P2): a store outage must not make finished
    # on-disk artifacts unreadable — availability of the durable record beats staleness
    # gating when Postgres is down/absent (restart, migration, pre-store drives). The store is
    # built HERE (not via Depends) so its failure degrades to disk-only rather than 500ing.
    row = None
    try:
        store = await _ensure_store(request.app)
        row = await asyncio.to_thread(store.get_job, job_id)
    except Exception:
        pass  # degrade to disk-only; the gate below simply can't apply
    if row is not None and row["status"] not in ("done", "done-partial", "failed"):
        raise HTTPException(
            status_code=409,
            detail=f"artifacts not ready (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
        )
    disk = await asyncio.to_thread(_artifacts_from_disk, storage, job_id)
    if disk is not None:
        return disk
    if row is not None:
        raise HTTPException(
            status_code=409, detail=f"artifacts not on disk (status={row['status']})"
        )
    raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
