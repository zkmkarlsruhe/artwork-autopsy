"""Shared API foundation: the lazy job-store plumbing, disk-record readers, and the FastAPI
``Depends`` providers the routers hang off of.

This module owns the pieces every router needs (storage, the Postgres-backed job store, the
submission path, the intake-context builder) so the routers stay flat, module-level, and testable.
``create_app`` (``api/__init__.py``) re-exports the public names (``build_context``,
``_artifacts_from_disk``, ``_build_jobstore``) for backwards compatibility — the web UI + tests
still import them from ``autopsy.api``.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request

from autopsy.config import Settings
from autopsy.domain.model import Job, JobContext, JobStatus
from autopsy.domain.ports import Storage
from autopsy.storage import build_storage

# ---------------------------------------------------------------------------
# The job store — Postgres-backed registry + queue (lazy; patchable in tests)
# ---------------------------------------------------------------------------

#: Store statuses -> the public API vocabulary: a *claimed* job (runner took it, child booting)
#: reads as ``running``; a *staging* job (bundle being staged post-accept) reads as ``queued`` —
#: from the outside the internal states are just "in flight".
_PUBLIC_STATUS = {"claimed": JobStatus.RUNNING.value, "staging": JobStatus.QUEUED.value}


def _build_jobstore(settings: Settings) -> Any:
    """Construct + connect the store (SYNC — called through ``asyncio.to_thread``).

    Lazy import so the API module imports without psycopg installed; tests patch THIS to return a
    structural fake with the same sync surface (submit/get_job/events/…).
    """
    from autopsy.jobs import JobStore

    store = JobStore(settings.jobstore.database_url)
    store.ensure_schema()
    return store


def _artifacts_from_disk(storage: Storage, job_id: str) -> dict[str, Any] | None:
    """Reconstruct a job's artifacts from the durable disk record, or ``None`` if absent.

    The runner's child writes the deliverables under ``storage.reports_path`` (``analysis/`` on an
    artwork drive, ``jobs/<id>/analysis/`` locally) via ``write_artifacts`` — the durable record.
    This reads ``manifest.json`` + ``runbook.json`` + ``suggestions.json`` + ``kb/*.md`` back into
    the shape ``GET /jobs/{id}/artifacts`` serves.
    """
    if not job_id or "/" in job_id or ".." in job_id:
        return None
    try:
        base = Path(storage.reports_path(job_id))
    except Exception:
        return None
    manifest_p = base / "manifest.json"
    if not manifest_p.is_file():
        return None
    try:
        manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
        runbook_p = base / "runbook.json"
        runbook = json.loads(runbook_p.read_text(encoding="utf-8")) if runbook_p.is_file() else None
        sugg_p = base / "suggestions.json"
        suggestions = json.loads(sugg_p.read_text(encoding="utf-8")) if sugg_p.is_file() else None
        docs: list[dict[str, str]] = []
        kb_dir = base / "kb"
        if kb_dir.is_dir():
            for doc in sorted(kb_dir.glob("*.md")):
                docs.append({"name": doc.name, "body": doc.read_text(encoding="utf-8")})
    except (OSError, ValueError):
        return None
    return {
        "job_id": job_id,
        "kb": {"manifest": manifest, "docs": docs},
        "runbook": runbook,
        "suggestions": suggestions,
        "status": manifest.get("status"),
    }


def build_context(
    context: str | None = None,
    host_os: str | None = None,
    runtime: str | None = None,
    year: str | None = None,
    artist: str | None = None,
    title: str | None = None,
    peripherals: str | None = None,
    network_notes: str | None = None,
    intended_behaviour: str | None = None,
) -> JobContext:
    """Build a HUMAN-authority ``JobContext`` from the intake form fields (DESIGN §9.1).

    ``context`` is free text; the rest are the structured fields. ``peripherals`` is a comma-list.
    All optional — an all-empty context seeds nothing.
    """
    return JobContext(
        text=context or None,
        host_os=host_os or None,
        runtime=runtime or None,
        year=year or None,
        artist=artist or None,
        title=title or None,
        peripherals=[p.strip() for p in (peripherals or "").split(",") if p.strip()],
        network_notes=network_notes or None,
        intended_behaviour=intended_behaviour or None,
    )


# ---------------------------------------------------------------------------
# FastAPI dependency providers — the closures create_app used to inline
# ---------------------------------------------------------------------------


def get_settings(request: Request) -> Settings:
    """The app's ``Settings`` (stashed on ``app.state`` at construction)."""
    settings: Settings = request.app.state.settings
    return settings


SettingsDep = Annotated[Settings, Depends(get_settings)]


def get_storage(request: Request) -> Storage:
    """A fresh ``Storage`` for the configured backend (cheap; per-request)."""
    return build_storage(request.app.state.settings)


StorageDep = Annotated[Storage, Depends(get_storage)]


async def _ensure_store(app: Any) -> Any:
    """Build the job store on first use (guarded so two concurrent first requests share one pool).

    Resolves ``_build_jobstore`` through the ``autopsy.api`` namespace at call time so tests that
    ``monkeypatch.setattr(api_module, "_build_jobstore", ...)`` take effect here too.
    """
    if app.state.jobstore is None:
        async with app.state.store_lock:
            if app.state.jobstore is None:
                from autopsy.api import _build_jobstore

                app.state.jobstore = await asyncio.to_thread(_build_jobstore, app.state.settings)
    return app.state.jobstore


async def get_store(request: Request) -> Any:
    """The lazily-built, Postgres-backed job store (the registry + queue)."""
    return await _ensure_store(request.app)


StoreDep = Annotated[Any, Depends(get_store)]


async def submit_job(store: Any, settings: Settings, job: Job, *, claimable: bool = True) -> None:
    """Store the job — 409 when the same artwork is already in flight.

    ``claimable=False`` parks it in ``staging`` (duplicate-blocking, not claimable) until the caller
    finishes staging and releases it — the drive path's claim-before-staged guard.
    """
    from autopsy.jobs import ActiveJobError
    from autopsy.jobs.execute import job_timeout

    try:
        await asyncio.to_thread(
            store.submit,
            job,
            timeout_s=job_timeout(settings),
            max_attempts=settings.jobstore.max_attempts,
            claimable=claimable,
        )
    except ActiveJobError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


#: The submission callable a route depends on: ``await submit(job, claimable=...)``.
SubmitFn = Callable[..., Awaitable[None]]


async def get_submit(request: Request) -> SubmitFn:
    """A bound submission path — the same one the web UI reuses via ``app.state.submit``.

    Resolves the (Postgres) store LAZILY — inside ``_submit``, only when a job is actually submitted —
    NOT at dependency-resolution time. A route that rejects before submitting (e.g. ``/jobs/drive``
    409ing a non-drive backend) must not block 30s on a store connection just because it declared
    ``SubmitDep`` (the api-split regression this fixes)."""
    app = request.app
    settings: Settings = app.state.settings

    async def _submit(job: Job, *, claimable: bool = True) -> None:
        store = await _ensure_store(app)
        await submit_job(store, settings, job, claimable=claimable)

    return _submit


SubmitDep = Annotated[SubmitFn, Depends(get_submit)]
