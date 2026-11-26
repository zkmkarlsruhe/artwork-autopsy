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
import contextlib
import json
import os
import zipfile
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, UploadFile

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


#: The rendered report files served by ``GET /jobs/{id}/<name>`` -> their media type.
REPORT_FILES: dict[str, str] = {
    "researcher-report.html": "text/html",
    "researcher-report.pdf": "application/pdf",
    "report.html": "text/html",
    "report.pdf": "application/pdf",
}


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
    checkpoint = False
    if not manifest_p.is_file():
        # Killed-run fallback: no final record, but the partial-on-kill checkpoint may be there
        # (written between phases under its OWN name so it can never shadow a final record or a
        # previous run's completed analysis). Served flagged, so clients can tell it apart.
        from autopsy.report.artifacts import CHECKPOINT_MANIFEST

        manifest_p = base / CHECKPOINT_MANIFEST
        checkpoint = True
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
        "checkpoint": checkpoint,
        # The rendered reports, as download links (``GET /jobs/{id}/<name>``, researcher report and
        # technical annex, each HTML + PDF); ``None``
        # while absent (a checkpoint has none; the PDF lands moments after the record).
        "reports": {
            name: (f"/jobs/{job_id}/{name}" if (base / name).is_file() else None)
            for name in REPORT_FILES
        },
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


#: Local-file-header / empty-archive signatures: a curated upload starts with one of these.
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")

NOT_A_ZIP = (
    "Only a .zip file can be uploaded. Put everything that belongs to the work (folders, disc "
    "images such as .iso, .cdr, .toast or .dmg, documentation) into one .zip and upload that."
)


def _readable_zip(path: Path) -> bool:
    """The zip's central directory reads (signatures alone survive a damaged or truncated file)."""
    try:
        with zipfile.ZipFile(path) as zf:
            zf.infolist()
        return True
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return False


def _size_words(n: int) -> str:
    return f"{n / 1024**3:.0f} GB" if n >= 1024**3 else f"{n / 1024**2:.0f} MB"


async def stage_upload(
    request: Request, settings: Settings, storage: Storage, file: UploadFile, job_id: str
) -> str:
    """Stream an uploaded bundle into the job workspace; returns the sanitized file name.

    Shared by ``POST /jobs`` and the web upload. Intake is ONE curated ``.zip``: the first bytes
    must carry a zip signature and the whole file must read as a zip (a raw disc image belongs
    INSIDE the zip, where the unpack step reaches it) — 415 otherwise. The client file name is
    reduced to a BASENAME (a ``../../`` name would escape the job dir), the body is STREAMED in
    bounded chunks (never read whole), and the byte ceiling is enforced on the declared length
    (fast 413) and while streaming (the header can lie). A refused upload leaves no file behind."""
    from autopsy.atomicio import UploadTooLarge, stream_bytes_atomic

    max_upload = settings.storage.max_upload_bytes
    too_large = (
        f"The file is larger than the upload limit of {_size_words(max_upload)}."
        if max_upload > 0
        else ""
    )
    filename = Path(file.filename or "upload.zip").name or "upload.zip"
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and max_upload > 0 and int(declared) > max_upload:
        raise HTTPException(status_code=413, detail=too_large)
    head = await file.read(4)
    if head not in _ZIP_MAGIC:
        raise HTTPException(status_code=415, detail=NOT_A_ZIP)

    async def _chunks() -> AsyncIterator[bytes]:
        yield head
        while chunk := await file.read(1024 * 1024):
            yield chunk

    workspace = Path(storage.workspace_path(job_id))
    dest = workspace / filename
    try:
        await stream_bytes_atomic(dest, _chunks(), max_bytes=max_upload)
        if not await asyncio.to_thread(_readable_zip, dest):
            dest.unlink(missing_ok=True)
            raise HTTPException(
                status_code=415,
                detail="The .zip file is damaged or incomplete and cannot be opened. "
                "Pack it again and upload the new file.",
            )
    except UploadTooLarge as exc:
        raise HTTPException(status_code=413, detail=too_large) from exc
    finally:
        if not dest.exists():  # refused: drop the (empty) job dir the workspace call made
            with contextlib.suppress(OSError):
                os.rmdir(workspace)
    return filename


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
