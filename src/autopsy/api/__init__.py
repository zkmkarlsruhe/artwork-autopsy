"""The REST API — the standalone service's programmatic surface (DESIGN §2 · §6).

Endpoints over the one engine (DESIGN §2 box + job-orchestration-design.md):

  - ``POST /jobs``            multipart upload -> store via ``Storage`` -> a ``jobs`` row (202).
  - ``POST /jobs/drive``      submit an artwork already on a drive by id (the drive IS the job).
  - ``GET  /jobs/{id}``       LIVE status: state machine + phase log + member progress (polled).
  - ``GET  /jobs/{id}/events``  incremental progress tail (``?after=<event id>``).
  - ``GET  /jobs/{id}/artifacts``  the three artifacts: KB docs + manifest, Runbook, Suggestions.
  - ``POST /enrich``          a known tool/binary ref -> ``domain.enrich`` -> ``EnrichmentProposal``.

This is an ADAPTER layer (charter ports & adapters): the API may import ``reason/`` for the AI
paths and the ``jobs`` store adapter — the DOMAIN stays framework-free. The web UI is mounted ONLY
when ``settings.web_ui.enabled`` (fleet mode -> the UI route 404s, the API still serves).

The job store IS the registry (Postgres — survives API restarts; the runners share it). The store
is built lazily via ``_build_jobstore`` (patchable in tests: a structural fake with the same sync
surface drops in); the API hops to it through ``asyncio.to_thread`` — every call is milliseconds.
Analysis itself never runs here: runners claim from the same store (subprocess-per-job).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from autopsy.atomicio import write_bytes_atomic
from autopsy.config import Settings, get_settings
from autopsy.domain.model import Job, JobContext, JobStatus, SourceInfo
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


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI app. Mounts the web UI only when ``web_ui.enabled`` (else the route 404s)."""
    settings = settings or get_settings()
    app = FastAPI(title="artwork-autopsy", version="0.1.0")
    app.state.settings = settings
    app.state.jobstore = None  # built lazily on first use (or injected by tests/web)

    def _storage() -> Storage:
        return build_storage(settings)

    _store_lock = asyncio.Lock()

    async def _store() -> Any:
        if app.state.jobstore is None:
            async with _store_lock:  # two concurrent first requests must not build two pools
                if app.state.jobstore is None:
                    app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        return app.state.jobstore

    async def _submit(job: Job, *, claimable: bool = True) -> None:
        """Store the job — 409 when the same artwork is already in flight.

        ``claimable=False`` parks it in ``staging`` (duplicate-blocking, not claimable) until
        the caller finishes staging and releases it — the drive path's claim-before-staged guard.
        """
        from autopsy.jobs import ActiveJobError
        from autopsy.jobs.execute import job_timeout

        store = await _store()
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

    app.state.submit = _submit  # the web UI reuses the same submission path

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    # -- POST /jobs/drive : run a job rooted at an artwork drive ------------
    # For the sibling vmctl workbench (research-vm-controller research/68): the
    # bundle is ALREADY on disk in the drive's artwork/ dir, so submission is by
    # id, not upload. Requires storage backend 'drive'. job_id == artwork_id, so
    # a re-run supersedes the previous analysis of the same artwork.
    @app.post("/jobs/drive")
    async def create_drive_job(payload: dict[str, Any]) -> JSONResponse:
        from autopsy.storage.drive import DriveStorage

        storage = _storage()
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
            llm_api_key=str(payload.get("llm_api_key") or "") or None,  # BYO-AI: caller's LiteLLM key
        )
        # Accept as STAGING (duplicate-blocking, not claimable), stage the bundle, then release
        # to queued — a runner can never claim a job whose bundle is still being staged.
        await _submit(job, claimable=False)
        store = await _store()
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

    # -- POST /jobs : upload -> store -> enqueue (DESIGN §0/§2) -------------
    @app.post("/jobs")
    async def create_job(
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
        storage = _storage()
        # Sanitize the client-supplied filename to a BASENAME — never trust it as a path (a
        # ``../../`` filename would otherwise escape the job dir; the storage guard is the backstop).
        filename = Path(file.filename or "upload.bin").name or "upload.bin"
        data = await file.read()
        # Stage the bundle where the pipeline's unpack step reads it: ``<workspace>/<filename>``.
        # ``workspace_path()`` is the local working dir for EVERY backend (``state/jobs/<id>`` for
        # local + the s3 scratch, ``<id>/unpacked`` for the artwork-drive), so this mirrors the CLI
        # and works for all three. The old flat ``jobs/<id>/<filename>`` put-key only *coincided*
        # with the workspace under LocalStorage — DriveStorage jobs found no bundle to unpack.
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
        await _submit(job)
        return JSONResponse({"job_id": job_id, "status": JobStatus.QUEUED.value}, status_code=202)

    # -- GET /jobs/{id} : LIVE status + phase log + member progress --------
    @app.get("/jobs/{job_id}")
    async def get_job(job_id: str) -> dict[str, Any]:
        """The polled live view: state machine + the event-derived phase log WHILE running.

        This is the "no more silent hour" endpoint (job-orchestration-design.md §5): queued,
        claimed/running with real phases and member counts, and the result summary once terminal.
        """
        store = await _store()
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
                read_preflight, _storage().reports_path(job_id)
            )
            if pf:
                out["preflight"] = pf
        return out

    # -- GET /jobs/{id}/events : incremental progress tail (polling UIs) ---
    @app.get("/jobs/{job_id}/events")
    async def get_events(job_id: str, after: int = 0) -> dict[str, Any]:
        """Events with ``id > after`` — a UI polls with the last id it saw and appends the delta."""
        store = await _store()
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

    # -- STEP 1.5 preflight: read the report + confirm / cancel the pause ---
    @app.get("/jobs/{job_id}/preflight")
    async def get_preflight(job_id: str) -> dict[str, Any]:
        """The persisted :class:`PreflightReport` for a paused (or already-run) job.

        The UI/drive render this to put the "we found a possible bundled runtime — proceed?"
        question to the researcher. 404 if the job never reached preflight (nothing written)."""
        from autopsy.jobs.execute import read_preflight

        store = await _store()
        row = await asyncio.to_thread(store.get_job, job_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
        pf = await asyncio.to_thread(read_preflight, _storage().reports_path(job_id))
        if pf is None:
            raise HTTPException(status_code=404, detail="no preflight report for this job")
        return {
            "job_id": job_id,
            "status": _PUBLIC_STATUS.get(row["status"], row["status"]),
            "awaiting_confirmation": row["status"] == JobStatus.AWAITING_CONFIRMATION.value,
            "preflight": pf,
        }

    @app.post("/jobs/{job_id}/confirm")
    async def confirm_preflight(job_id: str) -> dict[str, Any]:
        """The researcher's YES at STEP 1.5: drop the confirm marker and requeue the paused job. The
        resumed child sees the marker, skips the gate, and analyses over the already-unpacked
        workspace (an installer CAN be the artwork — this never rejected, it only asked)."""
        from autopsy.jobs.execute import confirm_marker_path

        store = await _store()
        row = await asyncio.to_thread(store.get_job, job_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"unknown job {job_id}")
        if row["status"] != JobStatus.AWAITING_CONFIRMATION.value:
            raise HTTPException(
                status_code=409,
                detail=f"job is not awaiting confirmation (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
            )
        # Marker BEFORE requeue: a runner must never claim the resume before the YES is durable.
        await asyncio.to_thread(confirm_marker_path(_storage().reports_path(job_id)).touch)
        resumed = await asyncio.to_thread(store.resume, job_id)
        return {"job_id": job_id, "status": JobStatus.QUEUED.value, "resumed": resumed}

    @app.post("/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str) -> dict[str, Any]:
        """Cooperative cancel. A RUNNING (capless) analyst polls the flag and composes a partial; an
        awaiting-confirmation job is the researcher DECLINING the preflight — ended terminally with
        the decline note (the upload should be re-done with the artwork's own files)."""
        store = await _store()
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

    # -- GET /jobs/{id}/artifacts : the three deliverables (DESIGN §6) -----
    @app.get("/jobs/{job_id}/artifacts")
    async def get_artifacts(job_id: str) -> dict[str, Any]:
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
        # gating when Postgres is down/absent (restart, migration, pre-store drives).
        row = None
        try:
            store = await _store()
            row = await asyncio.to_thread(store.get_job, job_id)
        except Exception:
            pass  # degrade to disk-only; the gate below simply can't apply
        if row is not None and row["status"] not in ("done", "done-partial", "failed"):
            raise HTTPException(
                status_code=409,
                detail=f"artifacts not ready (status={_PUBLIC_STATUS.get(row['status'], row['status'])})",
            )
        disk = await asyncio.to_thread(_artifacts_from_disk, _storage(), job_id)
        if disk is not None:
            return disk
        if row is not None:
            raise HTTPException(
                status_code=409, detail=f"artifacts not on disk (status={row['status']})"
            )
        raise HTTPException(status_code=404, detail=f"unknown job {job_id}")

    # -- POST /enrich : a known binary -> EnrichmentProposal (DESIGN §3.5/§6.4) --
    @app.post("/enrich")
    async def enrich_tool(
        tool_id: Annotated[str, Form()],
        file: Annotated[UploadFile | None, File()] = None,
        source_uri: Annotated[str | None, Form()] = None,
        context: Annotated[str | None, Form()] = None,
        host_os: Annotated[str | None, Form()] = None,
        runtime: Annotated[str | None, Form()] = None,
        year: Annotated[str | None, Form()] = None,
    ) -> dict[str, Any]:
        """Run ``domain.enrich`` over ONE known catalog binary -> ``EnrichmentProposal``.

        The API instantiates the REAL ``PydanticAIReasoner`` from config (adapter layer may import
        ``reason/``) and runs the pure-domain ``enrich`` over the ports. The binary may arrive as a
        multipart ``file`` or be referenced by ``source_uri`` (already in storage).
        """
        from autopsy.domain.enrich import enrich
        from autopsy.reason.pydanticai import PydanticAIReasoner

        job_id = f"enrich-{uuid.uuid4().hex[:12]}"
        storage = _storage()
        if file is not None:
            data = await file.read()
            # Sanitize to a basename — the tool_id must never act as a path (traversal guard).
            safe_name = Path(tool_id).name or "tool.bin"
            await storage.put(f"jobs/{job_id}/{safe_name}", data)
            key = "local"
        elif source_uri is not None:
            key = source_uri
        else:
            raise HTTPException(status_code=422, detail="provide a file or a source_uri")

        job = Job(
            job_id=job_id,
            source=SourceInfo(key=key, filename=tool_id, members=1),
            mode="enrich",
            workspace=storage.workspace_path(job_id),
            status=JobStatus.RUNNING,
            context=build_context(context, host_os, runtime, year),
        )
        reasoner = PydanticAIReasoner(settings)
        proposal = await enrich(job, reasoner=reasoner, storage=storage)
        return proposal.model_dump(mode="json")

    if settings.web_ui.enabled:
        from autopsy.web import mount_web_ui

        mount_web_ui(app)

    return app


__all__ = ["build_context", "create_app"]
