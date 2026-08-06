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

The route handlers live in ``api/routes/`` (one :class:`~fastapi.APIRouter` per concern) and hang
off the shared dependencies in ``api/deps.py``. ``create_app`` is just app construction +
``include_router`` + the lazy-store state; the shared helpers (``build_context``,
``_artifacts_from_disk``, ``_build_jobstore``) are re-exported here for the web UI + tests that
import them from ``autopsy.api``.
"""

from __future__ import annotations

import asyncio

from fastapi import FastAPI

from autopsy.api.deps import (
    _artifacts_from_disk,
    _build_jobstore,
    _ensure_store,
    build_context,
    submit_job,
)
from autopsy.api.routes import (
    artifacts_router,
    drive_router,
    enrich_router,
    health_router,
    jobs_router,
    preflight_router,
)
from autopsy.config import Settings, get_settings
from autopsy.domain.model import Job


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI app. Mounts the web UI only when ``web_ui.enabled`` (else the route 404s)."""
    settings = settings or get_settings()
    app = FastAPI(title="artwork-autopsy", version="0.1.0")
    app.state.settings = settings
    app.state.jobstore = None  # built lazily on first use (or injected by tests/web)
    app.state.store_lock = asyncio.Lock()  # two concurrent first requests must not build two pools

    async def _submit(job: Job, *, claimable: bool = True) -> None:
        """The web UI reuses this submission path via ``app.state.submit``."""
        store = await _ensure_store(app)
        await submit_job(store, settings, job, claimable=claimable)

    app.state.submit = _submit

    app.include_router(health_router)
    app.include_router(drive_router)
    app.include_router(jobs_router)
    app.include_router(preflight_router)
    app.include_router(artifacts_router)
    app.include_router(enrich_router)

    if settings.web_ui.enabled:
        from autopsy.web import mount_web_ui

        mount_web_ui(app)

    return app


__all__ = ["_artifacts_from_disk", "_build_jobstore", "build_context", "create_app"]
