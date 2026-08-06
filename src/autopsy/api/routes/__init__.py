"""The REST API routers — one :class:`fastapi.APIRouter` per concern, assembled by ``create_app``."""

from __future__ import annotations

from autopsy.api.routes.artifacts import router as artifacts_router
from autopsy.api.routes.drive import router as drive_router
from autopsy.api.routes.enrich import router as enrich_router
from autopsy.api.routes.health import router as health_router
from autopsy.api.routes.jobs import router as jobs_router
from autopsy.api.routes.preflight import router as preflight_router

__all__ = [
    "artifacts_router",
    "drive_router",
    "enrich_router",
    "health_router",
    "jobs_router",
    "preflight_router",
]
