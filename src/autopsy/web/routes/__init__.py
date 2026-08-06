"""The HTMX/Jinja UI routers — one :class:`fastapi.APIRouter` per concern, assembled by
``mount_web_ui``."""

from __future__ import annotations

from autopsy.web.routes.chat import router as chat_router
from autopsy.web.routes.jobs import router as jobs_router
from autopsy.web.routes.pages import router as pages_router

__all__ = ["chat_router", "jobs_router", "pages_router"]
