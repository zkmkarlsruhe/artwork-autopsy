"""HTMX/Jinja web UI — server-rendered, mountable + disable-able (charter / DESIGN §2.1).

No node build chain. ``mount_web_ui(app)`` attaches the routes; the API only calls it when
``web_ui.enabled`` (fleet mode -> the UI 404s — DESIGN §2.1). The UI is three server-rendered views
over the same engine the REST API drives (DESIGN §1.3):

  - a DROP ZONE that posts an archive to ``POST /ui/jobs`` (multipart) and swaps in the live view;
  - a LIVE PHASE-LOG that HTMX-polls ``GET /ui/jobs/{id}`` every couple of seconds (transparency —
    DESIGN §1.3: the user watches it reason, round by round);
  - a REPORT CARD that renders the ``IntakeReport`` as the 3-layer host / guest / network sections +
    entry point + fidelity risks + suggestions once the job completes (DESIGN §6.1 / §1B).

The web routes reuse the API's job-store plumbing (``app.state.submit`` / ``app.state.jobstore``,
set up by ``create_app``), so the UI and the REST API see the same jobs — and the live view now
renders the store's REAL event tail (phases + member counts), not a bare spinner.

The route handlers live in ``web/routes/`` (one :class:`~fastapi.APIRouter` per concern) and hang
off the shared dependencies + render helpers in ``web/deps.py``. ``mount_web_ui`` is just the static
mount + ``include_router`` registration.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from autopsy.web.routes import chat_router, jobs_router, pages_router

_HERE = Path(__file__).parent


def mount_web_ui(app: FastAPI) -> None:
    """Attach the web UI routes + static files to ``app`` (DESIGN §1.3)."""
    app.mount("/static", StaticFiles(directory=str(_HERE / "static")), name="static")
    app.include_router(pages_router)
    app.include_router(jobs_router)
    app.include_router(chat_router)


__all__ = ["mount_web_ui"]
