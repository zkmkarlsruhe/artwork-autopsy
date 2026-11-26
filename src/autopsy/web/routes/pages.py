"""Static-ish pages: the drop-zone index, the researcher-hub /about, and the standalone graph
viewer (its page shell + its ``graph.json`` data endpoint).

- ``GET /``                        the drop zone (DESIGN §1.3 step 1).
- ``GET /about``                   the researcher hub (architecture diagram + timeline + how-to).
- ``GET /ui/jobs/{id}/graph``      the interactive run-graph / behavior-map viewer page.
- ``GET /ui/jobs/{id}/graph.json`` the viewer's flat ``{nodes, edges, meta}`` data endpoint.
- ``GET /ui/jobs/{id}/finder-layout/{name}`` a Finder-layout schematic PNG of the job's record.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from autopsy.web.deps import (
    StorageDep,
    _css_version,
    _load_architecture_diagram,
    _load_timeline,
    get_store,
    templates,
)

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def index(request: Request, job: str | None = None) -> HTMLResponse:
    """The drop zone (DESIGN §1.3 step 1) + the recent-analyses list. ``?job=<id>`` opens an
    existing job's live view/report directly in the full shell (a shareable, bookmarkable job URL —
    the bare ``/ui/jobs/{id}`` fragment only works injected; the upload pushes this URL)."""
    jobs: list[dict[str, Any]] = []
    # A store that is down (or not yet up) must never block or break the drop zone: bounded wait.
    with contextlib.suppress(Exception):
        store = await asyncio.wait_for(get_store(request), timeout=3)
        jobs = await asyncio.wait_for(asyncio.to_thread(store.recent_jobs, limit=30), timeout=3)
    return templates.TemplateResponse(
        request,
        "index.html",
        {"title": "artwork-autopsy", "job_id": job, "jobs": jobs, "css_v": _css_version()},
    )


@router.get("/about", response_class=HTMLResponse)
async def about(request: Request) -> HTMLResponse:
    """The researcher hub: what the system is + the conservation approach, the architecture
    diagram (Mermaid via CDN, sourced from docs/ARCHITECTURE.md), how-to-use, roadmap, the
    git-derived timeline, and how-to-contribute. Server-rendered, no node build."""
    return templates.TemplateResponse(
        request,
        "about.html",
        {
            "title": "artwork-autopsy",
            "diagram": _load_architecture_diagram(),
            "timeline": _load_timeline(),
            "css_v": _css_version(),
        },
    )


@router.get("/ui/jobs/{job_id}/graph", response_class=HTMLResponse)
async def ui_job_graph(request: Request, job_id: str) -> HTMLResponse:
    """The interactive graph viewer PAGE — researcher exploration of the FULL run-graph /
    behavior-map / invocation-causality (not just the pre-picked seam-paths in the report SVG).

    Standalone (not an HTMX fragment): it fetches its data from the sibling ``graph.json``
    route and renders with the vendored Drawflow + ELK. ``job_id='sample'`` always serves synthetic
    data, so the viewer is demoable without a run (``/ui/jobs/sample/graph``)."""
    return templates.TemplateResponse(
        request,
        "graph.html",
        {
            "title": "artwork-autopsy",
            "job_id": job_id,
            "css_v": _css_version(),
            "graph_json_url": str(request.url_for("ui_job_graph_json", job_id=job_id)),
        },
    )


@router.get("/ui/jobs/{job_id}/graph.json", name="ui_job_graph_json")
async def ui_job_graph_json(request: Request, job_id: str, storage: StorageDep) -> JSONResponse:
    """The viewer's DATA endpoint — flat ``{nodes, edges, meta}`` (see web/graph_adapter.py).

    INTEGRATION SEAM: when the job has report artifacts on disk we feed the persisted
    ``IntakeReport`` manifest through ``graph_json_from_report`` (real KB run-graph +
    behavior-map + ``detail['via']=='seam-causal'`` findings). Until a run exists — or for
    ``job_id='sample'`` — we return synthetic sample data so the viewer demos standalone
    (``?n=<count>`` stress-tests scale). TODO(pipeline): drop the sample fallback once every
    finished job persists a manifest."""
    from autopsy.api import _artifacts_from_disk
    from autopsy.web.graph_adapter import graph_json_from_report, sample_graph

    if job_id != "sample":
        disk = await asyncio.to_thread(_artifacts_from_disk, storage, job_id)
        manifest = ((disk or {}).get("kb") or {}).get("manifest")
        if manifest:
            data = await asyncio.to_thread(graph_json_from_report, manifest, job_id=job_id)
            if data["nodes"]:
                return JSONResponse(data)
    # Fallback: synthetic sample (?n=<node count> to stress-test scale).
    n = 900
    with contextlib.suppress(Exception):
        n = max(10, min(6000, int(request.query_params.get("n", "900"))))
    return JSONResponse(sample_graph(n))


#: The only names the finder_layout tool writes (``<10 hex>.png``) — nothing else is served.
_SCHEMATIC = re.compile(r"[0-9a-f]{10}\.png")


@router.get("/ui/jobs/{job_id}/finder-layout/{name}")
async def ui_job_finder_layout(job_id: str, name: str, storage: StorageDep) -> FileResponse:
    """A Finder-layout schematic from the job's record (``analysis/finder-layout/``)."""
    # the job-id contract of the storage backends (drive ids like ``work.v1`` included): one path
    # segment, never a traversal
    if (
        not _SCHEMATIC.fullmatch(name)
        or not job_id
        or job_id in (".", "..")
        or "/" in job_id
        or "\\" in job_id
    ):
        raise HTTPException(status_code=404)
    path = Path(storage.reports_path(job_id)) / "finder-layout" / name
    if not path.is_file():
        raise HTTPException(status_code=404)
    return FileResponse(path, media_type="image/png")
