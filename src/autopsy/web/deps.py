"""Shared web-UI foundation: the Jinja template config, the report/diagram/timeline readers, the
live-view render helpers, and the FastAPI ``Depends`` providers the routers hang off of.

This module owns the pieces every web router needs (templates, a per-request ``Storage``, the
lazily-built Postgres job store) so the route modules in ``web/routes/`` stay flat and framework-thin.
``mount_web_ui`` (``web/__init__.py``) is then just static-mount + ``include_router`` registration.

The job store is resolved through the ``autopsy.api`` namespace at call time (``_build_jobstore``),
so tests that ``monkeypatch.setattr(api_module, "_build_jobstore", ...)`` take effect here too — the
web UI and the REST API share the same store registry.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from autopsy.domain.ports import Storage
from autopsy.storage import build_storage

_HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(_HERE / "templates"))

#: How often (seconds) the live view HTMX-polls while a job is still running.
_POLL_SECONDS = 2

#: Repo root (…/artwork-autopsy) — the researcher-hub /about page reads docs from here so the
#: rendered diagram + timeline stay in sync with ``docs/ARCHITECTURE.md`` / ``make timeline``.
_REPO_ROOT = _HERE.parent.parent.parent
_ARCH_DOC = _REPO_ROOT / "docs" / "ARCHITECTURE.md"
_TIMELINE_JSON = _REPO_ROOT / "docs" / "timeline.json"

#: The one-click chat answer: the researcher does not know. Worded so the network-scope gate reads it
#: as no decision (``gates._IGNORANCE``) and the analyst decides from the files.
DONT_KNOW = "Unknown to the researcher: I do not know. Answer from the files only."

_TERMINAL_UI = ("done", "done-partial", "failed", "awaiting-confirmation")


def _css_version() -> int:
    """A cache-busting token for app.css = its mtime, so a stylesheet edit is picked up without a
    hard refresh (stale CSS bit us during iteration). Cheap stat per index render; 0 if absent."""
    try:
        return int((_HERE / "static" / "app.css").stat().st_mtime)
    except OSError:
        return 0


def _load_architecture_diagram() -> str | None:
    """Pull the first ```mermaid``` fenced block out of ``docs/ARCHITECTURE.md`` (or None)."""
    try:
        text = _ARCH_DOC.read_text()
    except OSError:
        return None
    lines = text.splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        if not inside and line.strip().startswith("```mermaid"):
            inside = True
            continue
        if inside and line.strip() == "```":
            break
        if inside:
            out.append(line)
    return "\n".join(out).strip() or None


def _report_diagrams(manifest: dict[str, Any]) -> dict[str, Any]:
    """Pre-render the two report graphs (SVG) + their curator-facing readings, legends + behaviours.

    The report card embeds these as static, zoomable SVG (no client-side mermaid layout of a
    100-edge hairball) so the researcher sees HOW the work fits together, not just the layered text.
    Each graph carries a plain-language reading (what THIS work does) and a visual colour/shape/line
    legend. Any malformed manifest degrades to no diagram, never a 500."""
    from autopsy.domain.graph_dot import (
        behavior_map_dot,
        behavior_map_legend_html,
        behaviour_rows,
        folded_copies,
        run_graph_dot,
        run_graph_legend_html,
    )
    from autopsy.domain.model import IntakeReport
    from autopsy.domain.summary import behavior_map_reading, run_graph_reading
    from autopsy.report.svg_render import render_dot_svg

    out: dict[str, Any] = {
        "behavior_svg": None,
        "run_svg": None,
        "behaviours": [],
        "behavior_legend": "",
        "run_legend": "",
        "behavior_reading": "",
        "run_reading": "",
        "run_folded": [],
    }
    try:
        kb = IntakeReport.model_validate(manifest)
    except Exception:  # a diagram is a nice-to-have, never worth failing the report
        return out
    try:
        bmap = kb.behavior_map
        if bmap.nodes:
            out["behavior_svg"] = render_dot_svg(behavior_map_dot(bmap))
            out["behavior_legend"] = behavior_map_legend_html(bmap)
            out["behavior_reading"] = behavior_map_reading(kb)
            out["behaviours"] = behaviour_rows(bmap)
    except Exception:
        out["behavior_svg"] = None
    try:
        graph = kb.run_graph
        if [n for n in graph.nodes if not n.id.startswith("__")]:
            out["run_svg"] = render_dot_svg(run_graph_dot(graph))
            out["run_legend"] = run_graph_legend_html(graph)
            out["run_reading"] = run_graph_reading(kb)
            out["run_folded"] = folded_copies(graph)
    except Exception:
        out["run_svg"] = None
    return out


def _report_summary(manifest: dict[str, Any]) -> Any:
    """The ~10-second top-of-report synthesis (:class:`autopsy.domain.summary.ReportSummary`), or None.

    Assembled deterministically from the manifest the pipeline already produced — no new LLM call. A
    malformed manifest degrades to no summary, never a 500."""
    from autopsy.domain.model import IntakeReport
    from autopsy.domain.summary import build_report_summary

    try:
        return build_report_summary(IntakeReport.model_validate(manifest))
    except Exception:
        return None


def _report_record(storage: Storage, job_id: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """What the result page shows beyond the manifest card: the revival answers first (the
    researcher report's brief — how it starts and runs, what it needs, whether it needs the
    internet), the understand narration, and every top-level entry of the analysis record (a folder
    links its listing; a deliverable added later appears without a template change).
    Best-effort: a missing or malformed record is an empty section, never a 500."""
    from autopsy.api.routes.artifacts import _hidden
    from autopsy.domain.model import IntakeReport
    from autopsy.report.report_html import _md_to_html
    from autopsy.report.researcher import brief_html

    out: dict[str, Any] = {"entries": [], "understand_html": "", "brief_html": ""}
    with contextlib.suppress(Exception):  # the card below still answers from the manifest
        out["brief_html"] = brief_html(IntakeReport.model_validate(manifest))
    try:
        base = Path(storage.reports_path(job_id))
        out["entries"] = sorted(
            ((p.name, p.is_dir()) for p in base.iterdir() if not _hidden(p.name)),
            key=lambda e: (not e[1], e[0].lower()),
        )
        und = base / "understand.md"
        if und.is_file():
            out["understand_html"] = _md_to_html(und.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return out


def _load_timeline() -> dict[str, Any] | None:
    """Read the git-derived timeline written by ``scripts/gen_timeline.py`` (or None)."""
    try:
        return json.loads(_TIMELINE_JSON.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _progress_of(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The latest member-scan count from an event list (newest that carries one), or None."""
    for e in reversed(events):
        if e["members_total"] is not None:
            return {"done": e["members_done"], "total": e["members_total"]}
    return None


def _chat_state(store: Any, job_id: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The researcher <-> analyst chat log + the analyst's latest UNANSWERED question (or None).

    Best-effort (a store hiccup must never break the live view): returns ``([], None)`` on failure.
    ``open_question`` drives the answer form; general guidance uses the always-on guidance form."""
    try:
        msgs = store.messages(job_id)
    except Exception:
        return [], None
    # The web sends every researcher line as guidance and the blocked analyst takes the next one as
    # its answer — so a question is open until ANY researcher message follows it.
    last_q = next((m for m in reversed(msgs) if m["kind"] == "question"), None)
    answered = last_q is None or any(
        m["sender"] == "researcher"
        and (m["id"] > last_q["id"] or (m["kind"] == "answer" and m["ref_id"] == last_q["id"]))
        for m in msgs
    )
    return msgs, None if answered else last_q


async def _render_live(request: Request, store: Any, job_id: str) -> HTMLResponse:
    """FIRST paint of the live view (_live.html): a small polled #live-head, plus APPEND-ONLY
    #live-log (transcript) and #chat-log seeded with the current tail. Nothing here is torn down on
    the poll — the head endpoint replaces only itself; log/chat only ever get new rows appended. This
    replaced the old whole-#live-body swap that cleared+redrew every 2s."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        return templates.TemplateResponse(
            request, "_error.html", {"job_id": job_id}, status_code=404
        )
    # Seed with a bounded tail (oldest-first) so a long run doesn't paint thousands of lines up front;
    # the append poll carries it forward from the last id. Chat is short — show all of it.
    events = await asyncio.to_thread(store.events_tail, job_id, limit=60)
    chat, open_q = await asyncio.to_thread(_chat_state, store, job_id)
    return templates.TemplateResponse(
        request,
        "_live.html",
        {
            "job_id": job_id,
            "poll_seconds": _POLL_SECONDS,
            "status": "running" if row["status"] == "claimed" else row["status"],
            "progress": _progress_of(events),
            "error": row["error"],
            "events": events,
            "chat": chat,
            "open_question": open_q,
            "dont_know": DONT_KNOW,
        },
    )


async def _render_live_head(request: Request, store: Any, job_id: str) -> HTMLResponse:
    """The ONLY polled-and-replaced region: status line + progress + the 'analyst is blocked' prompt.
    On a terminal/paused job it returns a one-shot trigger that loads the report/preflight into
    #status (replacing the whole live view, which stops the append polls with it)."""
    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        return templates.TemplateResponse(
            request, "_error.html", {"job_id": job_id}, status_code=404
        )
    if row["status"] in _TERMINAL_UI:
        return templates.TemplateResponse(
            request, "_live_head.html", {"job_id": job_id, "terminal": True}
        )
    events = await asyncio.to_thread(store.events_tail, job_id, limit=8)
    _, open_q = await asyncio.to_thread(_chat_state, store, job_id)
    return templates.TemplateResponse(
        request,
        "_live_head.html",
        {
            "job_id": job_id,
            "terminal": False,
            "status": "running" if row["status"] == "claimed" else row["status"],
            "progress": _progress_of(events),
            "error": row["error"],
            "open_question": open_q,
        },
    )


# ---------------------------------------------------------------------------
# FastAPI dependency providers — the closures mount_web_ui used to inline
# ---------------------------------------------------------------------------


def get_storage(request: Request) -> Storage:
    """A fresh ``Storage`` for the configured backend (cheap; per-request) — the web ``_storage``."""
    return build_storage(request.app.state.settings)


StorageDep = Annotated[Storage, Depends(get_storage)]


async def get_store(request: Request) -> Any:
    """The lazily-built, Postgres-backed job store (the registry + queue) — the web ``_chat_store``.
    One builder for both surfaces: ``api.deps._ensure_store`` holds the lock that keeps two
    concurrent first requests from building two pools."""
    from autopsy.api.deps import _ensure_store

    return await _ensure_store(request.app)


StoreDep = Annotated[Any, Depends(get_store)]
