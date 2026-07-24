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
"""

from __future__ import annotations

import contextlib
import json
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from autopsy.domain.model import Job, JobStatus, SourceInfo
from autopsy.domain.ports import Storage
from autopsy.storage import build_storage

_HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(_HERE / "templates"))


def _css_version() -> int:
    """A cache-busting token for app.css = its mtime, so a stylesheet edit is picked up without a
    hard refresh (stale CSS bit us during iteration). Cheap stat per index render; 0 if absent."""
    try:
        return int((_HERE / "static" / "app.css").stat().st_mtime)
    except OSError:
        return 0

#: How often (seconds) the live view HTMX-polls while a job is still running.
_POLL_SECONDS = 2

#: Repo root (…/artwork-autopsy) — the researcher-hub /about page reads docs from here so the
#: rendered diagram + timeline stay in sync with ``docs/ARCHITECTURE.md`` / ``make timeline``.
_REPO_ROOT = _HERE.parent.parent.parent
_ARCH_DOC = _REPO_ROOT / "docs" / "ARCHITECTURE.md"
_TIMELINE_JSON = _REPO_ROOT / "docs" / "timeline.json"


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


def _report_diagrams(manifest: dict[str, Any]) -> tuple[str | None, str | None]:
    """Rebuild the behavior-map + run-graph Mermaid sources from the manifest dict.

    The report card renders these client-side (mermaid, driven on ``htmx:afterSwap``) so the
    researcher sees HOW the work fits together, not just the layered text. Empty graphs -> ``None``
    (no diagram section). Any malformed manifest degrades to no diagram, never a 500."""
    from autopsy.domain.behavior import behavior_diagram_mermaid
    from autopsy.domain.behavior_map import BehaviorMap
    from autopsy.domain.kb import run_diagram_mermaid
    from autopsy.domain.runtime_graph import RunGraph

    behavior_diagram: str | None = None
    run_diagram: str | None = None
    try:
        bmap = BehaviorMap.model_validate(manifest.get("behavior_map") or {})
        if bmap.nodes:
            behavior_diagram = behavior_diagram_mermaid(bmap)
    except Exception:  # a diagram is a nice-to-have, never worth failing the report
        behavior_diagram = None
    try:
        graph = RunGraph.model_validate(manifest.get("run_graph") or {})
        if [n for n in graph.nodes if not n.id.startswith("__")]:
            run_diagram = run_diagram_mermaid(graph)
    except Exception:  # same: degrade to no diagram, never a 500
        run_diagram = None
    return behavior_diagram, run_diagram


def _load_timeline() -> dict[str, Any] | None:
    """Read the git-derived timeline written by ``scripts/gen_timeline.py`` (or None)."""
    try:
        return json.loads(_TIMELINE_JSON.read_text())
    except (OSError, json.JSONDecodeError):
        return None


_TERMINAL_UI = ("done", "done-partial", "failed", "awaiting-confirmation")


def _progress_of(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The latest member-scan count from an event list (newest that carries one), or None."""
    for e in reversed(events):
        if e["members_total"] is not None:
            return {"done": e["members_done"], "total": e["members_total"]}
    return None


async def _render_live(request: Request, store: Any, job_id: str) -> HTMLResponse:
    """FIRST paint of the live view (_live.html): a small polled #live-head, plus APPEND-ONLY
    #live-log (transcript) and #chat-log seeded with the current tail. Nothing here is torn down on
    the poll — the head endpoint replaces only itself; log/chat only ever get new rows appended. This
    replaced the old whole-#live-body swap that cleared+redrew every 2s."""
    import asyncio

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        return templates.TemplateResponse(request, "_error.html", {"job_id": job_id}, status_code=404)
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
        },
    )


async def _render_live_head(request: Request, store: Any, job_id: str) -> HTMLResponse:
    """The ONLY polled-and-replaced region: status line + progress + the 'analyst is blocked' prompt.
    On a terminal/paused job it returns a one-shot trigger that loads the report/preflight into
    #status (replacing the whole live view, which stops the append polls with it)."""
    import asyncio

    row = await asyncio.to_thread(store.get_job, job_id)
    if row is None:
        return templates.TemplateResponse(request, "_error.html", {"job_id": job_id}, status_code=404)
    if row["status"] in _TERMINAL_UI:
        return templates.TemplateResponse(request, "_live_head.html", {"job_id": job_id, "terminal": True})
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


def _chat_state(store: Any, job_id: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The researcher <-> analyst chat log + the analyst's latest UNANSWERED question (or None).

    Best-effort (a store hiccup must never break the live view): returns ``([], None)`` on failure.
    ``open_question`` drives the answer form; general guidance uses the always-on guidance form."""
    try:
        msgs = store.messages(job_id)
    except Exception:
        return [], None
    answered = {m["ref_id"] for m in msgs if m["kind"] == "answer" and m["ref_id"] is not None}
    open_q = next(
        (m for m in reversed(msgs) if m["kind"] == "question" and m["id"] not in answered), None
    )
    return msgs, open_q


def mount_web_ui(app: FastAPI) -> None:
    """Attach the web UI routes + static files to ``app`` (DESIGN §1.3)."""
    app.mount("/static", StaticFiles(directory=str(_HERE / "static")), name="static")
    settings = app.state.settings

    def _storage() -> Storage:
        return build_storage(settings)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request, job: str | None = None) -> HTMLResponse:
        """The drop zone (DESIGN §1.3 step 1). ``?job=<id>`` opens an existing job's live view/report
        directly in the full shell (a shareable, bookmarkable job URL — the bare ``/ui/jobs/{id}``
        fragment only works injected)."""
        return templates.TemplateResponse(
            request,
            "index.html",
            {"title": "artwork-autopsy", "job_id": job, "css_v": _css_version()},
        )

    @app.get("/about", response_class=HTMLResponse)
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

    @app.post("/ui/jobs", response_class=HTMLResponse)
    async def ui_create_job(
        request: Request,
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
    ) -> HTMLResponse:
        """Upload + optional intake context -> store -> a queued job row, return the live fragment."""
        import asyncio

        from autopsy.api import build_context
        from autopsy.atomicio import write_bytes_atomic

        job_id = f"job-{uuid.uuid4().hex[:12]}"
        storage = _storage()
        # Sanitize to a BASENAME (a ``../../`` filename would otherwise escape the job
        # dir / make _resolve raise a 500) and stage the bundle in the job WORKSPACE —
        # the exact dir the pipeline's unpack step reads. The old flat
        # ``jobs/<id>/<filename>`` put-key only coincided with the workspace under
        # LocalStorage; DriveStorage jobs found no bundle to unpack (mirrors POST /jobs).
        filename = Path(file.filename or "upload.bin").name or "upload.bin"
        data = await file.read()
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
        from fastapi import HTTPException

        try:
            await app.state.submit(job)  # the API's submission path (job store; 409 on active dup)
        except HTTPException as exc:
            # HTMX swaps whatever comes back into the page — render a fragment, not raw JSON.
            return templates.TemplateResponse(
                request,
                "_error.html",
                {"job_id": job_id, "message": exc.detail},
                status_code=exc.status_code,
            )
        return templates.TemplateResponse(
            request,
            "_live.html",
            {"job_id": job_id, "poll_seconds": _POLL_SECONDS},
        )

    @app.get("/ui/jobs/{job_id}", response_class=HTMLResponse)
    async def ui_job_view(request: Request, job_id: str) -> HTMLResponse:
        """The HTMX-polled live view: REAL phase log while running, report card when done."""
        import asyncio

        from autopsy.api import _artifacts_from_disk, _build_jobstore

        store = app.state.jobstore
        if store is None:  # e.g. first request after an API restart — the store is the registry
            store = app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        row = await asyncio.to_thread(store.get_job, job_id)
        if row is None:
            return templates.TemplateResponse(
                request, "_error.html", {"job_id": job_id}, status_code=404
            )

        # Done → render the report card FROM DISK artifacts (job-store model), now WITH the
        # behavior-map + run-graph diagrams (understand-layer pictures merged in).
        if row["status"] in ("done", "done-partial", "failed"):
            disk = await asyncio.to_thread(_artifacts_from_disk, _storage(), job_id)
            if disk is not None:
                manifest = (disk.get("kb") or {}).get("manifest") or {}
                behavior_diagram, run_diagram = _report_diagrams(manifest)
                return templates.TemplateResponse(
                    request,
                    "_report.html",
                    {
                        "job_id": job_id,
                        "manifest": manifest,
                        "behavior_diagram": behavior_diagram,
                        "run_diagram": run_diagram,
                        "runbook": disk.get("runbook") or {},
                        "suggestions": disk.get("suggestions") or {},
                        "status": row["status"],
                    },
                )
            # Terminal but NO report on disk (a job that failed early, or artifacts missing): a static
            # notice with NO polls. It must NOT fall through to the live view — the live view's /head
            # poll returns the terminal-reload trigger for a terminal job, which re-loads this view
            # every 2s = a full-screen redraw loop (the 'still blinking' bug).
            return templates.TemplateResponse(
                request,
                "_terminal.html",
                {"job_id": job_id, "status": row["status"], "error": row["error"]},
            )

        # STEP 1.5 PAUSE → the preflight review fragment (confirm / cancel), NOT the live poller.
        if row["status"] == "awaiting-confirmation":
            from autopsy.jobs.execute import read_preflight

            pf = (row.get("result") or {}).get("preflight") or await asyncio.to_thread(
                read_preflight, _storage().reports_path(job_id)
            )
            return templates.TemplateResponse(
                request, "_preflight.html", {"job_id": job_id, "preflight": pf}
            )

        # In flight (or finished-without-artifacts) — the polling fragment, now with the LIVE
        # phase log + member counts from the job store (job-orchestration-design.md §5) AND the
        # researcher <-> analyst chat panel (human-in-the-loop).
        return await _render_live(request, store, job_id)

    async def _live_or_error(request: Request, job_id: str) -> HTMLResponse:
        """Resume the live view for ``job_id`` (used after confirm/cancel), or a 404 fragment. Uses
        the full initial context (seeded log + chat) so the append-only view paints correctly."""
        import asyncio

        from autopsy.api import _build_jobstore

        store = app.state.jobstore
        if store is None:
            store = app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        return await _render_live(request, store, job_id)

    @app.post("/ui/jobs/{job_id}/confirm", response_class=HTMLResponse)
    async def ui_confirm_job(request: Request, job_id: str) -> HTMLResponse:
        """STEP 1.5 proceed: drop the confirm marker + requeue the paused job, then resume polling."""
        import asyncio

        from autopsy.api import _build_jobstore
        from autopsy.jobs.execute import confirm_marker_path

        store = app.state.jobstore
        if store is None:
            store = app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        row = await asyncio.to_thread(store.get_job, job_id)
        if row is not None and row["status"] == "awaiting-confirmation":
            # Marker BEFORE requeue: a runner must not claim the resume before the YES is durable.
            await asyncio.to_thread(confirm_marker_path(_storage().reports_path(job_id)).touch)
            await asyncio.to_thread(store.resume, job_id)
        return await _live_or_error(request, job_id)

    @app.post("/ui/jobs/{job_id}/cancel", response_class=HTMLResponse)
    async def ui_cancel_job(request: Request, job_id: str) -> HTMLResponse:
        """Cooperative cancel: flag a running analyst (it composes a partial) or DECLINE a preflight
        pause (ends the job terminally). Either way, resume polling to show the outcome."""
        import asyncio

        from autopsy.api import _build_jobstore

        store = app.state.jobstore
        if store is None:
            store = app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        row = await asyncio.to_thread(store.get_job, job_id)
        if row is not None:
            await asyncio.to_thread(store.request_cancel, job_id)
            if row["status"] == "awaiting-confirmation":
                await asyncio.to_thread(
                    store.fail_if_active,
                    job_id,
                    "preflight declined — re-upload the artwork's own files (not the bundled runtime)",
                )
        return await _live_or_error(request, job_id)

    async def _chat_store() -> Any:
        import asyncio

        from autopsy.api import _build_jobstore

        store = app.state.jobstore
        if store is None:
            store = app.state.jobstore = await asyncio.to_thread(_build_jobstore, settings)
        return store

    @app.get("/ui/jobs/{job_id}/head", response_class=HTMLResponse)
    async def ui_job_head(request: Request, job_id: str) -> HTMLResponse:
        """The small polled region: status line + progress + the 'analyst is blocked' prompt. On a
        terminal/paused job it returns a trigger that loads the report into #status. Everything else
        (transcript, chat) is append-only, so this is the only thing ever replaced — no full redraw."""
        return await _render_live_head(request, await _chat_store(), job_id)

    @app.get("/ui/jobs/{job_id}/log", response_class=HTMLResponse)
    async def ui_job_log(request: Request, job_id: str, after: int = 0) -> HTMLResponse:
        """APPEND-ONLY transcript feed: the events with ``id > after`` as <li> lines, appended to
        #live-log. The client sends ``after`` = the last line's data-id (auto-advancing cursor), so
        existing lines are never re-sent or repainted."""
        import asyncio

        store = await _chat_store()
        events = await asyncio.to_thread(store.events, job_id, after_id=max(0, after), limit=200)
        return templates.TemplateResponse(request, "_log_lines.html", {"events": events})

    @app.get("/ui/jobs/{job_id}/chatlog", response_class=HTMLResponse)
    async def ui_job_chatlog(request: Request, job_id: str, after: int = 0) -> HTMLResponse:
        """APPEND-ONLY chat feed: messages with ``id > after`` as <li> bubbles, appended to #chat-log
        (same auto-advancing cursor as the transcript)."""
        import asyncio

        store = await _chat_store()
        msgs = await asyncio.to_thread(store.messages, job_id, after_id=max(0, after), limit=200)
        return templates.TemplateResponse(request, "_chat_msgs.html", {"messages": msgs})

    @app.post("/ui/jobs/{job_id}/say", response_class=HTMLResponse)
    async def ui_say(request: Request, job_id: str) -> HTMLResponse:
        """ONE researcher input, ALWAYS delivered to the analyst as guidance — inject a thought at ANY
        time, whether or not the analyst is asking. The analyst drains guidance every turn (surfaced
        as ``researcher_guidance``); if it is BLOCKED on ``ask_researcher`` the child's ask-loop
        consumes this same message as the answer and resumes. No 'answer vs guide' mode. Returns the
        just-posted message as a <li> appended to #chat-log (immediate echo; the poll skips it via the
        cursor), so nothing is torn down."""
        import asyncio

        store = await _chat_store()
        form = await request.form()
        body = str(form.get("body") or "").strip()
        if not body:
            return HTMLResponse("")
        mid = 0
        with contextlib.suppress(Exception):  # a dropped chat line must never 500 the view
            mid = await asyncio.to_thread(
                store.post_message, job_id, "researcher", "guidance", body[:4000]
            )
        return templates.TemplateResponse(
            request,
            "_chat_msg.html",
            {"m": {"id": mid, "sender": "researcher", "kind": "guidance", "body": body[:4000]}},
        )
