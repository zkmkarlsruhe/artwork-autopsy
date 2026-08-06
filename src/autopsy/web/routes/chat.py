"""The live-view polling family + the researcher <-> analyst chat: the single replaced status head,
the append-only transcript + chat feeds, and the one guidance input.

- ``GET  /ui/jobs/{id}/head``     the ONLY polled-and-replaced region (status + blocked prompt).
- ``GET  /ui/jobs/{id}/log``      APPEND-ONLY transcript feed (events with ``id > after``).
- ``GET  /ui/jobs/{id}/chatlog``  APPEND-ONLY chat feed (messages with ``id > after``).
- ``POST /ui/jobs/{id}/say``      one guidance input, always delivered to the analyst.
"""

from __future__ import annotations

import asyncio
import contextlib

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from autopsy.web.deps import StoreDep, _render_live_head, templates

router = APIRouter()


@router.get("/ui/jobs/{job_id}/head", response_class=HTMLResponse)
async def ui_job_head(request: Request, job_id: str, store: StoreDep) -> HTMLResponse:
    """The small polled region: status line + progress + the 'analyst is blocked' prompt. On a
    terminal/paused job it returns a trigger that loads the report into #status. Everything else
    (transcript, chat) is append-only, so this is the only thing ever replaced — no full redraw."""
    return await _render_live_head(request, store, job_id)


@router.get("/ui/jobs/{job_id}/log", response_class=HTMLResponse)
async def ui_job_log(
    request: Request, job_id: str, store: StoreDep, after: int = 0
) -> HTMLResponse:
    """APPEND-ONLY transcript feed: the events with ``id > after`` as <li> lines, appended to
    #live-log. The client sends ``after`` = the last line's data-id (auto-advancing cursor), so
    existing lines are never re-sent or repainted."""
    events = await asyncio.to_thread(store.events, job_id, after_id=max(0, after), limit=200)
    return templates.TemplateResponse(request, "_log_lines.html", {"events": events})


@router.get("/ui/jobs/{job_id}/chatlog", response_class=HTMLResponse)
async def ui_job_chatlog(
    request: Request, job_id: str, store: StoreDep, after: int = 0
) -> HTMLResponse:
    """APPEND-ONLY chat feed: messages with ``id > after`` as <li> bubbles, appended to #chat-log
    (same auto-advancing cursor as the transcript)."""
    msgs = await asyncio.to_thread(store.messages, job_id, after_id=max(0, after), limit=200)
    return templates.TemplateResponse(request, "_chat_msgs.html", {"messages": msgs})


@router.post("/ui/jobs/{job_id}/say", response_class=HTMLResponse)
async def ui_say(request: Request, job_id: str, store: StoreDep) -> HTMLResponse:
    """ONE researcher input, ALWAYS delivered to the analyst as guidance — inject a thought at ANY
    time, whether or not the analyst is asking. The analyst drains guidance every turn (surfaced
    as ``researcher_guidance``); if it is BLOCKED on ``ask_researcher`` the child's ask-loop
    consumes this same message as the answer and resumes. No 'answer vs guide' mode. Returns the
    just-posted message as a <li> appended to #chat-log (immediate echo; the poll skips it via the
    cursor), so nothing is torn down."""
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
