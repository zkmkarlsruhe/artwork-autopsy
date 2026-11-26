"""The live view is FLICKER-FREE (append-only). _live.html seeds a small polled #live-head plus
append-only #live-log (transcript) and #chat-log; the poll only ever appends new rows keyed by
data-id, so nothing is torn down and redrawn. These render tests cover the templates directly."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

_TPL = Path(__file__).resolve().parents[1] / "src" / "autopsy" / "web" / "templates"


def _env() -> Environment:
    return Environment(loader=FileSystemLoader(str(_TPL)), autoescape=select_autoescape())


def _render(tpl: str, **ctx) -> str:
    return _env().get_template(tpl).render(**ctx)


def test_live_wrapper_is_append_only_with_stable_input() -> None:
    events = [
        {
            "id": 3,
            "message": "listing files under the workspace",
            "members_done": None,
            "members_total": None,
        }
    ]
    html = _render(
        "_live.html",
        job_id="job-1",
        poll_seconds=2,
        status="running",
        progress=None,
        error=None,
        events=events,
        chat=[],
        open_question=None,
    )
    # a small polled head + APPEND-ONLY log & chat (hx-swap beforeend), no whole-body swap
    assert 'id="live-head"' in html
    assert 'id="live-log"' in html and 'hx-swap="beforeend"' in html
    assert 'id="chat-log"' in html
    assert 'hx-get="/ui/jobs/job-1/log"' in html
    assert 'hx-get="/ui/jobs/job-1/chatlog"' in html
    # the cursor is the last child's data-id (auto-advancing append)
    assert "li:last-child" in html and "dataset.id" in html
    # the input is a stable sibling; sending appends to #chat-log (never a full swap)
    assert 'id="chat-say-input"' in html
    assert 'hx-post="/ui/jobs/job-1/say"' in html and 'hx-target="#chat-log"' in html
    # the seeded transcript line carries its id as the cursor anchor
    assert 'data-id="3"' in html


def test_log_line_classes_reasoning_result_action() -> None:
    think = _render("_log_line.html", e={"id": 1, "message": "thinking: the .dcr is afterburned"})
    result = _render("_log_line.html", e={"id": 2, "message": "→ 8 match(es) in 2 file(s)"})
    act = _render("_log_line.html", e={"id": 3, "message": "reading unpacked:app.js"})
    assert 'class="log-think"' in think and 'data-id="1"' in think
    assert 'class="log-result"' in result
    assert 'class="log-act"' in act


def test_chat_msg_bubble_carries_id() -> None:
    html = _render(
        "_chat_msg.html",
        m={"id": 7, "sender": "analyst", "kind": "question", "body": "which launcher?"},
    )
    assert 'data-id="7"' in html and "msg-analyst" in html and "kind-question" in html
    assert "which launcher?" in html


def test_head_shows_blocked_prompt_and_terminal_reload() -> None:
    open_q = {"id": 7, "sender": "analyst", "kind": "question", "body": "is the API dead?"}
    running = _render(
        "_live_head.html",
        job_id="job-1",
        terminal=False,
        status="running",
        progress=None,
        error=None,
        open_question=open_q,
    )
    assert "waiting for your answer" in running and "is the API dead?" in running
    # a terminal job's head returns the one-shot trigger that loads the report into #status
    done = _render("_live_head.html", job_id="job-1", terminal=True)
    assert 'hx-get="/ui/jobs/job-1"' in done and 'hx-target="#status"' in done
