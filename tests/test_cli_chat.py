"""The child-side store-backed chat callbacks (``cli._store_chat_callbacks``): the blocking ``ask``
poll (answer / cancel short-circuit / no-channel degrade) and the ``guidance`` passthrough.

Driven against a tiny in-memory fake with just the store surface the callbacks touch — no Postgres,
no real waiting (the answer/cancel is ready on the first poll)."""

from __future__ import annotations

from autopsy.cli import _store_chat_callbacks


class _FakeStore:
    def __init__(self, *, answer=None, cancel=False, raise_on_post=False) -> None:
        self._answer = answer
        self._cancel = cancel
        self._raise_on_post = raise_on_post
        self.posted: list[tuple] = []
        self.events: list[str] = []
        self.beats = 0
        self.guidance_rows: list[str] = []

    def post_message(self, job_id, sender, kind, body, *, ref_id=None):
        if self._raise_on_post:
            raise RuntimeError("no channel")
        self.posted.append((sender, kind, body))
        return len(self.posted)

    def emit_event(self, job_id, phase, message, **_kw):
        self.events.append(message)

    def is_cancel_requested(self, job_id):
        return self._cancel

    def answer_for(self, job_id, question_id):
        ans, self._answer = self._answer, None  # consumed once, like the real store
        return ans

    def heartbeat(self, job_id):
        self.beats += 1

    def drain_guidance(self, job_id):
        out, self.guidance_rows = self.guidance_rows, []
        return out


def test_ask_returns_the_researchers_answer() -> None:
    store = _FakeStore(answer="index.html is the work")
    ask, _guidance = _store_chat_callbacks(store, "job-1")
    assert ask("which launcher is the artwork?") == "index.html is the work"
    # the question was posted on the analyst/question channel before the wait
    assert store.posted == [("analyst", "question", "which launcher is the artwork?")]


def test_ask_consumes_guidance_as_the_answer() -> None:
    # the researcher injects a free-form thought (guidance) while the analyst is blocked asking —
    # the ask-loop consumes it as the answer, so the UI never needs an 'answer' mode
    store = _FakeStore()  # no explicit answer_for; only guidance
    store.guidance_rows = ["mac-work.exe is the artwork"]
    ask, _guidance = _store_chat_callbacks(store, "job-1")
    assert ask("which launcher is the artwork?") == "mac-work.exe is the artwork"


def test_ask_short_circuits_on_cancel() -> None:
    store = _FakeStore(cancel=True)  # never an answer → must not hang; cancel returns None fast
    ask, _guidance = _store_chat_callbacks(store, "job-1")
    assert ask("anything?") is None


def test_ask_degrades_when_the_channel_is_gone() -> None:
    store = _FakeStore(raise_on_post=True)  # post fails → no channel, agent proceeds
    ask, _guidance = _store_chat_callbacks(store, "job-1")
    assert ask("anything?") is None
    assert store.posted == []


def test_guidance_passes_through_drain() -> None:
    store = _FakeStore()
    store.guidance_rows = ["ignore the installer .exe"]
    _ask, guidance = _store_chat_callbacks(store, "job-1")
    assert guidance() == ["ignore the installer .exe"]
    assert guidance() == []  # delivered once


def test_guidance_swallows_store_errors() -> None:
    class _Boom:
        def drain_guidance(self, job_id):
            raise RuntimeError("db down")

    _ask, guidance = _store_chat_callbacks(_Boom(), "job-1")
    assert guidance() == []  # a store hiccup never breaks the analysis
