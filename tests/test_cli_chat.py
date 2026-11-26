"""The store-backed :class:`~autopsy.jobs.session_host.StoreSessionHost` (P3): the blocking ``ask``
poll (answer / guidance-as-answer / cancel short-circuit / no-channel degrade), the ``guidance``
passthrough, and the durable network-scope round-trip.

Driven against a tiny in-memory fake with just the store surface the host touches — no Postgres, no
real waiting (the answer/cancel is ready on the first poll)."""

from __future__ import annotations

from autopsy.jobs.session_host import StoreSessionHost


class _NoProgress:
    def emit(self, *a, **k) -> None:  # type: ignore[no-untyped-def]
        return None


def _host(store: object) -> StoreSessionHost:
    return StoreSessionHost(
        store,  # type: ignore[arg-type]
        "job-1",
        progress=_NoProgress(),
        reports_path="/tmp/does-not-matter",
        owner="owner-1",
        attempt=1,
    )


class _FakeStore:
    def __init__(self, *, answer=None, cancel=False, raise_on_post=False) -> None:
        self._answer = answer
        self._cancel = cancel
        self._raise_on_post = raise_on_post
        self.posted: list[tuple] = []
        self.events: list[str] = []
        self.beats = 0
        self.guidance_rows: list[str] = []
        self.claim = ("owner-1", 1)  # the row's claimed_by/attempt — matches _host by default

    def post_message(self, job_id, sender, kind, body, *, ref_id=None):
        if self._raise_on_post:
            raise RuntimeError("no channel")
        self.posted.append((sender, kind, body))
        return len(self.posted)

    def emit_event(self, job_id, phase, message, **_kw):
        self.events.append(message)

    def is_cancel_requested(self, job_id, *, owner=None, attempt=None):
        return self._cancel or (owner, attempt) != self.claim

    def answer_for(self, job_id, question_id):
        ans, self._answer = self._answer, None  # consumed once, like the real store
        return ans

    def heartbeat(self, job_id, **_kw):
        self.beats += 1

    def drain_guidance(self, job_id):
        out, self.guidance_rows = self.guidance_rows, []
        return out

    def record_scope_decision(self, job_id, scope):
        self.posted.append(("researcher", "scope-decision", scope))

    def scope_decision(self, job_id):
        for sender, kind, body in reversed(self.posted):
            if kind == "scope-decision" and body:
                return body
        return None


def test_ask_returns_the_researchers_answer() -> None:
    store = _FakeStore(answer="index.html is the work")
    assert _host(store).ask("which launcher is the artwork?") == "index.html is the work"
    # the question was posted on the analyst/question channel before the wait
    assert store.posted == [("analyst", "question", "which launcher is the artwork?")]


def test_ask_consumes_guidance_as_the_answer() -> None:
    # the researcher injects a free-form thought (guidance) while the analyst is blocked asking —
    # the ask-loop consumes it as the answer, so the UI never needs an 'answer' mode
    store = _FakeStore()  # no explicit answer_for; only guidance
    store.guidance_rows = ["mac-work.exe is the artwork"]
    assert _host(store).ask("which launcher is the artwork?") == "mac-work.exe is the artwork"


def test_ask_short_circuits_on_cancel() -> None:
    store = _FakeStore(cancel=True)  # never an answer → must not hang; cancel returns None fast
    assert _host(store).ask("anything?") is None


def test_cancelled_when_the_claim_moved_on() -> None:
    # a requeued + re-claimed job: the row's claim identity no longer matches the child's own, so
    # the orphaned child must see a cancel even though nobody set cancel_requested
    store = _FakeStore()
    host = _host(store)
    assert host.cancelled() is False
    store.claim = ("owner-2", 2)
    assert host.cancelled() is True
    assert host.ask("anything?") is None  # a blocked ask exits on the same check


def test_ask_degrades_when_the_channel_is_gone() -> None:
    store = _FakeStore(raise_on_post=True)  # post fails → no channel, agent proceeds
    assert _host(store).ask("anything?") is None
    assert store.posted == []


def test_guidance_passes_through_drain() -> None:
    store = _FakeStore()
    store.guidance_rows = ["ignore the installer .exe"]
    host = _host(store)
    assert host.drain_guidance() == ["ignore the installer .exe"]
    assert host.drain_guidance() == []  # delivered once


def test_guidance_swallows_store_errors() -> None:
    class _Boom:
        def drain_guidance(self, job_id):
            raise RuntimeError("db down")

    assert _host(_Boom()).drain_guidance() == []  # a store hiccup never breaks the analysis


def test_scope_decision_round_trips_durably() -> None:
    # remember_scope persists the researcher's network-scope decision; recall_scope reads it back —
    # the durable channel a later attempt/session uses instead of re-asking the same question.
    host = _host(_FakeStore())
    assert host.recall_scope() is None  # nothing decided yet
    host.remember_scope("pursue cluster.example, drop the rest")
    assert host.recall_scope() == "pursue cluster.example, drop the rest"


def test_recall_scope_swallows_store_errors() -> None:
    class _Boom:
        def scope_decision(self, job_id):
            raise RuntimeError("db down")

    assert _host(_Boom()).recall_scope() is None  # degrades to 'no prior decision', never crashes
