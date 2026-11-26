"""Standalone LLM-judge primitive — grounded judgment over evidence, degrades to None.

A fake OpenAI-compatible client is injected so the tests never touch the network."""

from __future__ import annotations

from types import SimpleNamespace

from autopsy.ai import judge as llm_judge
from autopsy.config import Settings


class _FakeClient:
    """Minimal stand-in for the OpenAI client: returns a canned completion (or raises).

    ``raises`` may be True (a generic transport failure) or an exception instance to raise as-is.
    ``calls`` counts requests, so a test can assert how many attempts a failure mode costs."""

    def __init__(self, content: str = "", *, raises: bool | BaseException = False) -> None:
        self._content = content
        self._raises = raises
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **_kwargs):
        self.calls += 1
        if isinstance(self._raises, BaseException):
            raise self._raises
        if self._raises:
            raise RuntimeError("gateway down")
        msg = SimpleNamespace(content=self._content)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class _StatusError(Exception):
    """An openai-shaped API error: what the gateway returned, with its status code."""

    def __init__(self, status_code: int, message: str = "rejected") -> None:
        super().__init__(f"{status_code} {message}")
        self.status_code = status_code


def test_judge_returns_text_without_schema() -> None:
    out = llm_judge.judge(
        "what is this", {"x": 1}, Settings(), client=_FakeClient("it is a widget")
    )
    assert out == "it is a widget"


def test_judge_parses_json_with_schema() -> None:
    reply = 'Sure:\n```json\n{"origin": "artwork", "n": 2}\n```\n'
    out = llm_judge.judge(
        "judge", "evidence", Settings(), schema={"origin": "..."}, client=_FakeClient(reply)
    )
    assert out == {"origin": "artwork", "n": 2}


def test_judge_degrades_to_none_on_client_error() -> None:
    out = llm_judge.judge("t", "e", Settings(), client=_FakeClient(raises=True))
    assert out is None


def test_judge_none_on_empty_reply_and_unparseable_json() -> None:
    assert llm_judge.judge("t", "e", Settings(), client=_FakeClient("")) is None
    # schema requested but the model returned no JSON object → None (not a crash)
    assert (
        llm_judge.judge("t", "e", Settings(), schema={"a": 1}, client=_FakeClient("no json"))
        is None
    )


def test_judge_requires_a_task() -> None:
    assert llm_judge.judge("", "e", Settings(), client=_FakeClient("x")) is None


def test_evidence_is_bounded_and_json_rendered() -> None:
    captured = {}

    class _Capturing(_FakeClient):
        def _create(self, **kwargs):
            captured["prompt"] = kwargs["messages"][1]["content"]
            return super()._create(**kwargs)

    big = {"blocks": ["A" * 50000]}
    llm_judge.judge("t", big, Settings(), client=_Capturing("ok"))
    # rendered as JSON and capped well under the raw 50k
    assert "blocks" in captured["prompt"]
    assert len(captured["prompt"]) < 20000


def test_judge_retries_a_transient_failure() -> None:
    """A gateway hiccup is worth another attempt — the loop spends all of them before degrading."""
    client = _FakeClient(raises=True)
    assert llm_judge.judge("t", "e", Settings(), client=client) is None
    assert client.calls == llm_judge._MAX_ATTEMPTS


def test_judge_does_not_retry_a_rejected_request() -> None:
    """A 400 is the gateway refusing what we sent; the same bytes go out on every attempt, so
    re-sending them costs two more round-trips to reach the identical None."""
    client = _FakeClient(raises=_StatusError(400, "malformed tool call"))
    assert llm_judge.judge("t", "e", Settings(), client=client) is None
    assert client.calls == 1


def test_judge_does_not_retry_a_bad_key_or_unknown_alias() -> None:
    for status in (401, 403, 404, 422):
        client = _FakeClient(raises=_StatusError(status))
        assert llm_judge.judge("t", "e", Settings(), client=client) is None
        assert client.calls == 1, f"status {status} should not be retried"


def test_judge_still_retries_a_rate_limit() -> None:
    """429 says "too fast", not "malformed" — it stays retryable (the brake handles the pace)."""
    client = _FakeClient(raises=_StatusError(429, "rate limited"))
    assert llm_judge.judge("t", "e", Settings(), client=client) is None
    assert client.calls == llm_judge._MAX_ATTEMPTS


def test_thinking_truncation_gets_room_and_a_dead_primary_stays_skipped() -> None:
    """A thinking model that spends the whole cap on reasoning is re-asked with room to answer; a
    primary that still returns nothing trips the shared breaker, so the NEXT judge call goes
    straight to the fallback instead of re-paying the dead primary's attempts (live eval: every
    one of 24 grading calls did that, ~1.5-3.5 min each)."""
    from autopsy.ai import throttle

    throttle._DEGRADED.clear()
    llm_judge._THINKING_ALIASES.clear()
    asked: list[tuple[str, int]] = []
    no_think: list[bool] = []

    def create(*, model: str, max_tokens: int, extra_body=None, **_kw):
        asked.append((model, max_tokens))
        no_think.append(extra_body == {"reasoning_effort": "none"})
        if model == "zkm/max":  # thinks past any cap, never answers
            msg = SimpleNamespace(content=None, reasoning_content="hmm " * 50)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="length")])
        msg = SimpleNamespace(content='{"ok": true}')
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    s = Settings()
    s.llm.alias_fast = "zkm/max"
    s.llm.alias_fast_fallbacks = "zkm/b"
    big = llm_judge._THINKING_MAX_TOKENS
    try:
        assert llm_judge.judge("t", "e", s, schema={"ok": 1}, client=client) == {"ok": True}
        # an empty reply gets every attempt (as a transient error does), then the fallback
        assert asked == [("zkm/max", 1200)] + [("zkm/max", big)] * (llm_judge._MAX_ATTEMPTS - 1) + [
            ("zkm/b", 1200)
        ]
        assert no_think == [False] * (llm_judge._MAX_ATTEMPTS + 1)  # the re-ask keeps thinking on
        asked.clear()
        assert llm_judge.judge("t", "e", s, schema={"ok": 1}, client=client) == {"ok": True}
        assert asked == [("zkm/b", 1200)]  # breaker open: the dead primary is not asked again
        throttle._DEGRADED["zkm/max"] = 0.0  # cooldown over: tried first again, with room
        asked.clear()
        llm_judge.judge("t", "e", s, schema={"ok": 1}, client=client)
        assert asked[0] == ("zkm/max", big)
    finally:
        throttle._DEGRADED.clear()
        llm_judge._THINKING_ALIASES.clear()
