"""Standalone LLM-judge primitive — grounded judgment over evidence, degrades to None.

A fake OpenAI-compatible client is injected so the tests never touch the network."""

from __future__ import annotations

from types import SimpleNamespace

from autopsy.ai import judge as llm_judge
from autopsy.config import Settings


class _FakeClient:
    """Minimal stand-in for the OpenAI client: returns a canned completion (or raises)."""

    def __init__(self, content: str = "", *, raises: bool = False) -> None:
        self._content = content
        self._raises = raises
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **_kwargs):
        if self._raises:
            raise RuntimeError("gateway down")
        msg = SimpleNamespace(content=self._content)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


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
