"""A model that says nothing must never reach a human as text.

Measured on a free-model synthesis panel: one pass came back with ``researcher_question = "None"``
on every open answer, and four chat messages reading "None (for: ...)" were posted to the
researcher. The guards live at four layers — the model wrapper (empty reply = transient: retried
with backoff like a transient 400, then the fallback chain), the judge, the domain fields models fill, and the chat write path.
"""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

import pytest

from autopsy.ai import throttle
from autopsy.ai.throttle import LEDGER, EmptyModelOutput, call_with_fallback, model_trace
from autopsy.config import Settings
from autopsy.domain import pipeline as _pipeline
from autopsy.domain.model import (
    SYNTHESIS_QUESTIONS,
    AnswerStatus,
    SynthesisAnswer,
    SynthesisDoc,
    UnderstandDoc,
    blank_text,
)
from tests.test_cli_chat import _FakeStore, _host
from tests.test_synthesis import _Ctx, _Host, _kb, _Reasoner

_NULLS = (None, "", "   \n", "None", " none ", "null", '""', "'None'")


@pytest.fixture(autouse=True)
def _clean_ledger() -> Any:
    LEDGER.drain()
    throttle._DEGRADED.clear()
    yield
    LEDGER.drain()
    throttle._DEGRADED.clear()


async def _no_sleep(_s: float) -> None:
    return None


# --- the domain fields a model fills -----------------------------------------------------------


def test_null_spellings_are_blank_and_text_is_not() -> None:
    assert all(blank_text(v) for v in _NULLS)
    assert not blank_text("Nonetheless it ran")
    assert not blank_text("0")


def test_model_text_fields_store_a_null_as_absence() -> None:
    for v in _NULLS:
        a = SynthesisAnswer.model_validate(
            {"question": "q", "status": "open", "researcher_question": v, "answer": v}
        )
        assert a.researcher_question == "" and a.answer == ""
    # Measured: a model declining to ask, in the question slot. "None." is a real ANSWER though.
    for declined in (
        "None needed; the inference rests on the disc",
        "None \u2013 documented",
        "N/A.",
    ):
        a = SynthesisAnswer(question="q", researcher_question=declined, answer="None. No endpoint.")
        assert a.researcher_question == "" and a.answer == "None. No endpoint."
    kept = "None of the files names a year — which year was it made?"
    assert SynthesisAnswer(question="q", researcher_question=kept).researcher_question == kept
    doc = UnderstandDoc.model_validate(
        {"what_it_does": "None", "risks": ["None", "real risk", ""], "open_questions": [" null "]}
    )
    assert doc.what_it_does == ""
    assert doc.risks == ["real risk"]
    assert doc.open_questions == []


# --- the synthesis conversation ----------------------------------------------------------------


class _NoneReasoner(_Reasoner):
    """A pass that writes the word None as every open answer's question — the measured failure
    (``answer`` set: the measured pass also wrote real answer text under status ``open``)."""

    answer: str = "None"

    async def synthesize(
        self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
    ):
        self.calls += 1
        return SynthesisDoc.model_validate(
            {
                "answers": [
                    {
                        "question": q,
                        "status": "open",
                        "answer": self.answer,
                        "researcher_question": "None",
                    }
                    for q in questions
                ]
            }
        )


def test_a_none_question_is_never_put_to_the_researcher() -> None:
    reasoner = _NoneReasoner()
    reasoner.answer = "a stack-based multimedia work, started from its home stack"
    kb, host = _kb(), _Host(answers=["anything"] * 4)
    asyncio.run(_pipeline._synthesis(_Ctx(kb, reasoner, host)))

    assert host.asked == []
    assert any("without a researcher question — not asked" in t for t in kb.phase_trace)
    assert all(a.researcher_question == "" for a in kb.synthesis.answers)
    # kept (the internet answer is not about network use: the classification's line replaces it)
    assert all(a.answer.startswith("a stack-based") for a in kb.synthesis.answers[:3])


def test_a_silent_last_pass_does_not_displace_one_that_spoke() -> None:
    """Answers come from the last pass — unless that pass had nothing to say."""

    class _Panel(_Reasoner):
        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            if self.calls == 2:
                return await _NoneReasoner().synthesize(kb, fact_table, questions)
            return SynthesisDoc(
                answers=[
                    SynthesisAnswer(
                        question=q, status=AnswerStatus.OPEN, researcher_question=f"which {q}"
                    )
                    for q in questions
                ]
            )

    kb, host = _kb(), _Host(answers=[], _interactive=False)
    asyncio.run(_pipeline._synthesis(_Ctx(kb, _Panel(), host, passes=2)))
    assert all(a.researcher_question.startswith("which ") for a in kb.synthesis.answers)


def test_a_failed_synthesis_call_asks_nothing() -> None:
    from autopsy.ai.pydanticai import PydanticAIReasoner, StubReasoner

    doc = asyncio.run(StubReasoner().synthesize(_kb(), "", SYNTHESIS_QUESTIONS))
    assert all(a.answer and not a.researcher_question for a in doc.answers)

    s = Settings()
    s.llm.base_url = "http://127.0.0.1:9/v1"  # nothing listens: the call fails
    s.llm.max_retries = 0
    failed = asyncio.run(PydanticAIReasoner(s).synthesize(_kb(), "", SYNTHESIS_QUESTIONS))
    assert len(failed.answers) == len(SYNTHESIS_QUESTIONS)
    assert all(a.status is AnswerStatus.OPEN for a in failed.answers)
    assert not _pipeline._has_substance(failed)


# --- the chat write path -----------------------------------------------------------------------


@pytest.mark.parametrize("body", ["None\n\n(for: What does the artwork do?)", "", "  ", "null"])
def test_store_host_refuses_an_empty_question(body: str) -> None:
    store = _FakeStore(answer="should never be read")
    assert _host(store).ask(body) is None
    assert store.posted == []
    assert any("refused an empty researcher question" in e for e in store.events)


def test_store_host_still_posts_a_real_question_after_leading_blank_lines() -> None:
    store = _FakeStore(answer="the second launcher")
    assert _host(store).ask("\n\nWhich launcher ran?\n\n(for: q)") == "the second launcher"
    assert len(store.posted) == 1


def test_ask_researcher_tool_refuses_a_null_question() -> None:
    from types import SimpleNamespace

    from autopsy.ai.investigate.deps import InvestigationDeps
    from autopsy.ai.investigate.tools.hitl import ask_researcher

    asked: list[str] = []
    deps = InvestigationDeps(kb=_kb(), roots=[], ask=lambda q: asked.append(q) or "x")
    for q in (None, "None", "  "):
        out = asyncio.run(ask_researcher(SimpleNamespace(deps=deps), q))  # type: ignore[arg-type]
        assert "error" in out
    assert asked == []


# --- the model layer: empty reply = transient --------------------------------------------------


def test_empty_output_is_retried_with_backoff_then_falls_back() -> None:
    """An empty reply gets the transient-400 budget (retries with growing backoff), then the
    chain moves on and the breaker opens."""
    assert throttle.is_transient_provider_error(EmptyModelOutput("zkm/x"))
    assert not throttle.is_permanent_client_error(EmptyModelOutput("zkm/x"))
    calls: list[str] = []
    slept: list[float] = []

    async def sleep(s: float) -> None:
        slept.append(s)

    async def call(alias: str) -> str:
        calls.append(alias)
        if alias == "zkm/thinker":
            raise EmptyModelOutput(alias)
        return "answer"

    out = asyncio.run(call_with_fallback("zkm/thinker", ("zkm/plain",), call, sleep=sleep))
    assert out == "answer"
    n = throttle.TRANSIENT_400_RETRIES
    assert calls == ["zkm/thinker"] * (n + 1) + ["zkm/plain"]
    assert slept == [throttle.TRANSIENT_BACKOFF_S * 2**i for i in range(n)]
    trace = model_trace()
    for i in range(1, n + 1):
        assert any(f"zkm/thinker returned no content — retry {i}/{n}" in t for t in trace)
    assert any("zkm/thinker returned no content" in t and "falling back" in t for t in trace)
    assert "zkm/thinker" in throttle._DEGRADED  # circuit open after the fall-over


def test_empty_twice_then_an_answer_from_the_same_model_is_answered() -> None:
    calls: list[str] = []
    slept: list[float] = []

    async def sleep(s: float) -> None:
        slept.append(s)

    async def call(alias: str) -> str:
        calls.append(alias)
        if len(calls) < 3:
            raise EmptyModelOutput(alias)
        return "answer"

    out = asyncio.run(call_with_fallback("zkm/thinker", ("zkm/plain",), call, sleep=sleep))
    assert out == "answer"
    assert calls == ["zkm/thinker"] * 3  # no fall-over: the model answered on its third try
    assert len(slept) == 2 and slept[0] < slept[1]  # growing backoff between the empties
    assert model_trace()[0] == "llm: answered by zkm/thinker (1)"
    assert "zkm/thinker" not in throttle._DEGRADED


def _responses() -> dict[str, Any]:
    from pydantic_ai.messages import ModelResponse, TextPart, ThinkingPart, ToolCallPart

    return {
        "null content": ModelResponse(parts=[]),
        "empty": ModelResponse(parts=[TextPart(content="")]),
        "whitespace": ModelResponse(parts=[TextPart(content="  \n ")]),
        "None": ModelResponse(parts=[TextPart(content="None")]),
        "reasoning only": ModelResponse(parts=[ThinkingPart(content="the answer is 42")]),
        "text": ModelResponse(parts=[ThinkingPart(content="hm"), TextPart(content="42")]),
        "tool call": ModelResponse(parts=[ToolCallPart(tool_name="final_result", args={})]),
    }


def test_no_answer_classifies_replies_and_never_promotes_reasoning() -> None:
    from autopsy.ai.pydanticai import _no_answer

    verdict = {k: _no_answer(r) for k, r in _responses().items()}
    assert verdict == {
        "null content": True,
        "empty": True,
        "whitespace": True,
        "None": True,
        "reasoning only": True,
        "text": False,
        "tool call": False,
    }


def test_model_wrapper_falls_back_past_an_empty_reply_and_hands_on_the_last_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from autopsy.ai import pydanticai as p

    monkeypatch.setattr(throttle, "TRANSIENT_BACKOFF_S", 0.0)  # the wrapper sleeps for real
    tries = throttle.TRANSIENT_400_RETRIES + 1

    replies = _responses()

    class _Base:
        requested: ClassVar[list[str]] = []
        empty_everywhere = False

        def __init__(self, model_name: str, *, provider: Any = None) -> None:
            self.model_name = model_name

        async def request(self, *a: Any, **kw: Any) -> Any:
            _Base.requested.append(self.model_name)
            if self.model_name == "zkm/thinker" or _Base.empty_everywhere:
                return replies["reasoning only"]
            return replies["text"]

    p._THROTTLED_CLS = None
    try:
        model = p._throttled_model_cls(_Base)("zkm/thinker", provider=object(), fallbacks=["zkm/b"])
        assert asyncio.run(model.request()) is replies["text"]
        assert _Base.requested == ["zkm/thinker"] * tries + ["zkm/b"]

        # Every alias empty: the last reply is handed on, so pydantic-ai's own output retry decides.
        throttle._DEGRADED.clear()
        _Base.requested.clear()
        _Base.empty_everywhere = True
        assert asyncio.run(model.request()) is replies["reasoning only"]
        assert _Base.requested == ["zkm/thinker"] * tries + ["zkm/b"] * tries
    finally:
        p._THROTTLED_CLS = None


def test_an_empty_synthesis_panel_member_falls_over_to_a_finalize_fallback_inside_the_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A panel member other than the finalize alias gets the finalize fallback chain minus itself
    and minus the other panel members, so an empty member is replaced inside the call."""
    from autopsy.ai import pydanticai as p
    from autopsy.ai.tiers import Capability

    monkeypatch.setattr(throttle, "TRANSIENT_BACKOFF_S", 0.0)
    replies = _responses()

    class _Base:
        requested: ClassVar[list[str]] = []

        def __init__(self, model_name: str, *, provider: Any = None) -> None:
            self.model_name = model_name

        async def request(self, *a: Any, **kw: Any) -> Any:
            _Base.requested.append(self.model_name)
            return replies["text" if self.model_name == "zkm/fin-c" else "reasoning only"]

    s = Settings()
    s.llm.alias_finalize = "zkm/fin"
    s.llm.alias_finalize_fallbacks = "zkm/panel-b, zkm/panel-a, zkm/fin-c"
    s.llm.alias_synthesis_panel = "zkm/panel-a,zkm/panel-b"
    p._THROTTLED_CLS = None
    try:
        p._throttled_model_cls(_Base)
        r = p.PydanticAIReasoner(s)
        model = r._model(Capability.FINALIZE, "zkm/panel-a")
        assert model._autopsy_fallbacks == ("zkm/fin-c",)
        assert asyncio.run(model.request()) is replies["text"]
        tries = throttle.TRANSIENT_400_RETRIES + 1
        assert _Base.requested == ["zkm/panel-a"] * tries + ["zkm/fin-c"]
        assert model_trace()[0] == "llm: answered by zkm/fin-c (1)"
    finally:
        p._THROTTLED_CLS = None


@pytest.mark.parametrize("content", [None, "", "  ", "None"])
def test_judge_treats_blank_content_as_failure_and_falls_back(content: str | None) -> None:
    from types import SimpleNamespace

    from autopsy.ai import judge as j

    asked: list[str] = []

    def create(*, model: str, **_kw: Any) -> Any:
        asked.append(model)
        text = content if model == "zkm/fast" else "the translation"
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    s = Settings()
    s.llm.alias_fast = "zkm/fast"
    s.llm.alias_fast_fallbacks = "zkm/fast-b"
    assert j.judge("t", "e", s, client=client) == "the translation"
    assert asked == ["zkm/fast"] * j._MAX_ATTEMPTS + ["zkm/fast-b"]

    asked.clear()
    s.llm.alias_fast_fallbacks = ""
    assert j.judge("t", "e", s, client=client) is None  # never the word "None" as an answer


# --- status is the model's to state, and evidence outranks panel order ------------------------


def _doc(status: str | None, text: str = "it does a thing") -> SynthesisDoc:
    """A pass as a model returned it — ``status`` None means the model left the key out."""
    answers = []
    for q in SYNTHESIS_QUESTIONS:
        a: dict[str, Any] = {"question": q, "answer": text}
        if status is not None:
            a["status"] = status
        answers.append(a)
    return SynthesisDoc.model_validate({"answers": answers})


@pytest.mark.parametrize("order", ["evidenced-first", "evidenced-last"])
def test_an_omitted_status_never_displaces_evidence_whatever_the_panel_order(order: str) -> None:
    passes = [_doc("answered-evidenced"), _doc(None, "no status given")]
    if order == "evidenced-last":
        passes.reverse()

    class _Panel(_Reasoner):
        async def synthesize(
            self, kb, fact_table, questions, *, prior=None, alias=None, on_activity=None
        ):
            self.calls += 1
            return passes[self.calls - 1]

    kb = _kb()
    asyncio.run(
        _pipeline._synthesis(_Ctx(kb, _Panel(), _Host(answers=[], _interactive=False), passes=2))
    )
    assert all(a.status is AnswerStatus.EVIDENCED for a in kb.synthesis.answers)
    assert any("4E/0A" in t and "0E/0A" in t for t in kb.phase_trace)


def test_pass_rank_prefers_evidence_then_assumption_and_ignores_defaulted_status() -> None:
    rank = _pipeline._pass_rank
    assert rank(_doc("answered-evidenced")) > rank(_doc("answered-assumed")) > rank(_doc("open"))
    assert rank(_doc(None)) == rank(_doc("open"))  # a default is not a statement
    # Codex: an "answered" label over a blank answer must not outrank a pass that asked something.
    blank = _doc("answered-evidenced", "None")
    asking = SynthesisDoc(
        answers=[
            SynthesisAnswer(question="q", status=AnswerStatus.OPEN, researcher_question="Which?")
        ]
    )
    assert rank(blank) < rank(asking)


def test_synthesis_output_schema_requires_status_and_the_model_is_retried() -> None:
    """The model-facing schema makes ``status`` required; pydantic-ai sends the validation error
    back, and the retry's answer is what lands — with the status the model stated."""
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from autopsy.ai import pydanticai as p

    schema = p._SynthesisDocOut.model_json_schema()
    answer_schema = schema["$defs"]["_SynthesisAnswerOut"]
    assert "status" in answer_schema["required"]

    turns: list[int] = []

    def reply(messages: Any, info: Any) -> ModelResponse:
        turns.append(1)
        status = None if len(turns) == 1 else "answered-evidenced"
        args = {
            "answers": [
                {
                    "question": q,
                    # the internet answer must be about network use (2026-10-13 guard)
                    "answer": "It opens the start page."
                    if "internet" not in q
                    else "It uses no network.",
                    **({"status": status} if status else {}),
                }
                for q in SYNTHESIS_QUESTIONS
            ]
        }
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, args)])

    r = p.PydanticAIReasoner(Settings())
    r._model = lambda *_a, **_k: FunctionModel(reply)  # type: ignore[method-assign]
    doc = asyncio.run(r.synthesize(_kb(), "facts", SYNTHESIS_QUESTIONS))
    assert len(turns) == 2, "a missing status was not sent back to the model"
    assert all(a.status is AnswerStatus.EVIDENCED for a in doc.answers)
    assert all("status" in a.model_fields_set for a in doc.answers)


def test_ask_researcher_never_repeats_a_question_or_hands_back_the_inventory() -> None:
    """A question asked once (answered neutrally) is not put again: the analyst gets the earlier
    answer and is told to decide; "any other URLs I should record?" is refused unasked."""
    from types import SimpleNamespace

    from autopsy.ai.investigate.deps import InvestigationDeps
    from autopsy.ai.investigate.tools.hitl import ask_researcher

    asked: list[str] = []
    deps = InvestigationDeps(kb=_kb(), roots=[], ask=lambda q: asked.append(q) or "unknown")
    ctx = SimpleNamespace(deps=deps)
    q = "Is START.DIR (which navigates to a.example) part of the active work, or a backup copy?"
    assert asyncio.run(ask_researcher(ctx, q))["answer"] == "unknown"  # type: ignore[arg-type]
    again = asyncio.run(ask_researcher(ctx, q.replace("backup copy", "backup")))  # type: ignore[arg-type]
    assert "undetermined" in again["note"]
    out = asyncio.run(
        ask_researcher(ctx, "Before I finalize, are there any other URLs I should record?")  # type: ignore[arg-type]
    )
    assert "error" in out
    asyncio.run(ask_researcher(ctx, q.replace("START.DIR", "OTHER.DIR")))  # type: ignore[arg-type]
    assert len(asked) == 2  # another subject is another question


def test_an_empty_tool_name_never_reaches_the_backend() -> None:
    """Corpus regression 2026-10-07: synthesis on a Mistral backend failed with "Function name was
    '' but must be a-z, A-Z, 0-9 ...": a model's tool call with an EMPTY name (and pydantic-ai's
    retry part answering it) was replayed in the history; Mistral also rejects any call id that is
    not 9 alphanumerics. Every request now carries legal names and ids, a call and its retry
    rewritten alike so they stay paired."""
    from pydantic_ai.messages import (
        ModelRequest,
        ModelResponse,
        RetryPromptPart,
        TextPart,
        ToolCallPart,
        UserPromptPart,
    )

    from autopsy.ai import pydanticai as p

    history = [
        ModelRequest(parts=[UserPromptPart(content="answer the questions")]),
        ModelResponse(parts=[ToolCallPart(tool_name="", args="{}", tool_call_id="c1")]),
        ModelRequest(
            parts=[
                RetryPromptPart(content="Unknown tool name: ''", tool_name="", tool_call_id="c1")
            ]
        ),
        ModelResponse(
            parts=[TextPart(content="ok"), ToolCallPart("final_result", "{}", "abcDEF123")]
        ),
    ]
    seen: list[Any] = []

    class _Base:
        def __init__(self, model_name: str, *, provider: Any = None) -> None:
            self.model_name = model_name

        async def request(self, messages: Any, *a: Any, **kw: Any) -> Any:
            seen.append(messages)
            return _responses()["text"]

    p._THROTTLED_CLS = None
    try:
        model = p._throttled_model_cls(_Base)("zkm/mistral", provider=object())
        asyncio.run(model.request(history, None, None))
    finally:
        p._THROTTLED_CLS = None
    sent = seen[0]
    call, retry = sent[1].parts[0], sent[2].parts[0]
    assert call.tool_name == retry.tool_name == "unnamed_tool"
    assert call.tool_call_id == retry.tool_call_id  # still paired ...
    assert len(call.tool_call_id) == 9 and call.tool_call_id.isalnum()  # ... in Mistral's grammar
    assert sent[0] is history[0]  # a message without tool parts passes untouched
    assert sent[3] is history[3]  # a legal name + id is left as it is
    assert history[1].parts[0].tool_name == ""  # the run's own record is not rewritten
