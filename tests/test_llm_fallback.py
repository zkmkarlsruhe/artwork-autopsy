"""Provider errors: transient ones are retried / fallen back from, permanent ones fail fast.

Measured on the bench: one alias answered ``400 litellm.BadRequestError … Internal server error``
9 times in 5 h; each one killed an analyst session or a specialist, because a 400 was read as
"the gateway rejected our request". Synthetic fakes only — no gateway.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, ClassVar

import pytest

from autopsy.ai import throttle
from autopsy.ai.throttle import LEDGER, call_with_fallback, model_trace
from autopsy.ai.tiers import Capability, fallbacks_for
from autopsy.composition import STATIC_ANALYSIS
from autopsy.config import LLMSettings, Settings
from autopsy.domain.model import InvestigationReport
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import Limits
from autopsy.storage.local import LocalStorage


class _HTTP(Exception):
    """A pydantic-ai ``ModelHTTPError``-shaped failure (status_code + the body in its text)."""

    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"status_code: {status}, model_name: zkm/x, body: {body}")
        self.status_code = status


_PROVIDER_400 = _HTTP(
    400,
    "{'message': \"litellm.BadRequestError: OpenAIException - Internal server error"
    "No fallback model group found for lookup_groups=zkm/x\", 'code': '400'}",
)
_SCHEMA_400 = _HTTP(400, "{'message': 'Invalid schema for function record_endpoint'}")
_CONTEXT_400 = _HTTP(400, "{'message': 'This model's maximum context length is 32768 tokens'}")


@pytest.fixture(autouse=True)
def _clean_ledger() -> Any:
    LEDGER.drain()
    LEDGER.sink = None
    throttle._DEGRADED.clear()
    yield
    LEDGER.drain()
    LEDGER.sink = None
    throttle._DEGRADED.clear()


async def _no_sleep(_s: float) -> None:
    return None


def test_classifier_splits_provider_hiccups_from_rejections() -> None:
    assert throttle.is_transient_provider_error(_PROVIDER_400)
    assert not throttle.is_permanent_client_error(_PROVIDER_400)
    for permanent in (_SCHEMA_400, _CONTEXT_400, _HTTP(401, "bad key"), _HTTP(404, "no alias")):
        assert throttle.is_permanent_client_error(permanent)
        assert not throttle.is_transient_provider_error(permanent)
    for transient in (_HTTP(429, "slow down"), _HTTP(503, "unavailable"), _HTTP(500, "boom")):
        assert throttle.is_transient_provider_error(transient)
    wrapped = RuntimeError("model request failed")
    wrapped.__cause__ = _PROVIDER_400
    assert throttle.is_transient_provider_error(wrapped)


def test_transient_400_is_retried_in_place_then_succeeds() -> None:
    calls: list[str] = []

    async def call(alias: str) -> str:
        calls.append(alias)
        if len(calls) < 3:
            raise _PROVIDER_400
        return "ok"

    out = asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert out == "ok"
    assert calls == ["primary", "primary", "primary"]  # 2 retries, no fallback needed
    trace = model_trace()
    assert trace[0] == "llm: answered by primary (1)"
    assert sum("retry" in t for t in trace) == 2


def test_persistent_transient_failure_falls_back_in_order() -> None:
    calls: list[str] = []

    async def call(alias: str) -> str:
        calls.append(alias)
        if alias == "primary":
            raise _PROVIDER_400
        if alias == "fb1":
            raise _HTTP(503, "upstream down")  # SDK already retried 5xx: straight to the next
        return f"answer from {alias}"

    out = asyncio.run(call_with_fallback("primary", ("fb1", "fb2"), call, sleep=_no_sleep))
    assert out == "answer from fb2"
    assert calls == ["primary"] * 3 + ["fb1", "fb2"]
    trace = model_trace()
    assert "llm: answered by fb2 (1)" in trace
    assert any("primary unavailable — falling back to fb1" in t for t in trace)
    assert any("fb1 unavailable — falling back to fb2" in t for t in trace)


def test_a_failed_over_alias_is_skipped_until_its_window_ends() -> None:
    calls: list[str] = []

    async def call(alias: str) -> str:
        calls.append(alias)
        if alias == "primary":
            raise _HTTP(503, "down")
        return "ok"

    asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert calls == ["primary", "fb", "fb"]  # the second call does not re-probe the dead alias
    throttle._DEGRADED["primary"] = 0.0  # window over: primary is tried first again
    asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert calls[3:] == ["primary", "fb"]


def test_permanent_error_is_never_retried_nor_fallen_back_from() -> None:
    calls: list[str] = []

    async def call(alias: str) -> str:
        calls.append(alias)
        raise _SCHEMA_400

    with pytest.raises(_HTTP):
        asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert calls == ["primary"]
    assert model_trace() == []


def test_exhausted_chain_raises_the_last_error_and_says_so() -> None:
    async def call(alias: str) -> str:
        raise _HTTP(502, f"bad gateway on {alias}")

    with pytest.raises(_HTTP, match="fb"):
        asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert any("all fallbacks failed" in t for t in model_trace())


def test_events_reach_the_live_sink() -> None:
    seen: list[str] = []
    LEDGER.sink = seen.append

    async def call(alias: str) -> str:
        if alias == "primary":
            raise _HTTP(500, "boom")
        return "ok"

    asyncio.run(call_with_fallback("primary", ("fb",), call, sleep=_no_sleep))
    assert seen and "falling back to fb" in seen[0]


def test_model_wrapper_falls_back_and_records_the_answering_model() -> None:
    """The wiring every async model call goes through: a sibling model on the same provider serves
    the fallback alias, and the ledger records alias + the backing model the gateway reported."""
    from autopsy.ai import pydanticai as p

    class _Resp:
        def __init__(self, name: str) -> None:
            self.model_name = name

    class _Base:
        requested: ClassVar[list[str]] = []

        def __init__(self, model_name: str, *, provider: Any = None) -> None:
            self.model_name = model_name

        async def request(self, *a: Any, **kw: Any) -> Any:
            _Base.requested.append(self.model_name)
            if self.model_name == "zkm/primary":
                raise _HTTP(503, "down")
            return _Resp("backing-model-b")

    p._THROTTLED_CLS = None
    try:
        model = p._throttled_model_cls(_Base)("zkm/primary", provider=object(), fallbacks=["zkm/b"])
        resp = asyncio.run(model.request())
        assert resp.model_name == "backing-model-b"
        assert _Base.requested == ["zkm/primary", "zkm/b"]
        assert model_trace()[0] == "llm: answered by zkm/b→backing-model-b (1)"
    finally:
        p._THROTTLED_CLS = None


def test_fallbacks_are_per_tier_and_empty_by_default() -> None:
    assert fallbacks_for(Capability.INVESTIGATE, LLMSettings()) == ()
    llm = LLMSettings(alias_agent_fallbacks=" zkm/a , zkm/b,,")
    assert fallbacks_for(Capability.INVESTIGATE, llm) == ("zkm/a", "zkm/b")
    assert fallbacks_for(Capability.CLASSIFY, llm) == ()  # fast tier has its own list


def test_reasoner_models_keep_tier_fallbacks_and_panel_members_get_the_finalize_chain() -> None:
    from autopsy.ai.pydanticai import PydanticAIReasoner

    s = Settings()
    s.llm.alias_finalize = "zkm/fin"
    s.llm.alias_finalize_fallbacks = "zkm/fin-b"
    r = PydanticAIReasoner(s)
    assert r._model(Capability.FINALIZE)._autopsy_fallbacks == ("zkm/fin-b",)
    assert r._model(Capability.FINALIZE, "zkm/fin")._autopsy_fallbacks == ("zkm/fin-b",)
    # a panel member gets the finalize chain too (minus itself and the other panel members)
    assert r._model(Capability.FINALIZE, "zkm/other-family")._autopsy_fallbacks == ("zkm/fin-b",)
    s.llm.alias_synthesis_panel = "zkm/other-family,zkm/fin-b"
    assert r._model(Capability.FINALIZE, "zkm/other-family")._autopsy_fallbacks == ()
    # outside synthesis an explicit alias stays the caller's choice: no chain
    assert r._model(Capability.CLASSIFY, "zkm/other-family")._autopsy_fallbacks == ()


def test_judge_falls_back_on_a_transient_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from autopsy.ai import judge as j

    class _Msg:
        content = "the answer"

    class _Choice:
        message = _Msg()

    class _Out:
        choices: ClassVar[list[Any]] = [_Choice()]
        model = "backing-fb"

    asked: list[str] = []

    class _Completions:
        def create(self, *, model: str, **kw: Any) -> Any:
            asked.append(model)
            if model == "zkm/fast":
                raise _PROVIDER_400
            return _Out()

    class _Client:
        class chat:  # mirrors the SDK attribute path
            completions = _Completions()

    s = Settings()
    s.llm.alias_fast = "zkm/fast"
    s.llm.alias_fast_fallbacks = "zkm/fast-b"
    assert j.judge("t", "e", s, client=_Client()) == "the answer"
    assert asked == ["zkm/fast"] * j._MAX_ATTEMPTS + ["zkm/fast-b"]
    assert "llm: answered by zkm/fast-b→backing-fb (1)" in model_trace()

    # A permanent rejection is not handed to the fallback.
    throttle._DEGRADED.clear()  # the failover above opened zkm/fast's breaker
    asked.clear()

    class _Rejecting(_Completions):
        def create(self, *, model: str, **kw: Any) -> Any:
            asked.append(model)
            raise _SCHEMA_400

    _Client.chat.completions = _Rejecting()
    assert j.judge("t", "e", s, client=_Client()) is None
    assert asked == ["zkm/fast"]


@pytest.mark.asyncio
async def test_a_transient_400_session_death_does_not_fail_fast(tmp_path: Path) -> None:
    """The pipeline's fail-fast stops on a PERMANENT death; the adapter flags a provider hiccup as
    transient (``died_transient``) so the next session still runs."""
    from tests.test_pipeline_investigate import _RecordingReasoner, _stage

    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-provider-400")
    dead = InvestigationReport(
        partial=True,
        complete=False,
        grounding={"died": f"ModelHTTPError: {_PROVIDER_400}"[:300], "died_transient": True},
        note="investigate: PARTIAL (provider 400)",
    )
    reasoner = _RecordingReasoner([dead])
    await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=2),
        analysis=STATIC_ANALYSIS,
    )
    assert len(reasoner.calls) == 2
