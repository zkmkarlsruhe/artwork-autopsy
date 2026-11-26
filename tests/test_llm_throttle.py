"""The gateway's 429 is the only limit signal we get, so it has to be acted on (2026-09-08 sweep).

Reading provider tpm/rpm was the plan; it has nothing to read — every model the gateway serves
reports tpm=None, rpm=None (28 of 28, checked live). What is left is the 429 itself, and retrying
alone made a saturated key worse: several calls in flight, each backing off on its own, all aimed
at the same throttle.
"""

import asyncio

from autopsy.ai import throttle
from autopsy.ai.throttle import AdaptiveLimiter, _is_rate_limit


class _Rate(Exception):
    status_code = 429


class _Group(Exception):
    """An ExceptionGroup-shaped wrapper — a toolset failure arrives like this."""

    def __init__(self, inner):
        super().__init__("group")
        self.exceptions = (inner,)


def test_a_429_is_recognised_however_it_arrives():
    class RateLimitError(Exception):  # the openai SDK class, by name
        pass

    assert _is_rate_limit(RateLimitError("slow down"))
    assert _is_rate_limit(_Rate("429"))
    assert _is_rate_limit(_Group(_Rate("429")))
    wrapped = Exception("model call failed")
    wrapped.__cause__ = _Rate("429")
    assert _is_rate_limit(wrapped)


def test_other_failures_do_not_move_the_brake():
    lim = AdaptiveLimiter(allowance=4)
    lim.note(ValueError("a bad tool argument"))
    lim.note(TimeoutError("the side-car is down"))
    assert lim.allowance == 4


def test_a_429_halves_the_allowance_down_to_a_floor():
    lim = AdaptiveLimiter(allowance=8, minimum=1)
    for expected in (4, 2, 1, 1):
        lim.note(_Rate("429"))
        assert lim.allowance == expected


def test_the_allowance_walks_back_up_after_a_quiet_stretch():
    lim = AdaptiveLimiter(allowance=4, recover_after_s=0.0)
    lim.note(_Rate("429"))
    assert lim.allowance == 2

    async def one_call():
        async with lim.slot():
            pass

    asyncio.run(one_call())
    assert lim.allowance == 3, "a quiet call should give a slot back"


def test_calls_beyond_the_allowance_wait_instead_of_piling_on():
    """The point of the brake: with one slot, a second call waits rather than adding pressure."""
    lim = AdaptiveLimiter(allowance=1)
    order: list[str] = []

    async def scenario():
        async def call(name, hold):
            async with lim.slot():
                order.append(f"start-{name}")
                await asyncio.sleep(hold)
                order.append(f"end-{name}")

        await asyncio.gather(call("a", 0.05), call("b", 0.0))

    asyncio.run(scenario())
    assert order in (
        ["start-a", "end-a", "start-b", "end-b"],
        ["start-b", "end-b", "start-a", "end-a"],
    ), f"calls overlapped despite an allowance of 1: {order}"


def test_the_model_wrapper_takes_a_slot_and_reports_a_429():
    """The wiring: every model call goes through the brake, and a 429 raised by the SDK reaches it
    before the exception propagates (retries then happen under a smaller allowance)."""
    from autopsy.ai import pydanticai as p

    class _Base:
        def __init__(self, model_name="m", *a, **kw):
            self.model_name = model_name
            self.calls = 0

        async def request(self, *a, **kw):
            self.calls += 1
            raise _Rate("429 too many requests")

    p._THROTTLED_CLS = None  # the cache is per-process; build one over our fake base
    try:
        cls = p._throttled_model_cls(_Base)
        model = cls("m", provider=None)
        before = p.LIMITER.allowance

        async def go():
            try:
                await model.request()
            except _Rate:
                return "raised"
            return "swallowed"

        assert asyncio.run(go()) == "raised", "the error must still reach the caller"
        assert model.calls == 1
        assert p.LIMITER.allowance < before, "the 429 did not reach the brake"
    finally:
        p._THROTTLED_CLS = None
        p.LIMITER._allowance = p.LIMITER._ceiling


def test_permanent_client_error_recognises_the_shapes_it_arrives_in() -> None:
    """The classifier walks the same shapes as the rate-limit one: a bare status attribute, a
    wrapper's __cause__, and an ExceptionGroup member. A 400 that only shows up in one of those
    and is missed in the others is a 400 that gets retried three times."""

    class _Status(Exception):
        def __init__(self, code: int) -> None:
            super().__init__(str(code))
            self.status_code = code

    assert throttle.is_permanent_client_error(_Status(400))
    assert throttle.is_permanent_client_error(_Status(404))

    wrapped = RuntimeError("model request failed")
    wrapped.__cause__ = _Status(422)
    assert throttle.is_permanent_client_error(wrapped)

    group = ExceptionGroup("toolset", [_Status(403)])
    assert throttle.is_permanent_client_error(group)


def test_permanent_client_error_leaves_the_retryable_ones_alone() -> None:
    """429 and 5xx are the whole reason a retry loop exists — they must not be swept up."""

    class _Status(Exception):
        def __init__(self, code: int) -> None:
            super().__init__(str(code))
            self.status_code = code

    assert not throttle.is_permanent_client_error(_Status(429))
    assert not throttle.is_permanent_client_error(_Status(500))
    assert not throttle.is_permanent_client_error(_Status(503))
    assert not throttle.is_permanent_client_error(TimeoutError("read timed out"))


def test_a_rate_limit_is_never_also_permanent() -> None:
    """The two classifiers sit next to each other and disagreeing would mean a 429 fails fast."""

    class _RateLimitError(Exception):
        pass

    exc = _RateLimitError("429 too many requests, rate limit reached")
    assert throttle._is_rate_limit(exc)
    assert not throttle.is_permanent_client_error(exc)


# --------------------------------------------------------------------- proactive header brake


def test_low_remaining_headers_are_recognised():
    from autopsy.ai.throttle import _headers_low

    # measured live 2026-09-12: the gateway passes provider x-ratelimit-* through
    assert _headers_low(
        {"x-ratelimit-limit-requests": "2000", "x-ratelimit-remaining-requests": "10"}
    )
    assert _headers_low(
        {"x-ratelimit-limit-tokens": "800000", "x-ratelimit-remaining-tokens": "1000"}
    )
    assert not _headers_low(
        {"x-ratelimit-limit-requests": "2000", "x-ratelimit-remaining-requests": "1999"}
    )
    assert not _headers_low({})  # absent headers are not a signal
    assert not _headers_low(
        {"x-ratelimit-limit-requests": "junk", "x-ratelimit-remaining-requests": "1"}
    )


def test_low_headers_step_down_once_per_holdoff():
    lim = AdaptiveLimiter(4)
    low = {"x-ratelimit-limit-requests": "2000", "x-ratelimit-remaining-requests": "5"}
    lim.note_headers(low)
    assert lim.allowance == 3  # a warning steps down by ONE (the 429 still halves)
    lim.note_headers(low)
    assert lim.allowance == 3  # held off — a burst in the same window costs one step


def test_sync_limiter_mirrors_the_brake_rules():
    from autopsy.ai.throttle import SyncAdaptiveLimiter

    lim = SyncAdaptiveLimiter(4)
    with lim.slot():
        pass
    lim.note(_Rate())
    assert lim.allowance == 2
    lim.note(_Rate())
    assert lim.allowance == 1  # floor
    lim._last_throttled = 0.0  # reset holdoff so the header signal is observable
    lim2 = SyncAdaptiveLimiter(4)
    lim2.note_headers({"x-ratelimit-limit-tokens": "800000", "x-ratelimit-remaining-tokens": "1"})
    assert lim2.allowance == 3


def test_judge_routes_through_the_sync_brake(monkeypatch):
    """The judge was the uncounted traffic behind the 429 storms — prove it takes a slot now."""
    from types import SimpleNamespace

    from autopsy.ai import judge as judge_mod
    from autopsy.config import Settings

    taken = []
    real_slot = judge_mod.SYNC_LIMITER.slot

    def counting_slot():
        taken.append(1)
        return real_slot()

    monkeypatch.setattr(judge_mod.SYNC_LIMITER, "slot", counting_slot)

    class _Client:
        class chat:
            class completions:
                @staticmethod
                def create(**kw):
                    return SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="ok"))]
                    )

    out = judge_mod.judge("t", {"e": 1}, Settings(), client=_Client())
    assert out == "ok"
    assert taken == [1]
