"""One process-wide brake on concurrent LLM calls, tightened by the gateway's own 429s.

The gateway enforces a per-minute token cap; we cannot see it. Every model LiteLLM serves us
reports ``tpm: None, rpm: None`` (checked against the live gateway: 28 of 28), so the obvious
plan — read the provider limits and pace against them — has nothing to read. What we can see is
the answer: a 429 says "you are pushing harder than this key allows, right now".

So the brake is reactive in input and proactive in effect. Retrying alone made storms worse:
several calls in flight, each retrying on its own, all aimed at one saturated key. Halving the
in-flight allowance on the first 429 takes the pressure off immediately; the allowance walks back
up once calls are landing again, so a quiet key is not permanently punished for one bad minute.

Deliberately NOT a token bucket: estimating request tokens client-side to pace against a limit
nobody publishes would be guesswork wrapped in arithmetic. This has no numbers to get wrong.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping, Sequence

_log = logging.getLogger(__name__)

#: Concurrent model calls allowed when nothing is throttling. The analyst itself is sequential;
#: the parallelism comes from specialists, the judge and sibling jobs sharing one gateway key.
DEFAULT_ALLOWANCE = 4
#: Never squeeze below this — one call at a time still makes progress.
MIN_ALLOWANCE = 1
#: Quiet stretch after which the allowance grows back by one.
RECOVER_AFTER_S = 30.0
#: Proactive brake: when the gateway's ``x-ratelimit-remaining-*`` headers report less than this
#: fraction of the window left, step the allowance down BEFORE the 429 arrives. (The management
#: API reports no limits — 28/28 ``None`` — but the responses carry live counters; measured
#: 2026-09-12: ``x-ratelimit-limit-requests: 2000`` / ``-tokens: 800000`` + remaining.)
LOW_REMAINING_FRACTION = 0.10
#: Headers arrive on every response; don't step down more than once per this window.
HEADER_HOLDOFF_S = 5.0


#: HTTP statuses where the SAME request will fail the same way every time: the gateway rejected
#: what we sent, not how fast we sent it. 400 is the one that actually happens here — a model with
#: a small completion cap truncates its tool-call JSON and the gateway refuses the malformed call —
#: with 401/403 (key) and 404 (unknown alias) alongside it, and 422 for a schema the gateway parses
#: but will not accept. 429 and 5xx are deliberately absent: those are worth another attempt.
_PERMANENT_STATUSES = frozenset({400, 401, 403, 404, 422})


def _walk(exc: BaseException) -> tuple[BaseException, ...]:
    """The exception plus the places a gateway error hides: ExceptionGroup members and __cause__.

    The same failure reaches us as an openai ``APIStatusError``, wrapped in a pydantic-ai
    ``ModelHTTPError``, or inside an ``ExceptionGroup`` raised by a toolset — a classifier that
    only recognises one of those shapes is a classifier that misses.
    """
    return (exc, *getattr(exc, "exceptions", ()), getattr(exc, "__cause__", None) or exc)


#: Body phrases that turn a 400 into a provider-side hiccup rather than a rejection of our request.
#: Measured: the gateway relays an upstream outage as ``400 litellm.BadRequestError: OpenAIException
#: - Internal server error`` — the same request succeeds minutes later.
_TRANSIENT_400_MARKERS = (
    "internal server error",
    "overloaded",
    "timed out",
    "timeout",
    "service unavailable",
    "temporarily unavailable",
    "bad gateway",
)
#: Exception class names that are transport/server trouble regardless of status.
_TRANSIENT_TYPES = frozenset(
    {"APITimeoutError", "APIConnectionError", "RateLimitError", "InternalServerError"}
)


class EmptyModelOutput(Exception):
    """A call that completed but carried no answer: no tool call, and no text beyond whitespace or
    a spelled-out null. A thinking-mode model that put everything into ``reasoning_content`` lands
    here — the reasoning is deliberately NOT promoted to the answer: it is the model's scratch
    work, not what it chose to say. Transient: the same request may fill on a retry or another
    alias. ``response`` is the empty reply, for a caller that still wants to hand it on."""

    def __init__(self, alias: str, response: object = None) -> None:
        super().__init__(f"{alias} returned no content")
        self.alias = alias
        self.response = response


def _status_of(e: BaseException) -> int | None:
    status = getattr(e, "status_code", None)
    if status is None:
        status = getattr(e, "code", None)
    return status if isinstance(status, int) else None


def _is_transient_400(exc: BaseException) -> bool:
    """A 400 whose body says the PROVIDER failed (internal error / overloaded / timeout)."""
    return any(
        _status_of(e) == 400 and any(m in str(e)[:2000].lower() for m in _TRANSIENT_400_MARKERS)
        for e in _walk(exc)
    )


def is_transient_provider_error(exc: BaseException) -> bool:
    """Whether the same request may succeed later or on another model: 429, 5xx, transport
    trouble, or a 400 that is really a provider-side failure (see ``_TRANSIENT_400_MARKERS``)."""
    for e in _walk(exc):
        if isinstance(e, EmptyModelOutput):
            return True
        status = _status_of(e)
        if status is not None and (status == 429 or status >= 500):
            return True
        if type(e).__name__ in _TRANSIENT_TYPES:
            return True
    return _is_transient_400(exc)


def is_permanent_client_error(exc: BaseException) -> bool:
    """Whether retrying this failure unchanged is pointless.

    A retry loop exists for the transient case — a gateway hiccup, a dropped connection, a 429
    that a moment's wait clears. Re-sending a request the gateway has already rejected as malformed
    buys nothing: it costs the same wall-clock and adds load to a key that may be under pressure
    for other reasons, and the caller degrades to the same ``None`` at the end either way. So say
    so on the first answer instead of the third.
    """
    if _is_transient_400(exc):
        return False
    for e in _walk(exc):
        status = _status_of(e)
        if status is not None and status in _PERMANENT_STATUSES:
            return True
        if type(e).__name__ in (
            "BadRequestError",
            "AuthenticationError",
            "PermissionDeniedError",
            "NotFoundError",
            "UnprocessableEntityError",
        ):
            return True
    return False


def _is_rate_limit(exc: BaseException) -> bool:
    """Whether this failure is the gateway saying "too fast" — by type or by status code.

    Matched structurally rather than by class import: the same 429 arrives as an openai
    RateLimitError, wrapped in a pydantic-ai ModelHTTPError, or inside an ExceptionGroup from a
    toolset, and a brake that only recognises one of those shapes is a brake that misses.
    """
    for e in _walk(exc):
        if type(e).__name__ in ("RateLimitError", "TooManyRequests"):
            return True
        if getattr(e, "status_code", None) == 429 or getattr(e, "code", None) == 429:
            return True
        if "429" in str(e)[:200] and "rate" in str(e).lower()[:200]:
            return True
    return False


def _headers_low(headers: Mapping[str, str]) -> bool:
    """Whether the gateway's rate-limit headers say the window is nearly spent."""
    for kind in ("requests", "tokens"):
        limit = headers.get(f"x-ratelimit-limit-{kind}")
        remaining = headers.get(f"x-ratelimit-remaining-{kind}")
        if not limit or remaining is None:
            continue
        try:
            lim_f, rem_f = float(limit), float(remaining)
        except ValueError:
            continue
        if lim_f > 0 and rem_f / lim_f < LOW_REMAINING_FRACTION:
            return True
    return False


class AdaptiveLimiter:
    """Slots for in-flight model calls; the count shrinks on 429 and recovers with quiet time."""

    def __init__(
        self,
        allowance: int = DEFAULT_ALLOWANCE,
        *,
        minimum: int = MIN_ALLOWANCE,
        recover_after_s: float = RECOVER_AFTER_S,
    ) -> None:
        self._ceiling = allowance
        self._allowance = allowance
        self._minimum = minimum
        self._recover_after_s = recover_after_s
        self._in_flight = 0
        self._last_throttled = 0.0
        self._cond: asyncio.Condition | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def allowance(self) -> int:
        return self._allowance

    def _sync(self) -> asyncio.Condition:
        """The condition bound to the RUNNING loop (a job process has one; tests make several)."""
        loop = asyncio.get_running_loop()
        if self._cond is None or self._loop is not loop:
            self._cond, self._loop = asyncio.Condition(), loop
            self._in_flight = 0
        return self._cond

    def _maybe_recover(self) -> None:
        if self._allowance >= self._ceiling or not self._last_throttled:
            return
        if time.monotonic() - self._last_throttled >= self._recover_after_s:
            self._allowance += 1
            self._last_throttled = time.monotonic()
            _log.info("llm throttle: recovered to %d concurrent calls", self._allowance)

    def note(self, exc: BaseException) -> None:
        """Record a failed call. A 429 halves the allowance; anything else is not our business."""
        if not _is_rate_limit(exc):
            return
        self._last_throttled = time.monotonic()
        squeezed = max(self._minimum, self._allowance // 2)
        if squeezed != self._allowance:
            self._allowance = squeezed
            _log.warning("llm throttle: 429 — down to %d concurrent calls", self._allowance)

    def note_headers(self, headers: Mapping[str, str]) -> None:
        """Proactive step-down from the gateway's live ``x-ratelimit-remaining-*`` counters.

        A low remaining window is a warning, not a rejection — step down by ONE (the 429 still
        halves). Held off so a burst of responses in the same low window costs one step, not one
        per response. Malformed/absent headers are ignored (this is advisory input)."""
        if not _headers_low(headers):
            return
        now = time.monotonic()
        if now - self._last_throttled < HEADER_HOLDOFF_S:
            return
        self._last_throttled = now
        if self._allowance > self._minimum:
            self._allowance -= 1
            _log.info(
                "llm throttle: gateway window nearly spent — down to %d concurrent calls",
                self._allowance,
            )

    @contextlib.asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        cond = self._sync()
        async with cond:
            self._maybe_recover()
            while self._in_flight >= self._allowance:
                await cond.wait()
                self._maybe_recover()
            self._in_flight += 1
        try:
            yield
        finally:
            async with cond:
                self._in_flight -= 1
                # notify_all: after a recovery raised the allowance, ONE wakeup would strand the
                # extra waiters until the next release; waking all lets them re-check the count.
                cond.notify_all()


class SyncAdaptiveLimiter:
    """Thread-side sibling of :class:`AdaptiveLimiter` for the SYNC OpenAI paths (the judge, the
    graph navigator) — the traffic the async brake could not see, which is exactly where the 429
    storms came from. Same rules: 429 halves, quiet time recovers, low headers step down."""

    def __init__(
        self,
        allowance: int = DEFAULT_ALLOWANCE,
        *,
        minimum: int = MIN_ALLOWANCE,
        recover_after_s: float = RECOVER_AFTER_S,
    ) -> None:
        self._ceiling = allowance
        self._allowance = allowance
        self._minimum = minimum
        self._recover_after_s = recover_after_s
        self._in_flight = 0
        self._last_throttled = 0.0
        self._cond = threading.Condition()

    @property
    def allowance(self) -> int:
        return self._allowance

    def _maybe_recover(self) -> None:
        if self._allowance >= self._ceiling or not self._last_throttled:
            return
        if time.monotonic() - self._last_throttled >= self._recover_after_s:
            self._allowance += 1
            self._last_throttled = time.monotonic()
            _log.info("llm throttle (sync): recovered to %d concurrent calls", self._allowance)

    def note(self, exc: BaseException) -> None:
        if not _is_rate_limit(exc):
            return
        with self._cond:
            self._last_throttled = time.monotonic()
            squeezed = max(self._minimum, self._allowance // 2)
            if squeezed != self._allowance:
                self._allowance = squeezed
                _log.warning(
                    "llm throttle (sync): 429 — down to %d concurrent calls", self._allowance
                )

    def note_headers(self, headers: Mapping[str, str]) -> None:
        if not _headers_low(headers):
            return
        with self._cond:
            now = time.monotonic()
            if now - self._last_throttled < HEADER_HOLDOFF_S:
                return
            self._last_throttled = now
            if self._allowance > self._minimum:
                self._allowance -= 1
                _log.info(
                    "llm throttle (sync): gateway window nearly spent — down to %d "
                    "concurrent calls",
                    self._allowance,
                )

    @contextlib.contextmanager
    def slot(self) -> Iterator[None]:
        with self._cond:
            self._maybe_recover()
            while self._in_flight >= self._allowance:
                self._cond.wait(timeout=self._recover_after_s)
                self._maybe_recover()
            self._in_flight += 1
        try:
            yield
        finally:
            with self._cond:
                self._in_flight -= 1
                self._cond.notify_all()  # see the async twin: recovery can admit >1 waiter


#: The one brake. Shared by every model call in the process — the analyst, the specialists, the
#: judge — because they share the gateway key that gets throttled.
LIMITER = AdaptiveLimiter()

#: Its thread-side twin for the sync client paths (judge / graph navigator). Separate counter,
#: same key pressure — both shrink on the signals they each see.
SYNC_LIMITER = SyncAdaptiveLimiter()


class ModelLedger:
    """Which alias actually answered, plus every retry/fallback — for the phase trace and evaluation.

    Process-wide like the brake: a runner child runs exactly one job, and so does the CLI. ``sink``
    (set by the job entry path) mirrors each retry/fallback event into the live phase log.
    """

    _MAX_EVENTS = 200

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._served: Counter[str] = Counter()
        self._events: list[str] = []
        self._dropped = 0
        self.sink: Callable[[str], None] | None = None

    def served(self, alias: str, answered_by: object = None) -> None:
        label = alias if not answered_by or answered_by == alias else f"{alias}→{answered_by}"
        with self._lock:
            self._served[label] += 1

    def event(self, message: str) -> None:
        _log.warning(message)
        with self._lock:
            if len(self._events) < self._MAX_EVENTS:
                self._events.append(message)
            else:
                self._dropped += 1
        if self.sink is not None:
            with contextlib.suppress(Exception):  # telemetry, never control flow
                self.sink(message)

    def snapshot(self) -> Counter[str]:
        with self._lock:
            return Counter(self._served)

    def drain(self) -> tuple[Counter[str], list[str], int]:
        with self._lock:
            out = (self._served, self._events, self._dropped)
            self._served, self._events, self._dropped = Counter(), [], 0
            return out


LEDGER = ModelLedger()


def served_line(served: Counter[str]) -> str:
    """``alias→model (n), …`` — most-used first."""
    return ", ".join(f"{k} ({v})" for k, v in served.most_common())


def model_trace() -> list[str]:
    """Drain the ledger into phase-trace lines (empty when no model was called)."""
    served, events, dropped = LEDGER.drain()
    lines = [f"llm: answered by {served_line(served)}"] if served else []
    lines += events
    if dropped:
        lines.append(f"llm: {dropped} further retry/fallback event(s) not listed")
    return lines


#: In-place retries for a transient 400 (the SDK already retried 429/5xx/timeouts itself, and does
#: NOT retry a 400 at all), with exponential backoff from this base.
TRANSIENT_400_RETRIES = 2
TRANSIENT_BACKOFF_S = 2.0
#: Circuit breaker, shared by EVERY fallback chain in the process (the async pydantic-ai path —
#: analyst, specialists, synthesis, understand — and the sync judge). An alias that just failed over
#: has already failed at least twice in a row (empty or transient 400 → in-place retries;
#: 429/5xx → the SDK's own retries), so the breaker opens on that failover: every following call goes
#: straight to the fallback instead of re-paying the dead alias's retries first (measured on a live
#: eval: ~1.5-3.5 min per judge call while a thinking model returned nothing). After the window the
#: alias is tried first again (half-open); a success closes it, a failure re-opens it.
DEGRADED_FOR_S = 600.0
_DEGRADED: dict[str, float] = {}
_BREAKER_LOCK = threading.Lock()


def _brief(exc: BaseException | None) -> str:
    if exc is None:
        return ""
    status = next((s for e in _walk(exc) if (s := _status_of(e)) is not None), None)
    head = str(exc).replace("\n", " ")[:160]
    return f"{type(exc).__name__} {status or ''}: {head}".strip()


def live_chain(primary: str, fallbacks: Sequence[str]) -> tuple[list[str], list[str]]:
    """``(full, chain)``: the de-duplicated alias chain, and the part of it whose breaker is closed
    (or the full chain when every breaker is open — something must be tried)."""
    full = [primary, *(a for a in fallbacks if a and a != primary)]
    now = time.monotonic()
    with _BREAKER_LOCK:
        chain = [a for a in full if _DEGRADED.get(a, 0.0) <= now]
    return full, chain or full


def trip(alias: str) -> None:
    """Open ``alias``'s breaker for :data:`DEGRADED_FOR_S` (logged once per opening)."""
    now = time.monotonic()
    with _BREAKER_LOCK:
        already = _DEGRADED.get(alias, 0.0) > now
        _DEGRADED[alias] = now + DEGRADED_FOR_S
    if not already:
        LEDGER.event(f"llm: circuit open — skipping {alias} for {DEGRADED_FOR_S:.0f}s")


def close(alias: str) -> None:
    """``alias`` answered: close its breaker (logged once, only if it had been opened)."""
    with _BREAKER_LOCK:
        was_open = _DEGRADED.pop(alias, None) is not None
    if was_open:
        LEDGER.event(f"llm: circuit closed — {alias} answers again")


async def call_with_fallback[T](
    primary: str,
    fallbacks: Sequence[str],
    call: Callable[[str], Awaitable[T]],
    *,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    """Run ``call(alias)`` on ``primary``, riding out TRANSIENT provider failures.

    A transient 400 is retried in place (bounded backoff); a transient failure that persists (or a
    5xx/429 the SDK already retried) moves on to the next fallback alias and opens the failed
    alias's breaker. A PERMANENT error (schema, tool, auth, context length — anything not transient)
    is raised at once: the same request would fail the same way on every attempt. Every
    retry/fallback lands in :data:`LEDGER`.
    """
    full, chain = live_chain(primary, fallbacks)
    last: BaseException | None = None
    for i, alias in enumerate(chain):
        for attempt in range(TRANSIENT_400_RETRIES + 1):
            try:
                out = await call(alias)
            except Exception as exc:
                if not is_transient_provider_error(exc):
                    raise
                last = exc
                if attempt < TRANSIENT_400_RETRIES and isinstance(exc, EmptyModelOutput):
                    # Same budget and backoff as a transient 400: on blind runs gateway models
                    # returned empty replies in synthesis, and one retry was too little to ride out.
                    LEDGER.event(
                        f"llm: {alias} returned no content — retry {attempt + 1}/"
                        f"{TRANSIENT_400_RETRIES}"
                    )
                    await sleep(TRANSIENT_BACKOFF_S * 2**attempt)
                    continue
                if attempt < TRANSIENT_400_RETRIES and _is_transient_400(exc):
                    LEDGER.event(
                        f"llm: {alias} transient error — retry {attempt + 1}/"
                        f"{TRANSIENT_400_RETRIES} ({_brief(exc)})"
                    )
                    await sleep(TRANSIENT_BACKOFF_S * 2**attempt)
                    continue
                break
            close(alias)
            LEDGER.served(alias, getattr(out, "model_name", None))
            return out
        if i + 1 < len(chain):
            LEDGER.event(
                f"llm: {alias} unavailable — falling back to {chain[i + 1]} ({_brief(last)})"
            )
        if len(full) > 1:
            trip(alias)
    assert last is not None
    if len(full) > 1:
        LEDGER.event(f"llm: {primary} and all fallbacks failed ({_brief(last)})")
    raise last
