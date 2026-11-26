"""The eval phase grades characterisations in parallel (bench, 2026-10-06: 19 contracts ~55 min).

Fake gateway clients, no network. The pool must overlap the grades, keep the sequential output
and order, honour a cooperative stop between contracts, and share the circuit breaker."""

from __future__ import annotations

import json
import random
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from autopsy.ai import judge as judge_mod
from autopsy.ai import reflexion, throttle
from autopsy.config import Settings
from autopsy.domain.model import Confidence, Finding, Layer, Workspace, WorkspaceRoot
from autopsy.domain.orchestration.context import _CANCEL_PROBE

_SOUND = {"verdict": "sound", "escalate": "none", "reason": "backed"}
_WRONG = {"verdict": "wrong", "escalate": "re-read", "divergences": ["x"], "reason": "no"}
_FIX = {k: "fixed " + k for k in reflexion._RECHAR_SCHEMA}


def _kb(tags: range | list[int]) -> SimpleNamespace:
    """One recorded contract per tag; an odd tag is graded wrong first (one re-read round, three
    calls), an even one sound (one call)."""
    return SimpleNamespace(
        findings=[
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint {i}",
                detail={"url": f"src/c{i:02d}.pl", "purpose": "fetch"},
                evidence="analyst",
                source_tool="investigate/test",
                confidence=Confidence.MEDIUM,
            )
            for i in tags
        ]
    )


_EVEN = range(0, 20, 2)


def _ws(tmp_path: Any) -> Workspace:
    src = tmp_path / "src"
    src.mkdir()
    for i in range(20):
        (src / f"c{i:02d}.pl").write_text(f"print 'TAG{i:02d}';")
    return Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])


class _Client:
    """Answers per contract (identified by its source text), optionally sleeping; counts overlap."""

    def __init__(self, sleep: float | Any = 0.0, on_call: Any = None) -> None:
        self._sleep = sleep
        self._on_call = on_call
        self._lock = threading.Lock()
        self.in_flight = self.peak = 0
        self.calls: list[tuple[str, str]] = []  # (model, contract tag)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw: Any) -> Any:
        prompt = kw["messages"][1]["content"]
        tag = prompt.split("TAG", 1)[1][:2]
        with self._lock:
            self.calls.append((kw["model"], tag))
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
        try:
            if self._on_call is not None:
                self._on_call(kw["model"], tag)
            time.sleep(self._sleep() if callable(self._sleep) else self._sleep)
            if "RE-CHARACTERISING" in kw["messages"][0]["content"]:
                reply = _FIX
            else:  # odd contracts: wrong first, sound once corrected
                reply = _WRONG if int(tag) % 2 and "fixed purpose" not in prompt else _SOUND
            msg = SimpleNamespace(content=json.dumps(reply))
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)])
        finally:
            with self._lock:
                self.in_flight -= 1


def _settings(workers: int) -> Settings:
    s = Settings()
    s.llm.eval_workers = workers
    return s


@pytest.fixture(autouse=True)
def _fresh_brake(monkeypatch: pytest.MonkeyPatch) -> None:
    _brake(monkeypatch, 5)
    monkeypatch.setattr(throttle, "_DEGRADED", {})


def _brake(monkeypatch: pytest.MonkeyPatch, allowance: int) -> None:
    limiter = throttle.SyncAdaptiveLimiter(allowance=allowance)
    monkeypatch.setattr(judge_mod, "SYNC_LIMITER", limiter)
    monkeypatch.setattr(reflexion, "SYNC_LIMITER", limiter)


def test_grades_overlap_and_the_brake_still_bounds_them(tmp_path: Any, monkeypatch: Any) -> None:
    ws, kb = _ws(tmp_path), _kb(_EVEN)
    t0 = time.monotonic()
    client = _Client(sleep=0.2)
    out = reflexion.eval_recorded_contracts(kb, ws, _settings(5), client=client)
    elapsed = time.monotonic() - t0
    assert len(out) == 10
    assert client.peak == 5
    assert elapsed < 1.4, f"10 x 0.2 s took {elapsed:.2f}s — sequential is 2.0 s, 2 batches 0.4 s"
    # more workers than the brake allows: the pool shrinks to the brake (nobody queues behind it)
    _brake(monkeypatch, 3)
    capped = _Client(sleep=0.05)
    reflexion.eval_recorded_contracts(kb, ws, _settings(8), client=capped)
    assert capped.peak == 3


def test_parallel_output_is_the_sequential_output_in_contract_order(tmp_path: Any) -> None:
    ws = _ws(tmp_path)
    rnd = random.Random(7)
    seq = reflexion.eval_recorded_contracts(_kb(range(9)), ws, _settings(1), client=_Client())
    par = reflexion.eval_recorded_contracts(
        _kb(range(9)), ws, _settings(4), client=_Client(sleep=lambda: rnd.uniform(0, 0.05))
    )
    assert [f.model_dump() for f in par] == [f.model_dump() for f in seq]
    assert [f.target_path for f in par] == [f"src/c{i:02d}.pl" for i in range(9)]
    assert sum(bool(f.detail["corrected"]) for f in par) == 4  # the odd ones went through re-read


def test_cancel_keeps_finished_grades_and_starts_no_new_ones(tmp_path: Any) -> None:
    ws, kb = _ws(tmp_path), _kb(_EVEN)
    stop = threading.Event()
    started: list[str] = []

    def on_call(_model: str, tag: str) -> None:
        started.append(tag)
        if len(started) == 3:
            stop.set()  # the researcher cancels while the third grade is in flight

    token = _CANCEL_PROBE.set(stop.is_set)
    try:
        client = _Client(sleep=0.1, on_call=on_call)
        out = reflexion.eval_recorded_contracts(kb, ws, _settings(2), client=client)
    finally:
        _CANCEL_PROBE.reset(token)
    assert 3 <= len(out) <= 4  # the third and at most one sibling were in flight; both finish
    assert len(client.calls) == len(out)  # nothing started after the stop
    # every started grade is kept, in contract order
    assert [f.target_path for f in out] == [f"src/c{t}.pl" for t in sorted(started)]


def test_a_breaker_trip_in_one_worker_makes_the_others_skip_the_dead_alias(
    tmp_path: Any,
) -> None:
    ws, kb = _ws(tmp_path), _kb(range(10))
    s = _settings(4)
    s.llm.alias_finalize = "dead/primary"
    s.llm.alias_finalize_fallbacks = "live/fallback"

    class _Down(Exception):
        status_code = 503

    def on_call(model: str, _tag: str) -> None:
        if model == "dead/primary":
            raise _Down("upstream down")

    client = _Client(sleep=0.1, on_call=on_call)
    out = reflexion.eval_recorded_contracts(kb, ws, s, client=client)
    assert [f.detail["verdict"] for f in out] == ["sound"] * 10
    dead = [tag for m, tag in client.calls if m == "dead/primary"]
    # only the first wave (4 workers x 3 attempts) ever paid the dead alias; every later grade
    # went straight to the fallback because the shared breaker was open
    assert len(set(dead)) <= 4 and len(dead) <= 4 * judge_mod._MAX_ATTEMPTS
    assert {tag for m, tag in client.calls if m == "live/fallback"} == {
        f"{i:02d}" for i in range(10)
    }
