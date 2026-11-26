"""Runner supervision + end-to-end subprocess-per-job.

Two layers (job-orchestration-design.md §4):
- ``supervise`` unit tests with a FAKE store and injected child argv — timeout kill and
  hard-death reconciliation without a database.
- An end-to-end run (submit → ``run_runner(once=True)`` → child executes the real pipeline →
  done + events + artifacts) — needs Postgres, skip-if-absent like ``test_job_store.py``.
"""

from __future__ import annotations

import os
import sys
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest

from autopsy.config import Settings
from autopsy.domain.model import Job, JobStatus, SourceInfo
from autopsy.jobs.runner import run_runner, supervise

pytestmark = pytest.mark.integration


class FakeStore:
    """Records supervision calls; get_job returns a fixed status."""

    def __init__(self, status_after_child: str = "running", *, ours: bool = True) -> None:
        self.status_after_child = status_after_child
        self.ours = ours
        self.heartbeats = 0
        self.finished: list[tuple[str, str | None]] = []
        self.requeued: list[str] = []
        self.cancelled: list[str] = []

    def heartbeat(self, job_id: str, *, owner=None, attempt=None) -> bool:
        self.heartbeats += 1
        return self.ours

    def holds_claim(self, job_id: str, *, owner=None, attempt=None) -> bool:
        self.heartbeats += 1
        return self.ours

    def request_cancel(self, job_id: str, *, owner=None, attempt=None) -> None:
        self.cancelled.append(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        return {"job_id": job_id, "status": self.status_after_child}

    def finish(self, job_id: str, status: str, *, result=None, error=None) -> None:
        self.finished.append((status, error))
        self.status_after_child = status

    def fail_if_active(self, job_id: str, error: str, *, owner=None, attempt=None) -> bool:
        if self.status_after_child in ("done", "done-partial", "failed"):
            return False  # the child's terminal state stands
        self.finished.append(("failed", error))
        self.status_after_child = "failed"
        return True

    def requeue_crashed(self, job_id: str, error: str, *, owner=None, attempt=None) -> str:
        self.requeued.append(error)
        return "queued"


def _claimed(job_id: str = "j1", timeout_s: int = 300) -> dict[str, Any]:
    return {"job_id": job_id, "timeout_s": timeout_s, "attempt": 1, "max_attempts": 3}


def _settings(heartbeat_s: int = 1, graceful_stop_s: int = 120) -> Settings:
    s = Settings()
    s.jobstore.heartbeat_s = heartbeat_s
    s.jobstore.graceful_stop_s = graceful_stop_s
    return s


def test_supervise_timeout_kills_child_and_fails_job() -> None:
    store = FakeStore()
    t0 = time.monotonic()
    supervise(
        store,  # type: ignore[arg-type] — structural fake
        # Short cooperative-stop grace so a child that ignores the cancel is hard-killed promptly.
        _settings(heartbeat_s=1, graceful_stop_s=2),
        _claimed(timeout_s=2),
        child_argv=lambda _jid: [sys.executable, "-c", "import time; time.sleep(300)"],
    )
    assert time.monotonic() - t0 < 60, "timeout enforcement took too long"
    assert store.finished and store.finished[0][0] == "failed"
    assert "timeout" in (store.finished[0][1] or "")
    assert store.heartbeats >= 1


def test_supervise_hard_death_requeues_with_stderr_tail() -> None:
    store = FakeStore(status_after_child="running")  # child never reported -> hard death path
    supervise(
        store,  # type: ignore[arg-type]
        _settings(heartbeat_s=1),
        _claimed(),
        child_argv=lambda _jid: [
            sys.executable,
            "-c",
            "import sys, os; print('boom diagnostics', file=sys.stderr); os._exit(137)",
        ],
    )
    assert store.requeued, "hard death did not requeue"
    assert "exit 137" in store.requeued[0] and "boom diagnostics" in store.requeued[0]
    assert not store.finished


def test_supervise_timeout_yields_to_child_finish_in_grace_window() -> None:
    """CX5 (own finding): a child that reaches done during the kill grace keeps its result —
    the timeout verdict must not overwrite a legitimate terminal state."""
    store = FakeStore(status_after_child="done")  # child finished before/while being killed
    supervise(
        store,  # type: ignore[arg-type]
        _settings(heartbeat_s=1),
        _claimed(timeout_s=2),
        child_argv=lambda _jid: [sys.executable, "-c", "import time; time.sleep(300)"],
    )
    assert store.finished == []  # no failed-overwrite; done stands
    assert store.status_after_child == "done"


def test_supervise_stops_a_superseded_child_and_never_requeues() -> None:
    """Fleet triple-run: a live job was swept as dead and re-claimed; the original runner kept its
    child running for two more hours, then requeued the job the new attempt was running. A fenced
    heartbeat that says "not your claim any more" now stops the child at once, and the runner
    reconciles nothing."""
    store = FakeStore(status_after_child="running", ours=False)
    t0 = time.monotonic()
    supervise(
        store,  # type: ignore[arg-type]
        _settings(heartbeat_s=1),
        {**_claimed(timeout_s=0), "claimed_by": "runner-a"},
        child_argv=lambda _jid: [sys.executable, "-c", "import time; time.sleep(300)"],
    )
    assert time.monotonic() - t0 < 30, "the superseded child was not stopped"
    assert store.requeued == [] and store.finished == [] and store.cancelled == []


def test_supervise_trusts_child_terminal_state() -> None:
    store = FakeStore(status_after_child="done")  # child reported done itself
    supervise(
        store,  # type: ignore[arg-type]
        _settings(heartbeat_s=1),
        _claimed(),
        child_argv=lambda _jid: [sys.executable, "-c", "pass"],
    )
    assert not store.finished and not store.requeued


# --- end-to-end: the real chain against Postgres + a real (tiny) bundle -----

pytest.importorskip("psycopg")
from autopsy.jobs import JobStore  # noqa: E402


@pytest.fixture()
def e2e_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Local storage rooted in tmp + the env the CHILD process inherits."""
    monkeypatch.setenv("AUTOPSY_STORAGE__BACKEND", "local")
    monkeypatch.setenv("AUTOPSY_STORAGE__ROOT", str(tmp_path))
    monkeypatch.setenv("AUTOPSY_LLM__API_KEY", "sk-nokey")  # StubReasoner in the child
    settings = Settings()
    try:
        store = JobStore(settings.jobstore.database_url)
        store.ensure_schema()
        store.close()
    except Exception as exc:  # skip, unless a Postgres was promised via the env (CI)
        if os.environ.get("AUTOPSY_JOBSTORE__DATABASE_URL"):
            raise
        pytest.skip(f"no Postgres reachable: {exc}")
    return settings


def test_end_to_end_job_execution(e2e_env: Settings, tmp_path: Path) -> None:
    settings = e2e_env
    job_id = f"e2e-{uuid.uuid4().hex[:8]}"
    ws = tmp_path / "jobs" / job_id
    ws.mkdir(parents=True)
    with zipfile.ZipFile(ws / "tiny.zip", "w") as zf:
        zf.writestr("index.html", "<html><body>net.art</body></html>")
        zf.writestr("run.bat", "start index.html\n")

    store = JobStore(settings.jobstore.database_url)
    store.ensure_schema()
    try:
        store.submit(
            Job(
                job_id=job_id,
                source=SourceInfo(key="local", filename="tiny.zip"),
                workspace=str(ws),
                status=JobStatus.QUEUED,
            ),
            timeout_s=600,
        )
        # Drain any leftovers from parallel tests first, then OUR job, one claim at a time.
        deadline = time.monotonic() + 300
        while store.get_job(job_id)["status"] not in ("done", "done-partial", "failed"):
            assert time.monotonic() < deadline, "e2e job did not finish in time"
            assert run_runner(settings, once=True) == 0

        row = store.get_job(job_id)
        # done-partial is the honest LLM-free terminal state (budget/gate exhaustion, not failure).
        assert row["status"] in ("done", "done-partial"), (
            f"unexpected terminal state: {row['status']} / {row['error']}"
        )
        assert row["result"]["entry_point"], "no entry point in the result summary"

        events = store.events(job_id)
        assert events, "child produced no progress events"
        assert any(e["phase"] == "static-1" for e in events)

        analysis = ws / "analysis"
        assert (analysis / "manifest.json").exists() or list(analysis.glob("**/*.json")), (
            "no artifacts written"
        )
    finally:
        store.close()


# ---------------------------------------------------------------------------
# The stale sweep runs on its own lane. Without that, the one component able to recover an
# orphaned job only ran while no job was running — so a job orphaned by a dead runner (container
# replaced mid-job, OOM, reboot) stayed 'running' with a dead heartbeat until a lane freed up.
# ---------------------------------------------------------------------------


class SweepStore:
    """Counts sweeps; can raise a few times to prove a store blip doesn't end the sweep."""

    def __init__(self, fail_times: int = 0) -> None:
        self.sweeps = 0
        self.fail_times = fail_times
        self.closed = False
        self.schema_ensured = False
        self.seen: list[str] = []

    def open(self) -> None:
        # The real store creates its pool lazily here; the sweeper must call it or every tick
        # fails with "the pool is not open yet". (open, never ensure_schema: no DDL on a hot path)
        self.schema_ensured = True

    def runner_seen(self, runner_id: str) -> None:
        self.seen.append(runner_id)

    def requeue_stale(self, *, stale_after_s: int, staging_stale_after_s: int) -> list[str]:
        self.sweeps += 1
        if self.sweeps <= self.fail_times:
            raise RuntimeError("store blip")
        return [f"job-orphan-{self.sweeps}"]

    def close(self) -> None:
        self.closed = True


def _sweep_settings() -> Settings:
    s = Settings()
    s.jobstore.poll_interval_s = 0.01
    s.jobstore.stale_after_s = 90
    return s


def test_stale_sweeper_keeps_requeueing_until_stopped() -> None:
    import threading

    from autopsy.jobs.runner import run_stale_sweeper

    store = SweepStore()
    stop = threading.Event()
    t = threading.Thread(
        target=run_stale_sweeper,
        args=(_sweep_settings(), stop),
        kwargs={"store_factory": lambda: store, "runner_id": "runner-x"},
        daemon=True,
    )
    t.start()
    deadline = time.monotonic() + 5
    while store.sweeps < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    stop.set()
    t.join(timeout=5)
    assert store.sweeps >= 3, "the sweep must keep running, not fire once"
    assert store.schema_ensured, "the sweep must open its own pool before using it"
    assert store.closed, "its own connection must be closed on stop"
    assert store.seen and set(store.seen) == {"runner-x"}, (
        "the sweeper stamps its runner's liveness"
    )


def test_stale_sweeper_survives_store_errors() -> None:
    """A Postgres blip must not silently end the sweep for the rest of the process lifetime."""
    import threading

    from autopsy.jobs.runner import run_stale_sweeper

    store = SweepStore(fail_times=2)
    stop = threading.Event()
    t = threading.Thread(
        target=run_stale_sweeper,
        args=(_sweep_settings(), stop),
        kwargs={"store_factory": lambda: store},
        daemon=True,
    )
    t.start()
    deadline = time.monotonic() + 5
    while store.sweeps < 4 and time.monotonic() < deadline:
        time.sleep(0.01)
    stop.set()
    t.join(timeout=5)
    assert store.sweeps >= 4, "the sweep must resume after the failures"


def test_supervise_asks_for_a_partial_when_the_runner_is_told_to_stop() -> None:
    """A deploy used to throw away an in-flight analysis: the runner died on SIGTERM's default
    action (no handler, so no finally either), the child went down with the container, and a job
    that had been reading an artwork for an hour left nothing behind. A stop now takes the SAME
    path the timeout takes — ask the child to compose what it has."""
    from autopsy.jobs import runner as runner_mod

    store = FakeStore()
    runner_mod._STOPPING.set()
    try:
        supervise(
            store,  # type: ignore[arg-type] — structural fake
            _settings(heartbeat_s=1, graceful_stop_s=2),
            _claimed(timeout_s=0),  # no timeout at all: the stop is the only trigger
            child_argv=lambda _jid: [sys.executable, "-c", "import time; time.sleep(300)"],
        )
    finally:
        runner_mod._STOPPING.clear()

    assert store.cancelled, "the child was never asked to compose a partial"


def test_supervise_leaves_a_job_alone_while_the_runner_is_running() -> None:
    """The control: without a stop request and without a timeout, nothing is cancelled."""
    from autopsy.jobs import runner as runner_mod

    assert not runner_mod._STOPPING.is_set()
    store = FakeStore()
    supervise(
        store,  # type: ignore[arg-type] — structural fake
        _settings(heartbeat_s=1),
        _claimed(timeout_s=0),
        child_argv=lambda _jid: [sys.executable, "-c", "pass"],
    )
    assert not store.cancelled
