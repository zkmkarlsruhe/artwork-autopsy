"""Runner supervision + end-to-end subprocess-per-job.

Two layers (job-orchestration-design.md §4):
- ``supervise`` unit tests with a FAKE store and injected child argv — timeout kill and
  hard-death reconciliation without a database.
- An end-to-end run (submit → ``run_runner(once=True)`` → child executes the real pipeline →
  done + events + artifacts) — needs Postgres, skip-if-absent like ``test_job_store.py``.
"""

from __future__ import annotations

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

    def __init__(self, status_after_child: str = "running") -> None:
        self.status_after_child = status_after_child
        self.heartbeats = 0
        self.finished: list[tuple[str, str | None]] = []
        self.requeued: list[str] = []

    def heartbeat(self, job_id: str) -> None:
        self.heartbeats += 1

    def get_job(self, job_id: str) -> dict[str, Any]:
        return {"job_id": job_id, "status": self.status_after_child}

    def finish(self, job_id: str, status: str, *, result=None, error=None) -> None:
        self.finished.append((status, error))
        self.status_after_child = status

    def fail_if_active(self, job_id: str, error: str) -> bool:
        if self.status_after_child in ("done", "done-partial", "failed"):
            return False  # the child's terminal state stands
        self.finished.append(("failed", error))
        self.status_after_child = "failed"
        return True

    def requeue_crashed(self, job_id: str, error: str) -> str:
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
    except Exception as exc:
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
