"""The runner — a deliberately DUMB claim loop that supervises one child process per job.

Archivematica's "dumb MCPClient" rule (job-orchestration-design.md §2): all analysis code runs in
the child (``autopsy run-job <id>``); the runner only claims, heartbeats, enforces the timeout,
and reconciles the exit. A crashed/hung/OOM'd analysis kills its child, never the claim loop.
Scaling = more runner replicas; the store's SKIP LOCKED claim keeps them from colliding.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from typing import Any

from autopsy.config import Settings
from autopsy.jobs.store import JobStore

log = logging.getLogger("autopsy.runner")

#: Set when the runner itself is asked to stop (docker stop, a deploy, systemd). The supervise
#: loop watches it and asks its child for the SAME graceful partial the timeout path asks for —
#: without this, a deploy killed an in-flight analysis outright: the runner died on the default
#: SIGTERM action (no finally, no handler), the child was force-killed with the container, and a
#: job that had been reading an artwork for an hour left NOTHING behind. autopsy jobs are long,
#: and the stack redeploys on every image pin, so this was a routine way to lose work.
_STOPPING = threading.Event()


def _install_stop_handlers() -> None:
    """Turn SIGTERM/SIGINT into a cooperative stop instead of instant death."""

    def _stop(signum: int, _frame: object) -> None:
        if not _STOPPING.is_set():
            log.warning(
                "runner: %s — finishing the current job as a partial", signal.Signals(signum).name
            )
        _STOPPING.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):  # not the main thread / unsupported
            signal.signal(sig, _stop)


#: Grace between SIGTERM and SIGKILL on timeout — long enough for the child to flush a final
#: progress event, short enough that a wedged child can't stall the lane.
_KILL_GRACE_S = 15

#: On timeout, ask the child to STOP COOPERATIVELY (store cancel flag) and give it this long to
#: compose a graceful done-partial (the analyst checks the flag between turns; composing runs the
#: understand narration + writes the artifacts). A wedged child that ignores it is hard-killed after.
#: Default fallback — the effective value comes from ``settings.jobstore.graceful_stop_s``.
_GRACEFUL_STOP_S = 120


#: Consecutive failed heartbeat stamps before every further failure is logged as an error (the
#: stale horizon is stale_after_s/heartbeat_s beats; the first failures are retried, not fatal).
_HEARTBEAT_FAIL_LOUD = 3


def _runner_id() -> str:
    # Unique per PROCESS START: a container restart reuses hostname and pid 1, and the stale sweep
    # trusts a claiming runner that still stamps ``runners`` — a restarted runner under the same id
    # would vouch for the jobs its dead predecessor claimed.
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def _beat(store: JobStore, job_id: str, owner: str | None, attempt: int | None) -> bool | None:
    """One fencing check with one quick retry. True = still ours, False = the claim was superseded,
    None = the store did not answer (logged, never silent). With a claim identity the runner only
    READS the row: the child is the heartbeat's one writer (two writers on one row every period
    queued behind each other's commit). Without one (an unfenced claim) it stamps as before."""
    for retry in (False, True):
        try:
            if owner:
                return store.holds_claim(job_id, owner=owner, attempt=attempt)
            return store.heartbeat(job_id, owner=owner, attempt=attempt)
        except Exception as exc:
            log.warning(
                "job %s: heartbeat failed%s (%s: %s)",
                job_id,
                " again" if retry else " — retrying",
                type(exc).__name__,
                exc,
            )
            if not retry:
                time.sleep(1)
    return None


def _drain_stderr(proc: subprocess.Popen[bytes], tail: deque[str]) -> threading.Thread:
    """Mirror the child's stderr to ours (container logs) while keeping a tail for diagnostics."""

    def drain() -> None:
        assert proc.stderr is not None
        for raw in proc.stderr:
            line = raw.decode(errors="replace").rstrip()
            tail.append(line)
            print(line, file=sys.stderr)

    t = threading.Thread(target=drain, daemon=True)
    t.start()
    return t


def _child_argv(job_id: str) -> list[str]:
    return [sys.executable, "-m", "autopsy.cli", "run-job", job_id]


def _kill_child(proc: subprocess.Popen[bytes]) -> None:
    """TERM the child's whole process group, escalate to KILL after the grace, reap it."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=_KILL_GRACE_S)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def supervise(
    store: JobStore,
    settings: Settings,
    claimed: dict[str, Any],
    *,
    child_argv: Callable[[str], list[str]] = _child_argv,
) -> None:
    """Run one claimed job to a terminal state: spawn child, heartbeat, timeout, reconcile.

    ``child_argv`` is injectable for supervision tests only; production always runs our CLI.
    """
    job_id = str(claimed["job_id"])
    timeout_s = int(claimed["timeout_s"])
    heartbeat_s = settings.jobstore.heartbeat_s
    graceful_stop_s = getattr(settings.jobstore, "graceful_stop_s", _GRACEFUL_STOP_S)
    log.info(
        "job %s: attempt %s/%s, timeout %ss",
        job_id,
        claimed["attempt"],
        claimed["max_attempts"],
        timeout_s,
    )

    # Forward the runner's effective log level to the child so a debug run's analysis child logs at
    # the same level (the child re-derives its level from AUTOPSY_LOG_LEVEL). setdefault keeps an
    # explicit env override intact; the child otherwise inherits the full parent environment.
    child_env = dict(os.environ)
    child_env.setdefault(
        "AUTOPSY_LOG_LEVEL",
        logging.getLevelName(logging.getLogger().getEffectiveLevel()),
    )
    # Tell the child WHICH claim it inherits so its own atomic re-claim (the double-execution
    # guard, store.claim_specific) is an idempotent refresh of the claim we just took — not a
    # refusal of a foreign-owned job. Absent this env (a standalone ``run-job``), the child derives
    # its own owner id and claims the queued/orphaned row itself.
    owner = claimed.get("claimed_by")
    attempt = int(claimed["attempt"]) if owner else None
    if owner:
        child_env["AUTOPSY_CLAIM_OWNER"] = str(owner)
        # Also forward the ATTEMPT: the child gates its store transitions on the full claim identity
        # (owner + attempt), so a prior orphaned attempt under the same runner id can't overwrite the
        # row this attempt now owns.
        child_env["AUTOPSY_CLAIM_ATTEMPT"] = str(claimed["attempt"])
    if timeout_s > 0:
        # The wall-clock instant the runner stops this job: the child reserves time for its last
        # phases (synthesis) instead of being cut mid-way through a long earlier one.
        child_env["AUTOPSY_JOB_DEADLINE"] = f"{time.time() + timeout_s:.0f}"
    proc = subprocess.Popen(  # our own CLI, no shell, fixed argv
        child_argv(job_id),
        stderr=subprocess.PIPE,
        start_new_session=True,  # its own process group: timeout kill reaps tool subprocesses too
        env=child_env,
    )
    tail: deque[str] = deque(maxlen=40)
    drainer = _drain_stderr(proc, tail)
    started = time.monotonic()
    timed_out = False
    superseded = False
    beat_failures = 0
    stop_deadline: float | None = None  # set once we've asked the child to stop cooperatively

    try:
        while True:
            try:
                proc.wait(timeout=heartbeat_s)
                break
            except subprocess.TimeoutExpired:
                # A transient store blip must not unwind supervision (missed beats are tolerated
                # up to stale_after_s), but it is LOGGED: a silent failure here once let a live
                # job go stale and run three times. The heartbeat is fenced on the claim identity:
                # a claim that is no longer ours (swept, re-claimed, resubmitted) stops the child.
                beat = _beat(store, job_id, owner, attempt)
                if beat is None:
                    beat_failures += 1
                    if beat_failures >= _HEARTBEAT_FAIL_LOUD:
                        log.error(
                            "job %s: %d heartbeats in a row did not land (stale after %ss)",
                            job_id,
                            beat_failures,
                            settings.jobstore.stale_after_s,
                        )
                else:
                    beat_failures = 0
                if beat is False:
                    superseded = True
                    log.error(
                        "job %s: attempt %s no longer holds the claim (superseded) — stopping child",
                        job_id,
                        claimed["attempt"],
                    )
                    _kill_child(proc)
                    break
                now = time.monotonic()
                # timeout_s <= 0 → NEVER auto-kill (marc's "never kill; stalling is free"): the job
                # runs/stalls until it finishes or the researcher cancels (store cancel flag, handled
                # inside the child). Only a positive ceiling arms the cooperative-stop→kill path.
                if _STOPPING.is_set() and stop_deadline is None:
                    # Same machinery as the timeout below, different trigger: the runner is going
                    # away, so ask the child to compose what it has rather than dying with it.
                    log.warning(
                        "job %s: runner stopping — requesting cooperative stop (compose partial)",
                        job_id,
                    )
                    with contextlib.suppress(Exception):
                        store.request_cancel(job_id, owner=owner, attempt=attempt)
                    stop_deadline = now + graceful_stop_s
                elif timeout_s > 0 and stop_deadline is None and now - started > timeout_s:
                    # Timeout: ask the child to STOP COOPERATIVELY first — it composes a graceful
                    # done-partial via the same store cancel flag the web uses (the analyst checks it
                    # between turns), instead of a SIGKILL that loses the whole run. Only a child that
                    # ignores the request (wedged in a syscall) is hard-killed + failed below.
                    log.warning(
                        "job %s: timeout after %ss — requesting cooperative stop (compose partial)",
                        job_id,
                        timeout_s,
                    )
                    with contextlib.suppress(Exception):
                        store.request_cancel(job_id, owner=owner, attempt=attempt)
                    stop_deadline = now + graceful_stop_s
                elif stop_deadline is not None and now > stop_deadline:
                    timed_out = True
                    log.warning(
                        "job %s: no partial within %ss of the stop request — terminating child",
                        job_id,
                        graceful_stop_s,
                    )
                    _kill_child(proc)
                    break
    finally:
        if proc.poll() is None:  # supervision unwinding for ANY reason -> never leak the child
            log.error("job %s: supervision aborted — killing child %s", job_id, proc.pid)
            _kill_child(proc)
    drainer.join(timeout=5)
    if superseded:  # the row belongs to a later attempt: nothing of ours to reconcile
        return

    # Reconcile. The child owns its terminal transition (done / done-partial / a Python failure
    # reported as failed) — the runner only covers the ways a child can die WITHOUT reporting.
    # Store calls are RETRIED (CX7 P2): a Postgres blip right after child exit must not crash the
    # lane and strand a finished job until the stale sweep re-runs it. If the store stays down
    # past the retries, the stale sweep IS the (at-least-once) recovery — log and move on.
    def reconcile() -> None:
        row = store.get_job(job_id)
        status = row["status"] if row else "unknown"
        if timed_out:
            # Guarded: if the child finished legitimately inside the kill-grace window, its
            # terminal state stands — a timeout verdict must never overwrite a just-written done.
            if store.fail_if_active(
                job_id,
                f"timeout: exceeded {timeout_s}s (attempt {claimed['attempt']})",
                owner=owner,
                attempt=attempt,
            ):
                log.warning("job %s: failed (timeout)", job_id)
            else:
                log.info("job %s: finished during kill grace — child result stands", job_id)
        elif status in ("claimed", "running"):  # hard death: signal/OOM — child never reported
            err = (
                f"child died (exit {proc.returncode}) without reporting; stderr tail:\n"
                + "\n".join(tail)
            )
            outcome = store.requeue_crashed(job_id, err, owner=owner, attempt=attempt)
            log.warning("job %s: child died (exit %s) -> %s", job_id, proc.returncode, outcome)
        else:
            log.info("job %s: %s", job_id, status)

    for delay in (0, 2, 5, 10, 20):
        if delay:
            time.sleep(delay)
        try:
            reconcile()
            break
        except Exception as exc:
            log.warning("job %s: reconciliation blocked by store error (%s)", job_id, exc)
    else:
        log.error("job %s: reconciliation abandoned — stale sweep will recover it", job_id)


def _default_store_factory(settings: Settings) -> Callable[[], Any]:
    return lambda: JobStore(settings.jobstore.database_url)


def run_stale_sweeper(
    settings: Settings,
    stop: threading.Event,
    *,
    store_factory: Callable[[], Any] | None = None,
    runner_id: str | None = None,
) -> None:
    """Requeue heartbeat-stale jobs forever, on a lane of its own. Returns when ``stop`` is set.

    This CANNOT live in the claim loop: that loop is blocked inside ``supervise`` for as long as a
    job runs, so the one component able to recover an orphaned job only ran while nothing was
    running. A job whose runner died — container replaced mid-job, OOM, host reboot — then stayed
    ``running`` with a dead heartbeat until a lane happened to free up. Observed on the bench:
    a job orphaned by a container recreate sat untouched for an hour while the next job occupied
    the only lane; ``stale_after_s`` is 90 seconds.

    Its own store connection: psycopg connections are not shared across threads. It also stamps
    ``runner_id``'s liveness every heartbeat period — on this independent thread and connection, so
    the other runners' sweeps can tell a live runner with a stalled job heartbeat from a dead one.
    """
    factory = store_factory if store_factory is not None else _default_store_factory(settings)
    store = factory()
    # The pool is created lazily (open, never the DDL — schema work is the startup's job). Without
    # this the sweep raises "the pool is not open yet" on every tick.
    if hasattr(store, "open"):
        with contextlib.suppress(Exception):
            store.open()
    last_seen = 0.0
    try:
        while not stop.wait(settings.jobstore.poll_interval_s):
            if runner_id and time.monotonic() - last_seen >= settings.jobstore.heartbeat_s:
                try:
                    store.runner_seen(runner_id)
                    last_seen = time.monotonic()
                except Exception as exc:
                    log.warning("runner liveness stamp failed (%s)", exc)
            try:
                for jid in store.requeue_stale(
                    stale_after_s=settings.jobstore.stale_after_s,
                    staging_stale_after_s=settings.jobstore.staging_stale_after_s,
                ):
                    log.warning("requeued stale job %s (dead runner)", jid)
            except Exception as exc:  # a store blip must not end the sweep for the process lifetime
                log.warning("stale sweep failed (%s) — retrying next tick", exc)
    finally:
        with contextlib.suppress(Exception):
            store.close()


def run_runner(settings: Settings, *, once: bool = False) -> int:
    """The claim loop. ``once`` claims at most one job then returns (tests/manual drains)."""
    store = JobStore(settings.jobstore.database_url)
    # Postgres down at process start (cold deploy, DB restart) must not crash-flap the lane
    # (CX7 P1) — wait for the store like the loop below waits through outages.
    delay = 1.0
    while True:
        try:
            store.ensure_schema()
            break
        except Exception as exc:
            log.warning("store not ready (%s) — retrying in %.0fs", exc, delay)
            if once:
                store.close()  # an unclosed pool's __del__ joins threads at interpreter shutdown
                return 1
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    _install_stop_handlers()
    rid = _runner_id()
    log.info(
        "runner %s up (poll %.1fs, stale after %ss)",
        rid,
        settings.jobstore.poll_interval_s,
        settings.jobstore.stale_after_s,
    )
    backoff = settings.jobstore.poll_interval_s
    # The stale sweep runs on its own thread so an orphaned job is recovered WHILE this lane is busy
    # supervising another one. ``once`` (tests/manual drains) keeps the sweep inline for determinism.
    stop_sweeper = threading.Event()
    sweeper: threading.Thread | None = None
    if not once:
        sweeper = threading.Thread(
            target=run_stale_sweeper,
            args=(settings, stop_sweeper),
            kwargs={"runner_id": rid},
            name="stale-sweeper",
            daemon=True,
        )
        sweeper.start()
    try:
        while not _STOPPING.is_set():
            # A store outage (Postgres restart, network blip) must not kill the lane — the
            # container would flap and any supervised child with it. Back off and retry.
            try:
                if once:
                    for jid in store.requeue_stale(
                        stale_after_s=settings.jobstore.stale_after_s,
                        staging_stale_after_s=settings.jobstore.staging_stale_after_s,
                    ):
                        log.warning("requeued stale job %s (dead runner)", jid)
                claimed = store.claim(rid)
            except Exception as exc:
                log.warning("store unavailable (%s) — retrying in %.0fs", exc, backoff)
                time.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                if once:
                    return 1
                continue
            backoff = settings.jobstore.poll_interval_s
            if claimed is not None:
                try:
                    supervise(store, settings, claimed)
                except Exception:  # a supervision bug must cost ONE job, never the lane
                    log.exception(
                        "job %s: supervision failed — stale sweep will recover it",
                        claimed["job_id"],
                    )
            elif once:
                return 0
            else:
                time.sleep(settings.jobstore.poll_interval_s)
            if once and claimed is not None:
                return 0
        log.info("runner %s stopped (asked to shut down)", rid)
        return 0
    except KeyboardInterrupt:
        log.info("runner %s stopping", rid)
        return 0
    finally:
        stop_sweeper.set()
        if sweeper is not None:
            sweeper.join(timeout=5)
        store.close()
