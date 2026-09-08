"""Adapter tests for the Postgres ``JobStore`` (``autopsy.jobs.store``).

SKIPS unless a reachable Postgres is configured, e.g.::

    AUTOPSY_JOBSTORE__DATABASE_URL=postgresql://autopsy:autopsy@localhost:5433/autopsy

Local throwaway instance::

    docker run -d --name autopsy-pg-test -p 5433:5432 \
      -e POSTGRES_USER=autopsy -e POSTGRES_PASSWORD=autopsy -e POSTGRES_DB=autopsy \
      postgres:17-alpine

Without it every test here is skipped — never failed for lack of infrastructure (the repo's
skip-if-absent infra pattern, same as ``test_s3.py``). Gated behind the ``integration`` marker.
"""

from __future__ import annotations

import threading
import uuid

import pytest

from autopsy.config import Settings
from autopsy.domain.model import Job, JobStatus, SourceInfo
from autopsy.domain.ports import Progress

pytestmark = pytest.mark.integration

pytest.importorskip("psycopg")

from autopsy.jobs import ActiveJobError, JobStore, PgProgress  # noqa: E402


@pytest.fixture(scope="module")
def store() -> JobStore:
    settings = Settings().jobstore  # nested env (AUTOPSY_JOBSTORE__*) lives on the root Settings
    js = JobStore(settings.database_url, pool_size=6)
    try:
        js.ensure_schema()
    except Exception as exc:  # no postgres — skip, never fail
        pytest.skip(f"no Postgres reachable at {settings.database_url}: {exc}")
    yield js
    js.close()


def _job(job_id: str | None = None) -> Job:
    return Job(
        job_id=job_id or f"test-{uuid.uuid4().hex[:10]}",
        source=SourceInfo(key="local", filename="bundle.zip"),
        workspace="/tmp/nowhere",
        status=JobStatus.QUEUED,
    )


def test_submit_claim_roundtrip(store: JobStore) -> None:
    job = _job()
    store.submit(job, timeout_s=120)

    row = store.get_job(job.job_id)
    assert row is not None and row["status"] == "queued"

    claimed = None
    while True:  # drain until OUR job comes up (parallel tests share the queue)
        c = store.claim("test-runner-1")
        if c is None:
            break
        if c["job_id"] == job.job_id:
            claimed = c
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    assert claimed is not None
    assert claimed["attempt"] == 1
    assert store.get_job(job.job_id)["status"] == "claimed"

    # Round-trip the payload back into the domain model.
    loaded = store.get_payload(job.job_id)
    assert loaded is not None and loaded.job_id == job.job_id

    store.mark_running(job.job_id)
    store.finish(job.job_id, "done", result={"verdict": "test"})
    row = store.get_job(job.job_id)
    assert row["status"] == "done" and row["result"] == {"verdict": "test"}


def test_active_resubmit_is_rejected_terminal_resubmit_resets(store: JobStore) -> None:
    job = _job()
    store.submit(job, timeout_s=60)
    with pytest.raises(ActiveJobError):
        store.submit(job, timeout_s=60)  # queued -> active -> reject

    # Walk it to terminal, then resubmission RESETS the row (re-run supersedes).
    while (c := store.claim("test-runner-2")) is not None:
        store.finish(c["job_id"], "failed", error="drained by test")
    store.submit(job, timeout_s=60)
    row = store.get_job(job.job_id)
    assert row["status"] == "queued" and row["attempt"] == 0 and row["error"] is None
    while (c := store.claim("test-runner-2")) is not None:
        store.finish(c["job_id"], "failed", error="drained by test")


def test_concurrent_claims_never_share_a_job(store: JobStore) -> None:
    ids = {_job().job_id for _ in range(8)}
    for jid in ids:
        store.submit(_job(jid), timeout_s=60)

    claimed: list[str] = []
    lock = threading.Lock()

    def worker(n: int) -> None:
        while True:
            c = store.claim(f"racer-{n}")
            if c is None:
                return
            with lock:
                claimed.append(c["job_id"])

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    ours = [j for j in claimed if j in ids]
    assert sorted(ours) == sorted(set(ours)), "a job was claimed twice"
    assert set(ours) == ids
    for jid in claimed:
        store.finish(jid, "failed", error="drained by test")


def test_stale_heartbeat_requeues_then_fails(store: JobStore) -> None:
    job = _job()
    store.submit(job, timeout_s=60, max_attempts=2)
    while (c := store.claim("dying-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")

    # A live heartbeat protects the claim (stale_after in the future of the stamp).
    assert store.requeue_stale(stale_after_s=3600) == []

    # Backdate the heartbeat => the runner is dead => requeue (attempt 1 < max 2).
    with store._pool.connection() as conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at = now() - interval '1 hour' WHERE job_id = %s",
            (job.job_id,),
        )
    assert job.job_id in store.requeue_stale(stale_after_s=90)
    assert store.get_job(job.job_id)["status"] == "queued"

    # Claim again (attempt 2 == max) and die again => failed for good, diagnosis in error.
    while (c := store.claim("dying-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    with store._pool.connection() as conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at = now() - interval '1 hour' WHERE job_id = %s",
            (job.job_id,),
        )
    store.requeue_stale(stale_after_s=90)
    row = store.get_job(job.job_id)
    assert row["status"] == "failed" and "stale" in row["error"]


def test_claim_specific_two_racers_exactly_one_wins(store: JobStore) -> None:
    """Double-execution guard (a): two workers racing to claim ONE specific job by id — exactly one
    wins (the conditional-UPDATE compare-and-set, not SKIP-LOCKED-picks-any)."""
    job = _job()
    store.submit(job, timeout_s=60)

    wins: list[str] = []
    lock = threading.Lock()
    gate = threading.Barrier(2)

    def racer(name: str) -> None:
        gate.wait()  # release both at once to actually contend on the row
        if store.claim_specific(job.job_id, name, stale_after_s=90):
            with lock:
                wins.append(name)

    threads = [threading.Thread(target=racer, args=(f"racer-{i}",)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1, f"a job was claimed by {len(wins)} workers"
    assert store.get_job(job.job_id)["claimed_by"] == wins[0]
    store.finish(job.job_id, "failed", error="drained by test")


def test_claim_specific_refuses_live_owner_but_refresh_is_idempotent(store: JobStore) -> None:
    """Guard (b): a job held by a live worker (fresh heartbeat) refuses a DIFFERENT owner's claim,
    but the SAME owner's re-claim is an idempotent refresh (the runner-spawned child) — and does
    not burn a second attempt. Terminal jobs refuse everyone."""
    job = _job()
    store.submit(job, timeout_s=60)

    assert store.claim_specific(job.job_id, "owner-A", stale_after_s=90) is True
    assert store.get_job(job.job_id)["status"] == "claimed"
    assert store.get_job(job.job_id)["attempt"] == 1  # the grab burned one attempt

    # A different worker cannot steal a freshly-heartbeated claim (the bug this guards).
    assert store.claim_specific(job.job_id, "owner-B", stale_after_s=90) is False
    assert store.get_job(job.job_id)["claimed_by"] == "owner-A"

    # The owner's own re-claim IS allowed (idempotent refresh) and does not burn another attempt.
    assert store.claim_specific(job.job_id, "owner-A", stale_after_s=90) is True
    assert store.get_job(job.job_id)["attempt"] == 1

    # Terminal → nobody may claim, not even the prior owner.
    store.finish(job.job_id, "done")
    assert store.claim_specific(job.job_id, "owner-A", stale_after_s=90) is False
    assert store.claim_specific(job.job_id, "owner-C", stale_after_s=90) is False


def test_claim_specific_reclaims_stale_orphan(store: JobStore) -> None:
    """Guard (c): a job whose owner went heartbeat-stale (dead worker) is an ORPHAN — a fresh worker
    may reclaim it (same liveness rule as ``requeue_stale``), burning a new attempt."""
    job = _job()
    store.submit(job, timeout_s=60)
    assert store.claim_specific(job.job_id, "dead-worker", stale_after_s=90) is True

    # A live heartbeat protects the claim from being reclaimed.
    assert store.claim_specific(job.job_id, "poacher", stale_after_s=90) is False

    # Backdate the heartbeat => the owner is dead => the orphan is reclaimable.
    with store._pool.connection() as conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at = now() - interval '1 hour' WHERE job_id = %s",
            (job.job_id,),
        )
    assert store.claim_specific(job.job_id, "fresh-worker", stale_after_s=90) is True
    row = store.get_job(job.job_id)
    assert row["claimed_by"] == "fresh-worker"
    assert row["attempt"] == 2  # the orphan reclaim is a genuinely new attempt
    store.finish(job.job_id, "failed", error="drained by test")


def test_run_job_refuses_a_live_owned_job_without_executing(
    store: JobStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Guard (d): ``autopsy run-job <id>`` on a job a LIVE worker already owns exits non-zero and
    never executes (never marks it running, never touches the owner) — the end-to-end double-run
    refusal, store-level (no LLM)."""
    from autopsy.cli import _run_job

    monkeypatch.delenv("AUTOPSY_CLAIM_OWNER", raising=False)  # force the standalone path
    job = _job()
    store.submit(job, timeout_s=60)
    # A live fleet worker owns it (fresh heartbeat) — the exact double-run setup.
    assert store.claim_specific(job.job_id, "fleet-worker", stale_after_s=90) is True

    assert _run_job(job.job_id) == 3  # refused, non-zero, before any execution

    row = store.get_job(job.job_id)
    assert row["status"] == "claimed" and row["claimed_by"] == "fleet-worker"
    store.finish(job.job_id, "failed", error="drained by test")


def test_resubmit_clears_previous_events_and_fail_if_active(store: JobStore) -> None:
    """CX5: a superseding rerun starts a CLEAN event history; fail_if_active never downgrades a
    terminal state (the runner-timeout vs child-finish race guard)."""
    job = _job()
    store.submit(job, timeout_s=60)
    while (c := store.claim("cx5-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    store.emit_event(job.job_id, "static-1", "old run event")
    store.finish(job.job_id, "done", result={"verdict": "old"})

    # fail_if_active on a terminal row is a no-op — done stands.
    assert store.fail_if_active(job.job_id, "timeout") is False
    assert store.get_job(job.job_id)["status"] == "done"

    # Resubmit (supersedes) — the old event tail is gone.
    store.submit(job, timeout_s=60)
    assert store.events(job.job_id) == []
    # fail_if_active applies to a queued row (the API's staging-failure path).
    assert store.fail_if_active(job.job_id, "staging failed") is True
    assert store.get_job(job.job_id)["status"] == "failed"


def test_staging_state_blocks_claim_until_released(store: JobStore) -> None:
    """CX6 (own): a drive job parked in ``staging`` is duplicate-blocking but NOT claimable —
    the claim-before-staged race guard; ``release_staged`` opens it; a stale staging row fails."""
    job = _job()
    store.submit(job, timeout_s=60, claimable=False)
    assert store.get_job(job.job_id)["status"] == "staging"
    with pytest.raises(ActiveJobError):
        store.submit(job, timeout_s=60)  # staging blocks duplicates

    # Not claimable while staging: drain everything claimable — ours must not surface.
    while (c := store.claim("staging-runner")) is not None:
        assert c["job_id"] != job.job_id, "claimed a job that was still staging"
        store.finish(c["job_id"], "failed", error="drained by test")

    assert store.release_staged(job.job_id) is True
    while (c := store.claim("staging-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    assert c is not None and c["job_id"] == job.job_id
    store.finish(job.job_id, "done")

    # Stale-staging recovery: a minutes-old staging row (API died mid-staging) fails loudly.
    job2 = _job()
    store.submit(job2, timeout_s=60, claimable=False)
    with store._pool.connection() as conn:
        conn.execute(
            "UPDATE jobs SET submitted_at = now() - interval '1 hour' WHERE job_id = %s",
            (job2.job_id,),
        )
    # The 90s heartbeat horizon must NOT touch staging rows (CX7 P1: long copies are
    # legitimate) — only the dedicated staging horizon expires them.
    store.requeue_stale(stale_after_s=90, staging_stale_after_s=7200)
    assert store.get_job(job2.job_id)["status"] == "staging"
    store.requeue_stale(stale_after_s=90, staging_stale_after_s=90)
    row2 = store.get_job(job2.job_id)
    assert row2["status"] == "failed" and "staging" in row2["error"]
    # release on a non-staging row reports failure (the API must not 202 it).
    assert store.release_staged(job2.job_id) is False


def test_preflight_pause_resume_is_non_terminal_and_unclaimable(store: JobStore) -> None:
    """STEP 1.5 PAUSE: ``mark_awaiting`` rests the job at ``awaiting-confirmation`` — not terminal,
    not claimable — until ``resume`` (the researcher's YES) requeues it for a runner to re-claim."""
    job = _job()
    store.submit(job, timeout_s=60)
    claimed = store.claim("pf-runner")
    while claimed is not None and claimed["job_id"] != job.job_id:
        store.finish(claimed["job_id"], "failed", error="drained by test")
        claimed = store.claim("pf-runner")
    assert claimed is not None and claimed["job_id"] == job.job_id
    store.mark_running(job.job_id)

    store.mark_awaiting(
        job.job_id, result={"status": "awaiting-confirmation", "preflight": {"x": 1}}
    )
    row = store.get_job(job.job_id)
    assert row["status"] == "awaiting-confirmation"
    assert row["finished_at"] is None  # NOT terminal
    assert row["result"]["preflight"] == {"x": 1}

    # Paused → not claimable: drain everything claimable, ours must not surface.
    while (c := store.claim("pf-runner")) is not None:
        assert c["job_id"] != job.job_id, "claimed a job that was still awaiting confirmation"
        store.finish(c["job_id"], "failed", error="drained by test")
    # The stale sweep must never touch a paused job (it has no heartbeat by design).
    store.requeue_stale(stale_after_s=0, staging_stale_after_s=0)
    assert store.get_job(job.job_id)["status"] == "awaiting-confirmation"

    # Confirm → requeue → re-claimable.
    assert store.resume(job.job_id) is True
    assert store.get_job(job.job_id)["status"] == "queued"
    assert store.resume(job.job_id) is False  # idempotent: not paused anymore
    while (c := store.claim("pf-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    assert c is not None and c["job_id"] == job.job_id
    store.finish(job.job_id, "done")


def test_cancel_flag_set_polled_and_terminates_paused_job(store: JobStore) -> None:
    """Cooperative cancel: ``request_cancel`` sets a flag a running child polls via
    ``is_cancel_requested``; a paused job the API then ends terminally with ``fail_if_active``."""
    job = _job()
    store.submit(job, timeout_s=60)
    assert store.is_cancel_requested(job.job_id) is False
    assert store.request_cancel(job.job_id) is True
    assert store.is_cancel_requested(job.job_id) is True

    # Declining a preflight pause: request_cancel works on awaiting-confirmation, then fail_if_active
    # moves it terminal (the guard now covers the paused state).
    job2 = _job()
    store.submit(job2, timeout_s=60)
    store.mark_awaiting(job2.job_id)
    assert store.request_cancel(job2.job_id) is True
    assert store.fail_if_active(job2.job_id, "preflight declined") is True
    assert store.get_job(job2.job_id)["status"] == "failed"
    # A terminal job is no longer cancelable.
    assert store.request_cancel(job2.job_id) is False


def test_events_tail_returns_newest(store: JobStore) -> None:
    """CX6 (own): the live view needs the NEWEST events — head-anchored reads showed a chatty
    job's oldest lines forever."""
    job = _job()
    store.submit(job, timeout_s=60)
    for i in range(10):
        store.emit_event(job.job_id, "static-1", f"tick {i}")
    tail = store.events_tail(job.job_id, limit=3)
    assert [e["message"] for e in tail] == ["tick 7", "tick 8", "tick 9"]
    while (c := store.claim("tail-runner")) is not None:
        store.finish(c["job_id"], "failed", error="drained by test")


def test_events_append_tail_and_heartbeat(store: JobStore) -> None:
    job = _job()
    store.submit(job, timeout_s=60)
    while (c := store.claim("event-runner")) is not None:
        if c["job_id"] == job.job_id:
            break
        store.finish(c["job_id"], "failed", error="drained by test")
    hb_before = store.get_job(job.job_id)["heartbeat_at"]

    progress = PgProgress(store, job.job_id)
    assert isinstance(progress, Progress)  # runtime-checkable port conformance
    progress.emit("static-1", "member scan 100/300", done=100, total=300)
    progress.emit("think", "think: 2 probe(s) planned")

    tail = store.events(job.job_id)
    assert [e["phase"] for e in tail] == ["static-1", "think"]
    assert tail[0]["members_done"] == 100 and tail[0]["members_total"] == 300
    # Incremental polling: after_id skips what the UI already has.
    assert store.events(job.job_id, after_id=tail[0]["id"]) == [tail[1]]
    # A chatty child proves liveness: emits stamped the heartbeat forward.
    assert store.get_job(job.job_id)["heartbeat_at"] > hb_before

    store.finish(job.job_id, "done")


def test_progress_adapter_swallows_store_failure(store: JobStore) -> None:
    broken = PgProgress(store, "job-that-does-not-exist")  # FK violation inside
    broken.emit("static-1", "must not raise")  # the port contract: telemetry never raises


def test_chat_channel_roundtrip(store: JobStore) -> None:
    """The researcher <-> analyst chat: the analyst posts a question, the researcher answers it and
    also volunteers guidance; the child drains each channel exactly once, the web reads the log."""
    job = _job()
    store.submit(job, timeout_s=120)
    jid = job.job_id

    # analyst asks; researcher hasn't answered → no answer yet
    qid = store.post_message(jid, "analyst", "question", "which launcher is the artwork?")
    assert qid > 0
    assert store.answer_for(jid, qid) is None

    # researcher volunteers guidance (unsolicited) + answers the question
    store.post_message(jid, "researcher", "guidance", "ignore the installer .exe")
    store.post_message(jid, "researcher", "answer", "index.html is the work", ref_id=qid)

    # guidance drains ONCE (delivered, then gone — a child restart must not re-surface it)
    assert store.drain_guidance(jid) == ["ignore the installer .exe"]
    assert store.drain_guidance(jid) == []

    # the answer resolves that question ONCE
    assert store.answer_for(jid, qid) == "index.html is the work"
    assert store.answer_for(jid, qid) is None

    # the web sees the whole log (both senders, all three kinds), oldest-first
    log = store.messages(jid)
    assert [(m["sender"], m["kind"]) for m in log] == [
        ("analyst", "question"),
        ("researcher", "guidance"),
        ("researcher", "answer"),
    ]


def test_resubmit_wipes_stale_chat(store: JobStore) -> None:
    """A terminal job resubmitted on the same job_id starts a CLEAN chat — stale UNCONSUMED
    guidance must not bleed into the rerun's analyst, and old Q&A must not render in its panel."""
    job = _job()
    store.submit(job, timeout_s=120)
    jid = job.job_id
    store.post_message(jid, "analyst", "question", "old question")
    store.post_message(jid, "researcher", "guidance", "stale guidance from run 1")
    store.finish(jid, "done")

    # resubmit the SAME job_id (terminal → reset) — the chat log must be gone
    store.submit(job, timeout_s=120)
    assert store.messages(jid) == []
    assert store.drain_guidance(jid) == []  # the rerun's analyst sees no stale guidance


def test_chat_answer_is_question_scoped(store: JobStore) -> None:
    """An answer only resolves the question it points at (ref_id) — a general guidance note never
    gets mistaken for a reply, and two questions don't cross their answers."""
    job = _job()
    store.submit(job, timeout_s=120)
    jid = job.job_id
    q1 = store.post_message(jid, "analyst", "question", "q1?")
    q2 = store.post_message(jid, "analyst", "question", "q2?")
    store.post_message(jid, "researcher", "answer", "answer-to-2", ref_id=q2)
    assert store.answer_for(jid, q1) is None  # q1 still open
    assert store.answer_for(jid, q2) == "answer-to-2"


def test_child_transition_gated_on_claim_identity(store: JobStore) -> None:
    """Double-execution guard (child side): an ORPHANED child whose job was requeued and re-claimed
    by another worker must not overwrite the live claim's row. ``mark_running``/``finish`` gate on
    the caller's claim identity (``claimed_by`` + ``attempt``), so the stale owner's writes no-op."""
    job = _job()
    store.submit(job, timeout_s=60)

    # owner-A takes the queued job (attempt 1), then goes silent → its heartbeat goes stale.
    assert store.claim_specific(job.job_id, "owner-A", stale_after_s=90) is True
    row = store.get_job(job.job_id)
    assert row["claimed_by"] == "owner-A" and row["attempt"] == 1
    with store._pool.connection() as conn:
        conn.execute(
            "UPDATE jobs SET heartbeat_at = now() - interval '1 hour' WHERE job_id = %s",
            (job.job_id,),
        )
    # owner-B reclaims the orphan (attempt 2) — it now owns the row.
    assert store.claim_specific(job.job_id, "owner-B", stale_after_s=90) is True
    assert store.get_job(job.job_id)["attempt"] == 2

    # The orphaned owner-A (attempt 1) tries to drive the row: every write must no-op.
    store.mark_running(job.job_id, owner="owner-A", attempt=1)
    row = store.get_job(job.job_id)
    assert row["status"] == "claimed" and row["claimed_by"] == "owner-B", (
        "stale owner resurrected a row a live worker owns"
    )
    store.finish(job.job_id, "done", result={"who": "A"}, owner="owner-A", attempt=1)
    row = store.get_job(job.job_id)
    assert row["status"] == "claimed" and row["result"] is None, (
        "stale owner overwrote the live claim's terminal verdict"
    )
    store.mark_awaiting(job.job_id, result={"who": "A"}, owner="owner-A", attempt=1)
    assert store.get_job(job.job_id)["status"] == "claimed"

    # The rightful owner-B (attempt 2) drives the row normally.
    store.mark_running(job.job_id, owner="owner-B", attempt=2)
    assert store.get_job(job.job_id)["status"] == "running"
    store.finish(job.job_id, "done", result={"who": "B"}, owner="owner-B", attempt=2)
    row = store.get_job(job.job_id)
    assert row["status"] == "done" and row["result"] == {"who": "B"}


def test_resubmit_and_resume_clear_cancel_flag(store: JobStore) -> None:
    """A canceled job must not self-cancel on rerun: ``submit`` (terminal reset) and ``resume``
    (confirm) both clear the sticky ``cancel_requested`` flag."""
    job = _job()
    store.submit(job, timeout_s=60)
    assert store.request_cancel(job.job_id) is True
    assert store.is_cancel_requested(job.job_id) is True

    # Walk the (canceled) job to terminal, then resubmit — the flag must be cleared.
    while (c := store.claim("cancel-runner")) is not None:
        store.finish(c["job_id"], "failed", error="drained by test")
    assert store.get_job(job.job_id)["status"] == "failed"
    store.submit(job, timeout_s=60)
    assert store.is_cancel_requested(job.job_id) is False, (
        "resubmit must clear the stale cancel flag"
    )

    # resume (confirm after a preflight pause) also clears a cancel set while paused.
    claimed = store.claim("cancel-runner")
    while claimed is not None and claimed["job_id"] != job.job_id:
        store.finish(claimed["job_id"], "failed", error="drained by test")
        claimed = store.claim("cancel-runner")
    assert claimed is not None and claimed["job_id"] == job.job_id
    store.mark_running(job.job_id)
    store.mark_awaiting(job.job_id)
    assert store.request_cancel(job.job_id) is True
    assert store.resume(job.job_id) is True
    assert store.is_cancel_requested(job.job_id) is False, "resume must clear the cancel flag"

    while (c := store.claim("cancel-runner")) is not None:
        store.finish(c["job_id"], "failed", error="drained by test")
