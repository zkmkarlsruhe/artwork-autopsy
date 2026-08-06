"""Postgres job store — the state machine, claiming, liveness, and progress events.

Design (job-orchestration-design.md): one ``jobs`` row per job (``job_id == artwork_id`` for
drive jobs — re-run supersedes), an append-only ``job_events`` table for live progress, and
heartbeat-based liveness. Claiming uses ``FOR UPDATE SKIP LOCKED`` so two runners can never take
the same job; requeue happens ONLY when a claim's heartbeat goes stale (a dead runner), never on
wall-clock idleness — a healthy multi-hour analysis is never stolen (the taskiq XAUTOCLAIM
failure this replaces).

The implementation is deliberately SYNC (psycopg + a small pool): the runner is a plain process,
and the async API hops through ``asyncio.to_thread`` — one implementation, no async/sync twin
surfaces. Every statement is short; nothing here holds a transaction across analysis work.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

from psycopg.rows import dict_row
from psycopg.types.json import Json
from psycopg_pool import ConnectionPool

from autopsy.domain.model import Job

#: Terminal states — a resubmit of one of these resets the row (re-run supersedes).
_TERMINAL = ("done", "done-partial", "failed")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
  job_id       text PRIMARY KEY,
  payload      jsonb NOT NULL,
  status       text  NOT NULL DEFAULT 'queued',
  priority     int   NOT NULL DEFAULT 100,
  attempt      int   NOT NULL DEFAULT 0,
  max_attempts int   NOT NULL DEFAULT 3,
  timeout_s    int   NOT NULL,
  submitted_at timestamptz NOT NULL DEFAULT now(),
  claimed_by   text,
  claimed_at   timestamptz,
  heartbeat_at timestamptz,
  finished_at  timestamptz,
  error        text,
  result       jsonb
);
CREATE INDEX IF NOT EXISTS jobs_claim_idx ON jobs (status, priority, submitted_at);

-- Cooperative cancel: the API sets this; the running child polls it (between analyst turns) and
-- composes a graceful PARTIAL. Also declines a preflight PAUSE (awaiting-confirmation). Additive
-- migration for existing deployments (the table pre-dates the column).
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS cancel_requested boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS job_events (
  id            bigserial PRIMARY KEY,
  job_id        text NOT NULL REFERENCES jobs (job_id) ON DELETE CASCADE,
  ts            timestamptz NOT NULL DEFAULT now(),
  phase         text NOT NULL,
  message       text NOT NULL,
  members_done  int,
  members_total int
);
CREATE INDEX IF NOT EXISTS job_events_job_idx ON job_events (job_id, id);

-- Researcher <-> analyst chat (human-in-the-loop): the RUNNING analyst posts questions and the
-- researcher posts unsolicited guidance or answers. Same store-backed transport as cancel/confirm
-- (no new service, no socket): the child drains the researcher's unconsumed rows BETWEEN turns
-- (guidance) or polls for a specific answer (question), and the web polls the whole log to render
-- the chat panel. ``consumed`` guards against a child restart re-delivering an already-seen row.
CREATE TABLE IF NOT EXISTS job_messages (
  id        bigserial PRIMARY KEY,
  job_id    text NOT NULL REFERENCES jobs (job_id) ON DELETE CASCADE,
  ts        timestamptz NOT NULL DEFAULT now(),
  sender    text NOT NULL,   -- 'analyst' | 'researcher'
  kind      text NOT NULL,   -- 'question' | 'guidance' | 'answer'
  body      text NOT NULL,
  ref_id    bigint,          -- an 'answer' points at the 'question' row it answers
  consumed  boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS job_messages_job_idx ON job_messages (job_id, id);
"""


class ActiveJobError(RuntimeError):
    """Resubmission of a job that is currently queued/claimed/running (API maps this to 409)."""


class JobStore:
    """All job-state reads/writes go through here — the single Postgres surface."""

    def __init__(self, database_url: str, *, pool_size: int = 4) -> None:
        # open=False: connecting is explicit (``ensure_schema``) so constructing the store in
        # tests/CLI paths without a database stays free.
        self._pool = ConnectionPool(
            database_url, min_size=1, max_size=pool_size, open=False, name="autopsy-jobs"
        )

    # -- lifecycle ----------------------------------------------------------

    def ensure_schema(self) -> None:
        """Open the pool and apply the idempotent DDL (every process startup path calls this)."""
        self._pool.open()
        with self._pool.connection() as conn:
            conn.execute(_SCHEMA)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._pool.close()

    # -- submission (API side) ---------------------------------------------

    def submit(
        self,
        job: Job,
        *,
        timeout_s: int,
        priority: int = 100,
        max_attempts: int = 3,
        claimable: bool = True,
    ) -> str:
        """Insert the job; a TERMINAL duplicate is reset (re-run supersedes).

        ``claimable=False`` inserts as ``staging`` — visible and duplicate-blocking, but no
        runner can claim it until :meth:`release_staged` flips it to ``queued``. The drive path
        needs this: staging the bundle happens AFTER the row is accepted (CX5 P1), and a runner
        must not claim a job whose bundle is still being staged.

        Raises :class:`ActiveJobError` when the job exists and is not terminal —
        double-submitting an in-flight artwork must not silently fork a second run.
        """
        status = "queued" if claimable else "staging"
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO jobs (job_id, payload, status, timeout_s, priority, max_attempts)
                VALUES (%(job_id)s, %(payload)s, %(status)s, %(timeout_s)s, %(priority)s,
                        %(max_attempts)s)
                ON CONFLICT (job_id) DO UPDATE SET
                  payload = EXCLUDED.payload,
                  status = EXCLUDED.status,
                  priority = EXCLUDED.priority,
                  attempt = 0,
                  max_attempts = EXCLUDED.max_attempts,
                  timeout_s = EXCLUDED.timeout_s,
                  submitted_at = now(),
                  claimed_by = NULL, claimed_at = NULL, heartbeat_at = NULL,
                  finished_at = NULL, error = NULL, result = NULL,
                  cancel_requested = false
                WHERE jobs.status = ANY(%(terminal)s)
                RETURNING job_id
                """,
                {
                    "job_id": job.job_id,
                    "payload": Json(job.model_dump(mode="json")),
                    "status": status,
                    "timeout_s": timeout_s,
                    "priority": priority,
                    "max_attempts": max_attempts,
                    "terminal": list(_TERMINAL),
                },
            ).fetchone()
            if row is None:  # conflict hit a non-terminal row -> the WHERE suppressed the update
                raise ActiveJobError(f"job {job.job_id!r} is already queued or running")
            # Superseding a terminal run starts a CLEAN history — the old run's phase log must
            # not prepend the new run's live view (codex CX5 P2), and its chat must not bleed in:
            # stale UNCONSUMED guidance would otherwise be drained by the rerun's analyst, and old
            # Q&A would render in the new run's panel. Same transaction as the reset.
            conn.execute("DELETE FROM job_events WHERE job_id = %s", (job.job_id,))
            conn.execute("DELETE FROM job_messages WHERE job_id = %s", (job.job_id,))
            return job.job_id

    def release_staged(self, job_id: str) -> bool:
        """Staging finished — make the job claimable (``staging`` -> ``queued``).

        Returns whether the release applied: ``False`` means the row is no longer ``staging``
        (e.g. the stale sweep expired it mid-copy) and the caller must NOT report success.
        """
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET status = 'queued'
                WHERE job_id = %s AND status = 'staging' RETURNING job_id
                """,
                (job_id,),
            ).fetchone()
            return row is not None

    # -- claiming + liveness (runner side) ---------------------------------

    def claim(self, runner_id: str) -> dict[str, Any] | None:
        """Atomically claim the next queued job (SKIP LOCKED — one claimer, ever). None = empty."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute(
                """
                UPDATE jobs SET
                  status = 'claimed', claimed_by = %(runner)s,
                  claimed_at = now(), heartbeat_at = now(), attempt = attempt + 1
                WHERE job_id = (
                  SELECT job_id FROM jobs WHERE status = 'queued'
                  ORDER BY priority, submitted_at
                  FOR UPDATE SKIP LOCKED LIMIT 1
                )
                RETURNING job_id, payload, attempt, max_attempts, timeout_s, claimed_by
                """,
                {"runner": runner_id},
            ).fetchone()

    def claim_specific(self, job_id: str, owner: str, *, stale_after_s: int) -> bool:
        """Atomically claim ONE specific job for ``owner`` — the double-execution guard.

        The runner's :meth:`claim` picks *whatever* queued job is next; this claims a job BY ID, so
        a standalone ``autopsy run-job <id>`` (the dev/debug path) OWNS the row before executing and
        the fleet's SKIP-LOCKED loop then skips it. Without this the child just read the payload and
        ran while an idle fleet runner claimed the same queued row in parallel — two workers, one
        job, conflicting results.

        A single conditional UPDATE is the compare-and-set: Postgres locks the row and re-evaluates
        the predicate against the committed version, so two racers on one job can never both win.
        The claim is GRANTED when the job is:

        - ``queued`` — nobody owns it yet (the standalone case), OR
        - already ours (``claimed_by = owner``) — an idempotent refresh, so the runner-spawned child
          re-affirming the runner's claim (it inherits the owner id via ``AUTOPSY_CLAIM_OWNER``) is a
          no-op, not a refusal of the job the runner just claimed for it, OR
        - ``claimed``/``running`` but ORPHANED — heartbeat older than ``stale_after_s`` means the
          owning worker is dead (the same liveness rule :meth:`requeue_stale` uses).

        It is REFUSED when the job is ``claimed``/``running`` with a FRESH heartbeat under a DIFFERENT
        owner (a live worker holds it — the bug this guards), already terminal, still ``staging``, or
        paused at ``awaiting-confirmation``. Only a genuinely NEW grab (queued or reclaimed orphan)
        burns an attempt; a self-refresh leaves the counter alone.

        Returns whether the claim was won.
        """
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET
                  status = 'claimed', claimed_by = %(owner)s,
                  claimed_at = now(), heartbeat_at = now(),
                  attempt = CASE WHEN status = 'queued' OR claimed_by IS DISTINCT FROM %(owner)s
                                 THEN attempt + 1 ELSE attempt END
                WHERE job_id = %(job_id)s AND (
                  status = 'queued'
                  OR (status IN ('claimed','running') AND claimed_by = %(owner)s)
                  OR (status IN ('claimed','running')
                      AND heartbeat_at < now() - make_interval(secs => %(stale)s))
                )
                RETURNING job_id
                """,
                {"job_id": job_id, "owner": owner, "stale": stale_after_s},
            ).fetchone()
            return row is not None

    def heartbeat(self, job_id: str) -> None:
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE jobs SET heartbeat_at = now() WHERE job_id = %s AND status IN ('claimed','running')",
                (job_id,),
            )

    @staticmethod
    def _claim_guard(
        owner: str | None, attempt: int | None
    ) -> tuple[str, dict[str, Any]]:
        """Build the ``AND claimed_by = … AND attempt = …`` predicate for a child-side transition.

        A child owns its row via a CLAIM IDENTITY (``claimed_by`` + ``attempt``, both set atomically
        by :meth:`claim`/:meth:`claim_specific`). Gating every child-side write on it means an
        ORPHANED child whose job was requeued and re-claimed by another worker — or by the same
        runner on a later attempt — cannot overwrite the live claim's row (the double-execution bug).
        Both parts are optional so in-process/test callers that don't thread a claim through keep the
        unconditional by-id behaviour.
        """
        guard = ""
        params: dict[str, Any] = {}
        if owner is not None:
            guard += " AND claimed_by = %(owner)s"
            params["owner"] = owner
        if attempt is not None:
            guard += " AND attempt = %(attempt)s"
            params["attempt"] = attempt
        return guard, params

    def mark_running(
        self, job_id: str, *, owner: str | None = None, attempt: int | None = None
    ) -> None:
        """The child process announces it is alive and analyzing (claimed -> running).

        Gated on the caller's claim identity (see :meth:`_claim_guard`) so a stale orphan can't
        resurrect a row a live worker now owns.
        """
        guard, params = self._claim_guard(owner, attempt)
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE jobs SET status = 'running', heartbeat_at = now() "
                "WHERE job_id = %(job_id)s" + guard,
                {"job_id": job_id, **params},
            )

    def finish(
        self,
        job_id: str,
        status: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        owner: str | None = None,
        attempt: int | None = None,
    ) -> None:
        """Terminal transition (done / done-partial / failed) with the result SUMMARY (not artifacts).

        Gated on the caller's claim identity (see :meth:`_claim_guard`) so an orphaned child cannot
        overwrite the terminal verdict of a worker that superseded it.
        """
        if status not in _TERMINAL:
            raise ValueError(f"not a terminal status: {status!r}")
        guard, params = self._claim_guard(owner, attempt)
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE jobs SET status = %(status)s, result = %(result)s, error = %(error)s, "
                "finished_at = now() WHERE job_id = %(job_id)s" + guard,
                {
                    "status": status,
                    "result": Json(result) if result is not None else None,
                    "error": error,
                    "job_id": job_id,
                    **params,
                },
            )

    def mark_awaiting(
        self,
        job_id: str,
        *,
        result: dict[str, Any] | None = None,
        owner: str | None = None,
        attempt: int | None = None,
    ) -> None:
        """STEP 1.5 PAUSE: the child ran preflight, found a possible bundled runtime, and is holding
        for the researcher. Non-terminal, non-claimable — the row rests until :meth:`resume` (confirm)
        requeues it or the API cancels it. Keeps the preflight summary in ``result`` for the UI.

        Gated on the caller's claim identity (see :meth:`_claim_guard`).
        """
        guard, params = self._claim_guard(owner, attempt)
        with self._pool.connection() as conn:
            conn.execute(
                "UPDATE jobs SET status = 'awaiting-confirmation', result = %(result)s, "
                "heartbeat_at = NULL WHERE job_id = %(job_id)s" + guard,
                {
                    "result": Json(result) if result is not None else None,
                    "job_id": job_id,
                    **params,
                },
            )

    def resume(self, job_id: str) -> bool:
        """Confirm a preflight PAUSE: ``awaiting-confirmation`` -> ``queued`` so a runner re-claims it
        and the analysis continues (the child sees the confirm marker and skips the gate). Returns
        whether it applied (False = the job was not actually paused)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET status = 'queued',
                  claimed_by = NULL, claimed_at = NULL, heartbeat_at = NULL, finished_at = NULL,
                  cancel_requested = false
                WHERE job_id = %s AND status = 'awaiting-confirmation'
                RETURNING job_id
                """,
                (job_id,),
            ).fetchone()
            return row is not None

    def request_cancel(self, job_id: str) -> bool:
        """Flag a running (or paused) job for cooperative cancel. A ``running`` child polls the flag
        and composes a partial; an ``awaiting-confirmation`` job is ended terminally by the API right
        after (the researcher declined the preflight). Returns whether the job exists + is cancelable."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET cancel_requested = true
                WHERE job_id = %s AND status IN ('queued','claimed','running','awaiting-confirmation')
                RETURNING status
                """,
                (job_id,),
            ).fetchone()
            return row is not None

    def is_cancel_requested(self, job_id: str) -> bool:
        """Child-side poll for the cooperative-cancel flag (cheap; called between analyst turns)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                "SELECT cancel_requested FROM jobs WHERE job_id = %s", (job_id,)
            ).fetchone()
            return bool(row and row[0])

    def requeue_stale(self, *, stale_after_s: int, staging_stale_after_s: int = 1800) -> list[str]:
        """Recover dead runners' jobs: stale heartbeat -> back to ``queued``; attempts exhausted ->
        ``failed`` with the stale diagnosis. Runners call this opportunistically before claiming —
        no separate scheduler process. Returns the requeued job ids (for the runner's log)."""
        with self._pool.connection() as conn:
            # An API that died mid-staging leaves a 'staging' row with no heartbeat and no owner.
            # Staging has its OWN generous horizon (CX7 P1): a multi-GB cross-filesystem copy is
            # legitimate and must never be expired by the 90s heartbeat horizon. Expiry is loud
            # (the bundle state on disk is unknown; a human resubmits).
            conn.execute(
                """
                UPDATE jobs SET status = 'failed', finished_at = now(),
                  error = 'staging never completed (API died mid-staging?) — resubmit'
                WHERE status = 'staging'
                  AND submitted_at < now() - make_interval(secs => %(staging_stale)s)
                """,
                {"staging_stale": staging_stale_after_s},
            )
            conn.execute(
                """
                UPDATE jobs SET status = 'failed', finished_at = now(),
                  error = 'runner heartbeat went stale ' || attempt || ' time(s) — attempts exhausted'
                WHERE status IN ('claimed','running')
                  AND heartbeat_at < now() - make_interval(secs => %(stale)s)
                  AND attempt >= max_attempts
                """,
                {"stale": stale_after_s},
            )
            rows = conn.execute(
                """
                UPDATE jobs SET status = 'queued',
                  claimed_by = NULL, claimed_at = NULL, heartbeat_at = NULL
                WHERE status IN ('claimed','running')
                  AND heartbeat_at < now() - make_interval(secs => %(stale)s)
                RETURNING job_id
                """,
                {"stale": stale_after_s},
            ).fetchall()
            return [r[0] for r in rows]

    def fail_if_active(self, job_id: str, error: str) -> bool:
        """Terminal ``failed`` ONLY if the job is not already terminal.

        Two callers: the runner's timeout path (guards the race where the child finishes
        legitimately inside the TERM->KILL grace window — a just-written ``done`` must not be
        overwritten by the timeout verdict) and the API's staging-failure path (a queued job whose
        bundle could not be staged must not sit claimable). Returns whether it applied.
        """
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET status = 'failed', error = %s, finished_at = now()
                WHERE job_id = %s
                  AND status IN ('staging','queued','claimed','running','awaiting-confirmation')
                RETURNING job_id
                """,
                (error, job_id),
            ).fetchone()
            return row is not None

    def requeue_crashed(self, job_id: str, error: str) -> str:
        """After a HARD child death (signal/OOM — not a Python failure, the child reports those
        itself): another attempt if the budget allows, else terminal ``failed``. Returns the
        resulting status."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE jobs SET
                  status = CASE WHEN attempt < max_attempts THEN 'queued' ELSE 'failed' END,
                  error = %(error)s,
                  claimed_by = NULL, claimed_at = NULL, heartbeat_at = NULL,
                  finished_at = CASE WHEN attempt < max_attempts THEN NULL ELSE now() END
                WHERE job_id = %(job_id)s AND status IN ('claimed','running')
                RETURNING status
                """,
                {"job_id": job_id, "error": error},
            ).fetchone()
            return row[0] if row else "unknown"

    # -- progress + reads (child + API side) -------------------------------

    def emit_event(
        self,
        job_id: str,
        phase: str,
        message: str,
        *,
        done: int | None = None,
        total: int | None = None,
    ) -> None:
        """Append a progress event AND stamp the heartbeat (a chatty child proves liveness)."""
        with self._pool.connection() as conn:
            conn.execute(
                """
                INSERT INTO job_events (job_id, phase, message, members_done, members_total)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (job_id, phase, message, done, total),
            )
            conn.execute(
                "UPDATE jobs SET heartbeat_at = now() WHERE job_id = %s AND status IN ('claimed','running')",
                (job_id,),
            )

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute(
                """
                SELECT job_id, status, priority, attempt, max_attempts, timeout_s,
                       submitted_at, claimed_by, claimed_at, heartbeat_at, finished_at,
                       error, result
                FROM jobs WHERE job_id = %s
                """,
                (job_id,),
            ).fetchone()

    def get_payload(self, job_id: str) -> Job | None:
        """The domain Job the runner's child reconstructs (payload is its source of truth)."""
        with self._pool.connection() as conn:
            row = conn.execute("SELECT payload FROM jobs WHERE job_id = %s", (job_id,)).fetchone()
            if row is None:
                return None
            payload = row[0] if isinstance(row[0], dict) else json.loads(row[0])
            return Job.model_validate(payload)

    def events(self, job_id: str, *, after_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        """Incremental read for polling UIs: events with ``id > after_id``, oldest first."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute(
                """
                SELECT id, ts, phase, message, members_done, members_total
                FROM job_events WHERE job_id = %s AND id > %s
                ORDER BY id LIMIT %s
                """,
                (job_id, after_id, limit),
            ).fetchall()

    def events_tail(self, job_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        """The NEWEST ``limit`` events, oldest-first — the live phase-log view.

        Distinct from :meth:`events`: on a chatty job (thousands of member-scan ticks) the
        head-anchored read would show the oldest lines and stale member counts forever.
        """
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            rows = cur.execute(
                """
                SELECT id, ts, phase, message, members_done, members_total
                FROM job_events WHERE job_id = %s
                ORDER BY id DESC LIMIT %s
                """,
                (job_id, limit),
            ).fetchall()
        rows.reverse()
        return rows

    # -- researcher <-> analyst chat (human-in-the-loop) -------------------

    def post_message(
        self, job_id: str, sender: str, kind: str, body: str, *, ref_id: int | None = None
    ) -> int:
        """Append one chat message and return its id. The analyst (child) posts ``question``s;
        the researcher (web) posts ``guidance`` and ``answer``s. Best-effort telemetry-adjacent —
        callers guard IO so the chat never fails an analysis."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                INSERT INTO job_messages (job_id, sender, kind, body, ref_id)
                VALUES (%s, %s, %s, %s, %s) RETURNING id
                """,
                (job_id, sender, kind, body, ref_id),
            ).fetchone()
            return int(row[0]) if row else 0

    def record_scope_decision(self, job_id: str, scope: str) -> None:
        """Persist the researcher's network-scope decision DURABLY as a sticky (never-consumed) message
        keyed to the job, so a later attempt or analyst session REUSES it instead of re-asking the same
        question. The newest decision wins. Best-effort — the caller guards IO (chat must never fail a run)."""
        self.post_message(job_id, "researcher", "scope-decision", scope[:4000])

    def scope_decision(self, job_id: str) -> str | None:
        """The researcher's most recent durable network-scope decision, or None. Does NOT consume it —
        it must survive every attempt/session so the gate never re-asks a question already answered."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                SELECT body FROM job_messages
                WHERE job_id = %s AND sender = 'researcher' AND kind = 'scope-decision' AND body <> ''
                ORDER BY id DESC LIMIT 1
                """,
                (job_id,),
            ).fetchone()
            return str(row[0]) if row else None

    def messages(self, job_id: str, *, after_id: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        """The whole chat log oldest-first (incremental with ``after_id``) — the web renders this."""
        with self._pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            return cur.execute(
                """
                SELECT id, ts, sender, kind, body, ref_id
                FROM job_messages WHERE job_id = %s AND id > %s
                ORDER BY id LIMIT %s
                """,
                (job_id, after_id, limit),
            ).fetchall()

    def drain_guidance(self, job_id: str) -> list[str]:
        """Unconsumed researcher GUIDANCE (unsolicited), marked consumed and returned oldest-first.

        The running child calls this between analyst turns; each message is delivered ONCE (a child
        restart mid-session must not re-surface guidance the model already acted on). Answers are a
        separate channel (:meth:`answer_for`) so a general nudge never gets mistaken for a reply."""
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                UPDATE job_messages SET consumed = true
                WHERE job_id = %s AND sender = 'researcher' AND kind = 'guidance' AND NOT consumed
                RETURNING id, body
                """,
                (job_id,),
            ).fetchall()
        return [r[1] for r in sorted(rows, key=lambda r: r[0])]  # RETURNING is unordered

    def answer_for(self, job_id: str, question_id: int) -> str | None:
        """The researcher's answer to a SPECIFIC analyst question, or None if none yet. Consumed on
        read (ONE atomic claim + `FOR UPDATE SKIP LOCKED`) so a re-poll after a child restart — or a
        transient second poller during a stale-requeue orphan window — can't double-deliver it."""
        with self._pool.connection() as conn:
            row = conn.execute(
                """
                UPDATE job_messages SET consumed = true
                WHERE id = (
                  SELECT id FROM job_messages
                  WHERE job_id = %s AND sender = 'researcher' AND kind = 'answer'
                    AND ref_id = %s AND NOT consumed
                  ORDER BY id LIMIT 1
                  FOR UPDATE SKIP LOCKED
                )
                RETURNING body
                """,
                (job_id, question_id),
            ).fetchone()
            return str(row[0]) if row else None


class PgProgress:
    """The ``Progress`` port adapter: pipeline emits -> ``job_events`` rows (+ heartbeat).

    Swallows its own IO failures — a database blip must never fail an analysis (the port's
    telemetry-not-control-flow contract). Thread-safe: the pipeline emits from worker threads
    (``asyncio.to_thread``); the pool hands each call its own connection.
    """

    def __init__(self, store: JobStore, job_id: str) -> None:
        self._store = store
        self._job_id = job_id

    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        with contextlib.suppress(Exception):
            self._store.emit_event(self._job_id, phase, message, done=done, total=total)
