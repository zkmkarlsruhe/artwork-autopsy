# Job orchestration — Postgres job store + isolated runners (design)

**Status: SHIPPED — merged to main (`68ba2f6`, pushed in `b114924`, 2026-07-19).** Replaced the
taskiq/Redis-Streams queue engine behind the `queue.py` seam (queue.py deleted). Companion deploy
change merged in `research-vm-controller` main (`b10b439`); box deploy deferred until the
agentic-analyst goal is reached (the accepted design is `agentic-investigation-design.md`).

## 1. Why replace the engine (evidence, not taste)

Live testing (2026-07-19, the CYF corpus on the vmctl-lab stack) hit every failure mode of the
taskiq + `RedisStreamBroker` design in one afternoon:

- **Worker self-kill under load.** The static pass is CPU-bound for minutes-to-hours; a starved
  event loop can't service the broker's Redis sockets, the read times out client-side and taskiq's
  process manager kills its own worker mid-job (observed: death at exactly `socket_timeout` into
  the pass). Mitigated by `asyncio.to_thread` (commit `cbde4da`) but the coupling remains.
- **Healthy-job stealing.** taskiq-redis XAUTOCLAIMs any unacked stream entry idle longer than
  `idle_timeout` (default **10 min**, undocumented) — a healthy hour-long analysis gets reclaimed
  by another worker and runs **twice concurrently against the same drive**.
- **Crash-loop redelivery.** A killed worker's job redelivers and re-runs from zero; observed
  delivery-count 4 on one entry. taskiq-redis also had a queue-wide stuck-lock deadlock on worker
  kill (their issue #87, fixed only in v1.2.2).
- **Zero progress.** Queued and running are indistinguishable; `phase_log` is empty until the
  result lands. Users (students/historians/conservators) watch `"running"` for an hour.
- **In-memory job registry.** The API's job_id→ticket map dies with the API process.

Deep-research sweep (25 sources, 21 claims verified 3-0; report in the session log) found every
comparable analysis platform — **Cuckoo/CAPE** (malware sandboxes), **Archivematica** (digital
preservation), **Assemblyline** (CCCS file analysis) — independently converged on the same shape,
and none use a brokered task framework:

> DB-backed job table · explicit state machine · isolated per-job executors ·
> progress written to the store, polled by the UI.

Key transferable facts: Postgres `SELECT … FOR UPDATE SKIP LOCKED` gives atomic single-claimer
semantics (Procrastinate's proven mechanics); liveness belongs to **heartbeats** (Temporal's
model — redelivery only when pings stop, never on wall-clock idleness); no Python framework
provides per-job process isolation (subprocess-per-job is always custom); duplicate-run safety
comes from **idempotent, cacheable per-member work**, not delivery guarantees (Assemblyline's
restart-plus-cache; Archivematica's restart-recovery double-scheduling is the documented
negative example).

## 2. Shape

```
POST /jobs, /jobs/drive          autopsy runner (N replicas)          autopsy run-job <id>
        │                                 │                                  │
        ▼                                 ▼                                  ▼
   INSERT jobs row  ──queued──▶  requeue_stale(); claim()  ──spawn──▶  subprocess: run_pipeline
        ▲                        (FOR UPDATE SKIP LOCKED)              + Progress → job_events
        │                        heartbeat while child alive           write_artifacts (disk)
   GET /jobs/{id}  ◀──status + live events (poll) ── Postgres ◀──── status: running→done/failed
```

- **The drive stays the artifact store** (`analysis/` on disk, unchanged); Postgres holds job
  state + progress events + a result *summary*, never the artifacts.
- **`job_id == artwork_id`** convention unchanged; re-submission of a terminal job resets it to
  `queued` (re-run supersedes); re-submission of an active job is a 409.
- **Runner is deliberately dumb** (Archivematica's "dumb MCPClient" rule): claim → spawn child →
  heartbeat → reconcile exit. All analysis code runs in the child process; a crashed/hung/OOM'd
  child never takes the claim loop down.
- **Scaling** = more runner replicas (compose today, more boxes later — multi-box requires
  activating the S3/MinIO storage seam first; the claim path itself is already multi-box-safe).

## 3. Schema (idempotent DDL, applied on startup)

```sql
CREATE TABLE IF NOT EXISTS jobs (
  job_id       text PRIMARY KEY,
  payload      jsonb NOT NULL,              -- domain Job model (runner's source of truth)
  status       text  NOT NULL DEFAULT 'queued',
    -- queued | claimed | running | done | done-partial | failed
  priority     int   NOT NULL DEFAULT 100,  -- lower = sooner; small jobs can jump the line later
  attempt      int   NOT NULL DEFAULT 0,
  max_attempts int   NOT NULL DEFAULT 3,
  timeout_s    int   NOT NULL,
  submitted_at timestamptz NOT NULL DEFAULT now(),
  claimed_by   text,                        -- runner id (host:pid)
  claimed_at   timestamptz,
  heartbeat_at timestamptz,
  finished_at  timestamptz,
  error        text,
  result       jsonb                        -- manifest summary; artifacts live on disk
);
CREATE INDEX IF NOT EXISTS jobs_claim_idx ON jobs (status, priority, submitted_at);

CREATE TABLE IF NOT EXISTS job_events (
  id            bigserial PRIMARY KEY,
  job_id        text NOT NULL REFERENCES jobs (job_id) ON DELETE CASCADE,
  ts            timestamptz NOT NULL DEFAULT now(),
  phase         text NOT NULL,   -- static-1 | quick-pass | dispatch | graph | deep-read | investigate | compose
  message       text NOT NULL,
  members_done  int,
  members_total int
);
CREATE INDEX IF NOT EXISTS job_events_job_idx ON job_events (job_id, id);
```

## 4. State machine + liveness

- `claim()`: single statement — `UPDATE … WHERE job_id = (SELECT … WHERE status='queued' ORDER BY
  priority, submitted_at FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING …` → `claimed`, `attempt+1`,
  heartbeat stamped. Atomic: two runners can never claim the same job.
- `heartbeat()`: parent runner stamps `heartbeat_at` every `heartbeat_s` (default 10 s) while the
  child lives. The child's progress writes also stamp it (belt and braces).
- `requeue_stale()`: run opportunistically by every runner before claiming — jobs in
  `claimed/running` with `heartbeat_at < now() - stale_after_s` (default 90 s) go back to
  `queued`; at `max_attempts` they go to `failed` with the stale diagnosis in `error`. No
  separate scheduler process; liveness is heartbeat-based, never wall-clock-idleness-based, so a
  healthy 3-hour job is never stolen.
- **Timeout**: the runner (not the DB) kills the child at `timeout_s` (from the pipeline budgets +
  side-car headroom, same derivation as today) → `failed` with a timeout error. Per-attempt, like
  Temporal's Start-To-Close.
- **Crash mid-run**: child re-runs from the start on requeue; per-member determinism keeps this
  cheap, and unpack/tool results on the drive workspace are reused where tools already cache.

## 5. Progress (the user-facing why)

- New **domain port** `Progress` (framework-free Protocol, charter-clean):
  `emit(phase, message, *, done=None, total=None)`. A no-op default keeps CLI/tests unchanged.
- `run_pipeline` accepts `progress`; the existing 21 `phase_trace` append sites emit through a
  helper that does both. `_run_static_tools` gets a throttled per-(tool×target) tick so static-1
  reports `members_done/members_total` smoothly on multi-thousand-member bundles.
- The child's `PgProgress` adapter appends `job_events` rows (and stamps the heartbeat).
- **API**: `GET /jobs/{id}` returns live status + the event tail; `GET /jobs/{id}/events?after=N`
  for incremental polling. Polling is the precedented, production-adequate pattern
  (Archivematica polls every ~5 s; Cuckoo's push channel is an optimization) — SSE can be layered
  behind the same events table later without schema change.

## 6. Seam + charter compliance

- `queue.py`'s public surface (`enqueue`, `read_job_state`, the worker body) is replaced by
  `autopsy/jobs/` (store adapter + runner). The API keeps speaking `JobStatus` vocabulary.
- **Import ban**: `psycopg` is seam-owned, confined to `autopsy/jobs/`; the domain gains only the
  `Progress` Protocol. Pipeline stays framework-free.
- taskiq + taskiq-redis + the Redis service are removed once the store is green (no dual-engine
  period on main — the branch lands whole).
- The API's in-memory `JobRegistry` dies; Postgres is the registry.

## 7. Deploy (research-vm-controller)

- `autopsy.stack.yml`: `autopsy-db` (postgres:17-alpine, named volume, healthcheck) ·
  `autopsy-api` (env `AUTOPSY_JOBSTORE__DATABASE_URL`) · `autopsy-runner` with
  `deploy.replicas: N` (start 4) — replaces `autopsy-worker`; `autopsy-redis` dropped.
- Runner image = the existing autopsy image (entry `autopsy runner`); one job at a time per
  replica; concurrency = replica count.

## 8. Testing

- Store tests follow the repo's skip-if-absent infra pattern (like `test_s3.py`): run against
  `AUTOPSY_JOBSTORE__DATABASE_URL` when set (CI: postgres service container; locally: throwaway
  docker postgres), skip otherwise. Claim-contention test: two concurrent claims never return the
  same job.
- Runner supervision logic (spawn/heartbeat/timeout/reconcile) unit-tested with a fake store +
  a stub child command.
- Progress port: pipeline tests assert emits happen (no-op adapter with a recorder).

## 9. Out of scope (deliberate)

- SSE/WebSocket push (later, behind the same events table).
- Priority scheduling beyond the column (small-jobs-first heuristic can come free later).
- Multi-box storage (S3/MinIO seam activation) — separate step; claim path is already safe.
- Hatchet/Temporal: rejected for now — Hatchet's progress story failed adversarial verification,
  Temporal's ops footprint outweighs a one-box museum lab. The store's surface is small enough
  that either remains adoptable behind the same seam if scale demands it.
