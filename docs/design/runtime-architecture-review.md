# Autopsy runtime architecture review

Scope: the RUNTIME architecture of artwork-autopsy — the task runner and the stage-to-stage data
handover — assessed for simplicity and clarity. READ-ONLY design review; no code was changed.

Framing (marc): autopsy is PRE-ALPHA with NO users. Back-compat is NOT a constraint. This document
recommends the *right* end-state skeleton as if designing it fresh, then rates effort/risk to get
there. Proposals are ranked by long-term payoff, not by minimal churn.

Branch: `feat/invocation-causality`. Line numbers are from that branch and will drift.

---

## 1. Current runtime map

### 1.1 Job → worker → pipeline

There are THREE entry paths into the same analysis body, and they do NOT share one composition
root:

```
autopsy analyze <archive>          cli.py::_analyze              (standalone, local, StubReasoner-capable)
autopsy runner [--once]            jobs/runner.py::run_runner    (claim loop; spawns a child per job)
autopsy run-job <id>               cli.py::_run_job              (the child; claims, heartbeats, executes)
```

Fleet flow (the production path):

```
API submit ──> JobStore.submit (Postgres 'jobs' row)         jobs/store.py:112
                     │
   runner.run_runner (jobs/runner.py:212) claim loop:
     requeue_stale ─> claim (FOR UPDATE SKIP LOCKED)          store.py:190
     supervise(claimed)  (runner.py:75)
         spawn child:  python -m autopsy.cli run-job <id>     runner.py:59  (start_new_session=True)
         heartbeat / timeout / cooperative-stop / reconcile
                     │
   child _run_job (cli.py:321):
     claim_specific (double-exec guard)                       store.py:208
     self-heartbeat thread (standalone only)                  cli.py:377
     build store-backed chat callbacks                        cli.py:250 _store_chat_callbacks
     asyncio.run(execute_job(...))                            jobs/execute.py:80
         build_storage / PydanticAIReasoner|StubReasoner /
           build_routing_deep_reader_from_settings / _dispatch_runtimes
         run_pipeline(job, **20-ish kwargs)                   domain/pipeline.py:1581
         build_kb / build_runbook / build_suggestions
         understander.narrate -> render_understand_md
         write_artifacts(reports_path, ...)                   artifacts.py
         storage.finalize_analysis (drive handoff)            storage/drive.py:102
     store.finish(terminal, result, owner, attempt)           store.py:301
```

State for one job lives in FOUR places at once: the Postgres `jobs` row (status/claim/heartbeat),
`job_events` (progress), `job_messages` (chat + durable scope decision), and on-disk marker files in
the reports dir (`preflight.json`, `preflight.confirmed` — jobs/execute.py:47-70). The KB itself is
NOT persisted as state between attempts — it is rebuilt from scratch on every crash-requeue, which is
why the network-scope decision had to be pushed into `job_messages` as a sticky row (store.py:571
`record_scope_decision`) and recalled via the `recall_scope`/`remember_scope` callbacks.

### 1.2 Pipeline phases (domain/pipeline.py::run_pipeline, 1581-1983)

Hand-ordered, ~15 phases. Each takes the mutable `kb` and mutates it; most return an `int` (new-finding
count) that the caller ignores, or `None`. The real output of every phase is its side effect on `kb`.

| # | Phase (fn) | Reads from kb | Writes to kb | How it hands off |
|---|-----------|---------------|--------------|------------------|
| 1 | `phase1_static` (720) via `asyncio.to_thread` | job/context | findings, entry_point, layers.guest.entry_point, phase_trace | kb mutation |
| 1.5 | preflight block (1655) | findings/members | status, verdict, phase_trace | kb mutation + on_preflight callback + disk marker |
| 2 | `_scope_phase` (198) | members, findings | opaque_subtrees, findings, phase_trace | kb mutation |
| 3 | `_quick_pass_phase` (821) | members, content-type findings | findings, phase_trace | reasoner.classify -> kb |
| 4 | `_dispatch_phase` (918) | members | findings (runtime/…) | injected dispatcher -> kb |
| 5 | `_code_semantics_phase` (1021) | members | findings (curated) via `_add_findings_priority` | deep_reader.deep_read_binary -> kb |
| 6 | `_build_graph_phase` (879) | findings, opaque_subtrees, workspace | run_graph | replaces kb.run_graph |
| 7 | `_deep_read_phase` (1055) | run_graph | findings, node.deep_read | deep_reader (routed) -> kb; decompile `detail['outdir']` |
| 8 | `_build_graph_phase` again (1706) | findings | run_graph | rebuild so deep-read refs become nodes |
| 9 | `_causal_phase` (1154) | members + findings w/ `detail['outdir']` | findings (causal) | deep_reader.causal_scan -> kb |
| 10 | `project(kb)` (1716) | run_graph, findings | layers | kb mutation |
| 11 | `_url_hint_phase` (1329) | layers.network.endpoints | endpoint.hint | reasoner.hint_endpoints -> kb |
| 12 | `_network_scope_gate` (1407) via to_thread | endpoints, findings | network_scope_required, network_scoped, findings | blocking ask + recall/remember callbacks |
| 13 | `_commodity_scope_gate` (1513) via to_thread | findings | findings | blocking ask |
| 14 | analyst session loop (1776) | whole kb (digest) | investigation, findings, entry_point, run_graph, layers | reasoner.investigate -> kb; re-graph + re-project each session |
| 15 | `refine_graph` / `eval_characterizations` / `falsify_contracts` / `harvest_artist_hand` (1874-1951) | kb + evidence workspace | run_graph, findings | reasoner passes -> kb |
| 16 | final `project` + `build_behavior_map` + done-gate (1953) | everything | behavior_map, status, verdict, phase_trace | kb mutation |

Inter-phase dependencies are LOAD-BEARING and enforced ONLY by call order + prose comments:

- `_scope_phase` must precede `_build_graph_phase` — it writes `opaque_subtrees`, which `build_run_graph`
  reads to collapse vendored trees (comment at pipeline.py:206-210, 1684-1691). Nothing type-enforces it.
- `_apply_entry_point_finding` (568) must run after the static tools emit an `entry-point` finding.
- `_code_semantics_phase` must precede the FIRST `_build_graph_phase` so dispatcher handler routes become
  `reads` edges (comment 1698-1701).
- `_causal_phase` must run AFTER `_deep_read_phase` because it enumerates decompiled trees from
  `detail['outdir']` on `decompile`/`disasm` findings that only exist post-decompile (comment 1157-1171).
- `_url_hint_phase`, both scope gates, and the analyst loop must run after the first `project(kb)` populates
  `layers.network` (comments 1721-1745).

### 1.3 Deep-read routing + sidecars

`RoutingDeepReader` (reason/routing.py:214) owns a `{runtime-id → sub-reader}` table and dispatches a
node by the runtime the dispatcher tagged it with (`_runtime_id_for`, 497), falling back to extension
(`_EXT_RUNTIME`, 128), magic (`_is_native_binary`, 117), and bundle-projector inference
(`_bundle_projector_runtime`, 519). Sub-readers are built in `build_routing_deep_reader_from_settings`
(553): java/director/flash/dotnet/unity are docker sidecars bound to a **container name** from
`SidecarSettings`; hypercard + server_script are pure-Python.

The sidecar transport is isolated in ONE place (`reason/_sidecar_exec.py::container_exec`, 58): literally
`docker exec <container> <argv>` over the shared workspace mount, timeout-bounded, running as the worker's
`uid:gid` (`worker_user`, 31) so output stays worker-owned. Handover is over the SHARED `/state`
filesystem: the sidecar writes a decompiled tree into `analysis/<runtime>/<key>/` and stamps the path
into `finding.detail['outdir']`. Downstream consumers re-discover that output by SCANNING findings:

- `_causal_phase` (pipeline.py:1194) iterates findings where `kind in _DECOMPILE_KINDS` and reads
  `detail['outdir']`.
- `_net_probe_persisted_output` (routing.py:399) scans the just-returned findings for
  `detail['outdir'|'report_path'|'source_root']`.

This is a **stringly-typed, convention-only contract**: a reader that forgets to stamp `outdir` (or uses a
different detail key) is silently invisible to the causal + net-probe passes. There is no typed
`DecompileResult(outdir, runtime, tool, from)` object.

### 1.4 The shared blackboard

`IntakeReport` (domain/model.py:495) is a single mutable pydantic object threaded through every phase,
lifter, tool-context, and the analyst. It carries: `findings` (flat list), `entry_point`, `run_graph`,
`behavior_map`, `investigation`, `opaque_subtrees`, `layers`, `structure`, `phase_trace`, `budgets`,
`network_scope_required`, `network_scoped`, `status`, `verdict`, `work_kind`, `confidence`. Every phase
appends/overwrites slices of it. `fingerprint()` (561) hashes most of it to drive the no-progress
breaker. `phase_trace` is even monkey-patched into a live event mirror (`_ObservedTrace`, pipeline.py:79)
so that `kb.phase_trace.append(...)` doubles as telemetry.

---

## 2. Patch-and-bend hotspots (ranked by pain)

### H1 — The mutable-KB blackboard is the load-bearing contract (HIGHEST)

Every phase signature lies. `_scope_phase(kb, ...) -> None` actually *produces* `opaque_subtrees`; you
cannot see that from the type. `_build_graph_phase(...) -> None` replaces `kb.run_graph`.
`_deep_read_phase(...) -> int` returns a count nobody uses; its real output is mutated findings +
`node.deep_read` flags. The dependency graph between phases (who-produces-what, who-consumes-what) exists
only in call order and comments (§1.2). Consequences:

- Reordering or inserting a phase is high-risk: the compiler cannot catch a phase that reads
  `layers.network` before `project()` populated it. The correctness of the 15-step sequence is defended by
  6+ multi-line comments, not by types.
- You cannot unit-test a phase against a declared input contract — you must construct a whole `IntakeReport`
  in exactly the right partial state.
- The analyst, the tools, and the deterministic phases all hold the same mutable object, so
  "who last wrote `entry_point`" is governed by scattered precedence guards (`_apply_entry_point`,
  `_apply_entry_point_finding`, authority ranks) rather than by a single owner.

Evidence: pipeline.py phase table §1.2; `IntakeReport` model.py:495-569.

### H2 — `findings` is one undifferentiated bag, so the finding-cap logic became a special-case museum

`kb.findings` is a flat `list[Finding]` shared by every producer: per-member format IDs (thousands on a jar
bundle), Tika metadata (one per embedded member), decompiled-symbol findings (21k in the bundled-java
case), curated causal/dispatcher facts, scope gates, eval verdicts. Because they share one list with one
8000 backstop (`DEFAULT_MAX_FINDINGS`), a high-volume producer can EVICT curated facts. The fix was not to
separate the channels but to reconstruct priority at fold time:

- `_add_findings` (443) — dedup + cap + a PRIORITY carve-out.
- `_add_findings_priority` (378) — fold past the cap entirely (used by code-semantics + causal).
- `_IDENTITY_KINDS` frozenset (409), `_is_identity_finding` (430) with a `metadata`-maven carve-out,
  `_IDENTITY_CEIL_MULT` secondary ceiling (427).

That is ~100 lines (pipeline.py:378-479) of accreted policy compensating for the absence of typed,
per-producer finding channels. The comments themselves narrate the accretion ("EXTENSION-POINTS-EVAL.md §1",
"the 21k bundled-java case", "alphabetical tool order lets extract_meta fill the cap first").

### H3 — The id-space tangle (the orphan/duplicate-node bug marc named)

There are at least FIVE representations of "which member" in flight and FOUR near-duplicate resolvers:

Representations: (a) workspace-relative POSIX member id (`_unpacked_members`, pipeline.py:600 — the graph's
canonical id); (b) absolute workspace path (what deep readers stamp into `Finding.target_path`); (c) bare
basename (a deterministic entry point can be `launcher.jar` for `work/launcher.jar`, pipeline.py:615-633);
(d) decompiled-tree id `{from}::{rel}` (pipeline.py:1220); (e) behavior-map id `{kind}:{member}`
(`component:app/play.exe`, `endpoint:…`, `asset:…`, `state:…`, `behavior:dispatcher:…`, behavior.py:59,
1002, 1023, 1037).

Resolvers, each doing exact→basename with slightly different fallbacks:

- `_member_target` (pipeline.py:615) — relative id → absolute path, rglob shallowest-basename fallback.
- `_member_for_target` (behavior.py:969) — target_path → graph id, exact-then-basename.
- `match_member` + `basename_index` (graph.py:387, used at 400/458/1060) — edge endpoints, exact-then-basename.
- `ref_resolver.resolve_ref` (behavior_linker.py:12) — exact → path → basename → fuzzy+boilerplate-strip.

The failure mode is documented in-code: `_evidence_workspace` (pipeline.py:1292) carries a comment about the
Java-QuickTime blind test where 38/46 members were orphaned because the analyst's node ids carried an
`<bundle>.unpacked/` prefix that never matched the deterministic member ids, "every traced edge lands on a
duplicate node and the real members stay orphan." The fix was to descend into `_unpacked_root` so ids line
up — a coordination patch, not a canonical id type. This is exactly the orphan/duplicate class of bug being
patched again now. Root cause: there is no `MemberId` value type with one canonical form and one
normalization function; instead every boundary re-implements resolution.

### H4 — `run_pipeline` is a 20-parameter god-function, and its composition is copied 2-3 times

`run_pipeline` (pipeline.py:1581) takes ~20 keyword params: `reasoner, storage, deep_reader, dispatcher,
member_cap, static_workers, node_budget, network_budget, auto_network_cap, progress, max_sessions,
ask_interval_s, cancel, ask, guidance, recall_scope, remember_scope, confirm_installer, on_preflight,
confirmed`. Nine of those are loose callbacks for cross-cutting concerns (cancel, ask, guidance,
recall_scope, remember_scope, confirm_installer, on_preflight, progress, plus on_terminal one layer up).
They are wired TWICE with subtle differences:

- CLI (`cli.py::_analyze`, 119) — TTY prompts: `_confirm_installer`, `_cli_ask`, no guidance, no scope
  persistence.
- Job path (`cli.py::_store_chat_callbacks`, 250 + `jobs/execute.py::execute_job`, 80) — Postgres-backed
  ask/guidance/recall/remember + `on_terminal` early-commit.

And the *composition* (build reasoner/deep_reader/dispatcher → run_pipeline → build_kb/runbook/suggestions →
narrate → write_artifacts → finalize) exists in BOTH `jobs/execute.py::execute_job` (80-236) and
`cli.py::_analyze` (119-236). `execute.py`'s own docstring says it was "factored out … so the runner's
child and any future engine share one implementation" — but `_analyze` is a third, drifted copy that never
got folded in. So the "one composition root" goal is stated and unmet.

### H5 — Preflight pause: one pause state spread across three stores + a control-flow return

The step-1.5 installer checkpoint is implemented as an early `return kb` from `run_pipeline` with
`status=AWAITING_CONFIRMATION` (pipeline.py:1655-1682), which `execute_job` detects and turns into a summary
(execute.py:153-168), which `_run_job` turns into `store.mark_awaiting` (cli.py:429), while the actual
YES/NO lives in a disk marker file `preflight.confirmed` (execute.py:110) and the report in `preflight.json`.
So a single "is this paused / confirmed?" fact is split across kb.status, the DB status, and two disk files,
reconciled by `confirmed = confirm_marker_path(...).exists()`. This is a workflow/state-machine concern
implemented as ad-hoc early-returns + files.

### H6 — Sidecar `outdir` handback is convention-only (see §1.3)

The decompile → causal/net-probe handover rides `finding.detail['outdir']` (a dict string key), re-discovered
by scanning the findings list for `_DECOMPILE_KINDS`. No typed result object; a reader that mis-stamps is
silently dropped from the causal pass. Also: `available` on `RoutingDeepReader` (routing.py:252) deliberately
reports only the NATIVE (Ghidra) reader's state, while per-runtime availability is a separate `availability()`
map — a documented but easy-to-misuse split (the pipeline's "via side-car vs flagged-note" accounting keys on
the wrong one if you are not careful).

### H7 — Caps live in two places (split brain)

Some limits come from `settings.budgets` (member_cap, static_workers, node_budget, network_budget,
auto_network_cap, max_sessions, ask_interval_s, max_findings). Others are hard module constants in
pipeline.py: `_DEEP_READ_TOP_N=8`, `_DECOMPILE_TARGET_CAP=40`, `_QUICK_PASS_CAP=15`, `_CODE_SEMANTICS_CAP=600`,
`_CAUSAL_CAP=1200`, `_DIMINISHING_MIN=5`, `_DIMINISHING_STREAK=2`, `_IDENTITY_CEIL_MULT=2`, and in routing.py
`_PERSISTED_READ_CAP=32MiB`, `_PERSISTED_MAX_FILES=400`. There is no single limits object; tuning a run means
hunting across modules. (MEMORY notes the Director carved-cast starvation from `_DEEP_READ_TOP_N=8` — a live
symptom of a buried constant.)

### H8 — `phase_trace` overloaded as both audit log and telemetry bus

`_ObservedTrace` (pipeline.py:79) subclasses `list` and mirrors every `.append` to the `Progress` sink by
string-partitioning the message on `":"` to guess a phase name. Progress events are therefore derived from
free-text log lines rather than emitted as structured events. It works, but the trace string format is now a
de-facto API (the UI parses phases out of it), and any phase whose message lacks a `phase:` prefix silently
becomes phase "pipeline".

---

## 3. Verdict

**Targeted re-architecture of two seams — the task-runner interface (H4/H5) and the stage data-handover
(H1/H2/H3/H6) — with the id-space (H3) as the keystone.** Not a rewrite: the domain logic (tools, graph
build, lifters, analyst) is sound and well-tested; the RE sidecar isolation (`_sidecar_exec`) and the job
store's concurrency model (SKIP LOCKED claim, heartbeat liveness, cooperative cancel) are genuinely good and
should be KEPT. The pain is concentrated at the *contracts between* components: an untyped mutable blackboard,
an undifferentiated findings bag, five id representations, a 20-arg orchestrator with duplicated wiring, and a
convention-only sidecar handback.

Given pre-alpha / no users / no back-compat constraint, this is the moment to set those contracts correctly
once. The changes are mechanical and test-guarded, and they remove whole categories of the bug marc is
currently patching (orphan/duplicate nodes) rather than patching another instance.

Do NOT "patch as we go" here: every hotspot above is already a patch on a patch (§2 comments literally cite
the prior bug each guard compensates for). Continuing to patch deepens H1/H2/H3.

---

## 4. Concrete proposals (ranked by long-term payoff)

### P1 — Canonical `MemberId` + one resolver; every boundary speaks it (id-space) — payoff HIGHEST, effort M, risk M

**What changes.** Introduce a single `MemberId` value type = the workspace-relative POSIX path under the
unpacked root, plus ONE normalization function `to_member_id(anything) -> MemberId` that folds absolute
paths, bare basenames, `.unpacked/`-prefixed paths, and `from::rel` decompiled ids into the canonical form
(exact → path → basename, and NOTHING fuzzy at the structural layer). `Finding.target_path`, every
`GraphNode.id`, every `BehaviorNode.source_ref`, and the analyst's node ids all store `MemberId`. Behavior-map
ids become `(kind, MemberId)` structurally, rendered as `kind:member` only at display. Delete the four
divergent resolvers (`_member_target` inverse-only helper stays for path materialization, but the *id*
resolution collapses to one): fold `_member_for_target`, `match_member`, and the structural half of
`resolve_ref` into `to_member_id`. `ref_resolver`'s FUZZY tier stays but only as an explicit opt-in for
string-mined references, never on the structural path.

**Simplifies.** Kills H3 outright — orphan/duplicate nodes become impossible by construction (there is one id
space, normalized at every ingress). Removes the `_evidence_workspace` coordination comment and the whole
class of "analyst ids don't match member ids" bugs. Makes the graph/behavior merge trivially correct.

**Risk.** Touches graph.py, behavior.py, behavior_linker.py, pipeline.py, routing.py. The behavior-map files
are being edited concurrently by another agent — coordinate the id-type change with that work (it is the same
subsystem). Parity-test on the existing corpus (orphan counts before/after).

### P2 — Replace the blackboard with typed phase inputs/outputs + append-only findings channels — payoff HIGH, effort L, risk M

**What changes.** Two moves:

1. **Phase contracts.** Give each phase an explicit signature: `def scope(ctx: AnalysisContext) ->
   ScopeResult` where `ScopeResult` declares `opaque_subtrees` + `findings`, `GraphResult` declares
   `run_graph`, etc. A thin `run_pipeline` folds each result into an accumulator with an explicit reducer,
   instead of every phase reaching into `kb`. `AnalysisContext` is the read-only inputs (job, workspace,
   ports, limits); results are the writes. This makes the §1.2 dependency table TYPE-CHECKED: a phase that
   needs the network layer takes it as an input and can't run before it exists.

2. **Findings channels.** Replace the single `kb.findings` bag with named, typed producer channels
   (`identity`, `metadata`, `decompiled`, `curated`, `network`, `eval`) that carry their own caps/policy, and
   a `materialize()` that merges them for the report. This deletes H2's ~100 lines of `_IDENTITY_KINDS` /
   `_is_identity_finding` / `_add_findings_priority` reconstruction — priority becomes a property of the
   channel a producer writes to, declared once, not sniffed at fold time.

**Simplifies.** Kills H1 (signatures stop lying; order is enforced by types) and H2 (no eviction of curated
facts; no kind-sniffing). Phases become unit-testable against a declared input. `fingerprint()` becomes a
function of the accumulator, not a monkey-patched exclude-list.

**Risk.** Largest surface (rewrites the run_pipeline body and every `_*_phase`), but each phase is small and
independently portable; do it phase-by-phase behind the accumulator so the corpus E2E stays green throughout.
The analyst still needs a *mutable working view* for its tool loop — give it a scoped sub-context, not the
whole KB.

### P3 — One `TaskRunner` seam + one composition root; collapse the 9 callbacks into a `SessionHost` port — payoff HIGH, effort M, risk LOW

**What changes.** Define one `SessionHost` protocol carrying the human-in-the-loop + lifecycle surface:
`ask(question) -> answer`, `drain_guidance()`, `progress.emit(...)`, `cancel()`, `recall_scope/remember_scope`,
`confirm_installer(report)`, `on_preflight`, `on_terminal`. Two implementations: `CliSessionHost` (TTY/stdin)
and `StoreSessionHost` (Postgres-backed, wrapping `JobStore`). `run_pipeline` then takes `(job, ports,
limits, host)` — four args, not twenty. Fold the composition (build ports → run_pipeline → build artifacts →
finalize) into ONE function used by both `execute_job` and `analyze`; delete the drifted copy in
`cli.py::_analyze`. `limits` becomes a single frozen `Limits` object sourced from `settings.budgets` +
promoted module constants (fixes H7). Preflight (H5) becomes a first-class two-state result the `SessionHost`
resolves, not an early-return + disk marker.

**Simplifies.** Kills H4 (one signature, one composition root, one place to wire HITL), H5 (pause is a
modelled state), and H7 (one limits object). New entry paths (a future HTTP-driven engine, a test harness)
implement one `SessionHost` instead of threading nine callbacks. Keep the runner/store concurrency machinery
unchanged — this is purely the interface above it.

**Risk.** Low: mostly moving existing callbacks behind a protocol and deleting a duplicate. No change to the
claim/heartbeat/reconcile logic (which is good and stays).

### P4 — Typed `DecompileResult` for the sidecar handback — payoff MEDIUM, effort S, risk LOW

**What changes.** Deep readers return a typed `DecompileResult(outdir, runtime, tool, from_member,
report_path)` alongside their findings, and the causal + net-probe passes consume that object instead of
scanning `kind in _DECOMPILE_KINDS` and reading `detail['outdir']`. Keep `_sidecar_exec.container_exec`
exactly as is (it is the right isolation). Also split `RoutingDeepReader.available` cleanly so callers must
ask per-runtime (fixes H6's foot-gun).

**Simplifies.** Makes the decompile→causal contract explicit and compiler-checked; a reader can no longer be
silently invisible to the causal pass. Small, self-contained, does not depend on P1-P3.

---

## 5. Recommended next step

**Do P1 first (canonical `MemberId` + one resolver).** It is the keystone: the orphan/duplicate-node bug marc
called out is a direct symptom, it is the single highest-payoff move, and it unblocks P2 (the typed
graph/behavior contracts assume one id space). It is also the subsystem another agent is already in — so
land the id type as the shared foundation of that work rather than letting a fifth resolver accrete. Sequence:
P1 (id) → P3 (task-runner interface + composition root; low-risk, immediately simplifies the entry points) →
P2 (typed phases + finding channels; the biggest and best-sequenced last, on top of a clean id space) → P4
(sidecar result type) any time (independent).

Validate each step against the existing corpus E2E with orphan-count and finding-count parity gates so a
contract change never silently drops coverage.
