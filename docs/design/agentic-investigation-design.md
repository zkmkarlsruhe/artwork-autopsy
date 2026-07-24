# Agentic investigation — from single LLM calls to a tool-loop investigator (design)

**Status: BUILT — merged to main `f70e0d7`, pushed (2026-07-19).** Corpus validation pending
(plan Phase 4). Companion to
`docs/STRUCTURAL_LOOP.md` (graph-as-external-memory) and the run-graph-first PoC.

Decisions locked 2026-07-19: **no token/cost budget caps** (alpha, move fast — the only bound is
a loop-termination step cap); **one route for every work** — no size-based routing (a large
Lingo work breaks any "lingo is small" heuristic); the investigator **supersedes the one-shot
judge** (`llm_judge`/`opine_network`) and maps out the artwork's crucial parts, network
connections included, in one agentic phase.

## 1. The problem (evidence, not taste)

Every LLM seam except one is a **single call**: plan / classify / reflect / narrate are one-shot
`agent.run` with a KB digest, and `opine_network` squeezes whole codebases through a keyhole —
`net_probe` extracts at most **20 blocks × 600 chars** and `llm_judge` caps evidence at **14 000
chars**, one shot, no follow-up questions. That works when the artifact fits the keyhole:

- A small Lingo movie (a handful of MCsL cast scripts) fits in one judge call. Fine today.
- A multi-file Python/.NET/Unity work does **not**: the deep reader decompiles hundreds of files,
  the judge sees 20 fragments chosen by a deterministic heuristic, and anything whose meaning
  spans files (config loaded here, parsed there, dialed there) is invisible. The model cannot ask
  "show me the file that reads `params208.txt`".
- Live corroboration: WEB-JAVA's 6 103-node graph with 6 000 "important" nodes — a fixed
  extract-then-judge pipe has no way to *converge* on what matters; something has to iterate.

One seam already proves the alternative **against our real gateway models**: `reason/graph_nav.py`
is a genuine multi-turn tool loop (24-step budget, graph as external memory, terminal `report`
tool, citation grounding) and was chosen over single-shot after an A/B test. The gap is that this
pattern exists only for run-graph navigation — not for reading extracted sources.

## 2. Research verdict (framework landscape, 2026-07)

Full sweep of the field (hand-rolled loop, pydantic-ai v2, openai-agents, smolagents, LangGraph,
Google ADK, Strands, atomic-agents, pi-as-RPC-sidecar, MCP-as-tool-transport) against our
constraints: OpenAI-compatible gateway only, alias-addressed tiers, owned seams + import ban,
stub-LLM tests, subprocess-per-job with SIGTERM→partial doctrine, domain tools (not coding
tools), untrusted decade-old inputs.

Only two candidates survive:

1. **pydantic-ai v2** — already our resident framework (2.13.0 in the lock, confined to
   `reason/pydanticai.py` by the import ban). First-class custom `base_url` + arbitrary model
   names, `UsageLimits` (request / token / tool-call caps — the only candidate with token-level
   budget primitives), pydantic `output_type` with validation-error retries, tool-arg repair
   (validation errors echoed back to the model), best-in-class test doubles (`TestModel`,
   `FunctionModel`, `Agent.override`, `ALLOW_MODEL_REQUESTS=False`), and our pyghidra/radare2 MCP
   toolsets already attach to its agents natively.
2. **Generalizing the hand-rolled `graph_nav` loop** — zero new machinery, proven against the
   gateway's tool-calling quirks, SIGTERM-checkpoint control between turns.

Rejected: **LangGraph / ADK / Strands** (multi-agent, durable-checkpoint machinery answering
problems the subprocess+wall-clock architecture already solves; dependency gravity),
**smolagents** (its flagship CodeAgent executes model-written Python — explicitly *not* a
security boundary, the opposite of our posture on untrusted inputs; structured output is an
afterthought), **openai-agents** (works, but Responses-API + OpenAI-tracing defaults to fight,
weaker budget/test primitives than pydantic-ai at the same cost), **pi via `--mode rpc`**
(clean JSONL-RPC, but custom tools register only as TypeScript extensions inside the pi
process — our domain tools would move into a foreign-language seam; default toolset is
read/edit/bash; no structured output over RPC), **MCP as the internal tool transport**
(a protocol hop that buys nothing inside one process; revisit only when an *external* client
should explore artwork bundles interactively).

**Decision: pydantic-ai carries the new loop.** It is already inside the fence, the version is
current, and tool-arg repair (validation errors echoed back to the model) replaces hand-rolled
malformed-call handling. Its `UsageLimits` machinery exists but is deliberately NOT wired —
no budget caps (decision above). `graph_nav`'s proven loop patterns (per-result caps, citation
grounding, terminal report) and its graph tools carry over into the analyst; its separate
pipeline seam retires (§4).

Load-bearing risk either way: tool-calling quality on gateway-served open-weight models is a
*server-side* property (parser/chat-template per model family) — no framework fixes a
misconfigured parser. NAVIGATE already routes to the FAST tier for exactly this reason
(`tiers.py`); INVESTIGATE starts on the same tier, and every tool result stays capped so a
flaky model degrades to a cheap failure, not a runaway.

## 3. Which pattern for "input too big for one call"

Three known shapes; each keeps a role:

| pattern | wins when | in autopsy |
|---|---|---|
| **map-reduce** (chunk → extract → reduce) | exhaustive coverage ("classify every member") | status quo: quick-pass classify, net_probe extraction — keep |
| **agent-driven navigation** (model explores via list/grep/read tools) | targeted questions over a structured corpus | the NEW primitive; this is what coding agents converged on (indexes lose to navigation for code comprehension) |
| **hierarchical summary** (one persistent overview artifact) | reused orientation, immutable corpus | cheap per-bundle orientation for turn 1 — artwork bundles never change, so no staleness |

The doctrine is unchanged: **deterministic tools extract, the LLM judges** (generic, never
set-fitting). The investigator is a *judge that can navigate* — it reads what the deep readers
already extracted; it does not become a new extractor, and every conclusion cites evidence or
flags itself as a guess.

## 4. Shape

One investigation phase per artwork, behind the existing Reasoner port, superseding
`opine_network`/`llm_judge`:

```
Reasoner port                    reason/investigate.py                 evidence workspace
  investigate(kb,         ──▶   pydantic-ai Agent, tools:       ──▶   deep-reader output dirs
    workspace)                   list_tree · grep_sources              (decompiled .cs/.py/.ls,
                                 read_slice · query_graph              extracted members),
        ▲                        note_finding · final report           run graph (nodes/edges),
        │                        step cap (termination only)           net_probe leads
   InvestigationReport           wall-clock check between turns
   (component map + network      SIGTERM / model death →
    endpoints + findings +       report composed from the
    flagged unknowns)            note_finding accumulator
```

- **One route for every work.** Small works finish in a few turns naturally (the agent reads
  everything there is); big works navigate. No size heuristics anywhere.
- **The analyst sequences extraction itself — extraction becomes tools.** Beyond the read-only
  navigation tools, the agent gets `unpack(member)` and `deep_read(member)`: synchronous,
  jailed invocations of the EXISTING deterministic extraction code (nested-archive/installer/
  disk-image bridges; the RoutingDeepReader module dispatch). Extraction stays 100%
  deterministic module code in sandboxed side-cars — what changes is who sequences it: the
  agent mid-investigation, instead of a plan/reflect round-trip. A nested archive, an unread
  data file, a second runtime found mid-investigation gets extracted in the next tool call and
  read in the turn after. Tool args are member paths validated against the jail; an
  unavailable module returns a structured "unavailable" result, never an exception.
- **Identification folds in**: the report schema carries what graph_nav's terminal `report`
  tool produces today (runtime(s), entry chain, confidence, citations); the pipeline no longer
  calls graph_nav separately.
- **The round loop retires; a thin session loop replaces it.** plan / reflect / classify-probes
  / opine_network / identify leave the pipeline (quick-pass classify stays as cheap turn-0
  orientation). Deterministic flow: intake → static core + orientation → run-graph build →
  **analyst session loop** → understand/narrate (renders the report) → enrich → artifacts.
  Session loop semantics: run one investigation session; if it died or reported incomplete,
  and wall-clock + max_sessions (default 3) allow, start a new session seeded with the partial
  report composed from the note_finding accumulator. Crash-resilience the rounds used to
  provide, without the choreography.
- **Per-runtime knowledge enters as data, not code**: the runtime-module catalog grows an
  optional `investigation_hints` field (what matters in a Director vs .NET vs web work) —
  injected into the leads when that runtime is detected. One generic investigator; a new
  runtime = a new module entry, never an investigator change.
- **The mandate is a map, not an inventory**: identify the *crucial* parts — the boot/entry
  chain, the components that make the work what it is, how they connect, every network
  endpoint (judged generically: artwork-essential vs runtime noise vs constructed-at-runtime),
  dependencies, fidelity risks — and stop when the picture is coherent, not when every member
  is touched. Unvisited ≠ unimportant; the report lists what was deliberately left unexplored.
- **`INVESTIGATE` capability** in `tiers.py` → FAST tier initially (same tool-calling-native
  argument as NAVIGATE); tier flip is config, not code.
- **Deterministic leads seed the agent, doctrine intact**: net_probe's extracted blocks,
  content-scan capabilities, entry-point resolvers and the run graph become the *starting
  leads* in turn 1 — deterministic tools extract, the agent judges and follows up. net_probe
  stays; only the one-shot judgment call dies.
- **Tools are read-only over the workspace** — no bash, no writes, path-jailed to the drive's
  extraction dirs. `query_graph` reuses graph_nav's node/neighbor accessors. Per-tool-result
  byte caps as in graph_nav (6 000 / 8 000) — a cap per *turn*, not a cap on the loop.
- **`note_finding` is the partial-results mechanism**: the agent records findings *as it goes*;
  a SIGTERM / wall-clock death / gateway outage composes the final `InvestigationReport` from
  notes accumulated so far instead of dying empty-handed (the graceful-partial doctrine, same
  as the timeout follow-up in the job-orchestration design).
- **No caps by default** — no step cap and no cost budget: a work with 300 endpoints must review
  all 300. The real bounds are a cooperative `cancel` and the agent's own coherence judgment; an
  optional `step_cap`/`deadline` is loop-termination insurance against a flaky model (off by
  default, config-tunable), never a cost budget. No token/cost accounting.
- **Grounding**: every finding cites `path:line-range` (or graph node id); citations validated
  against the workspace post-hoc, hallucinations dropped + counted, confidence downgraded —
  identical to graph_nav / narration grounding.
- **Downstream shape preserved**: network endpoints land in the KB as the same Finding shape
  `opine_network` produced (nothing downstream changes); the component map lands as a new KB
  section that `understand`/narration consumes as enrichment.
- **Stubbing**: `StubReasoner.investigate` returns empty; loop unit tests use pydantic-ai
  `FunctionModel` scripts (no network), same layering as today.

## 5. What stays deliberately separate

- **Re-eval judge stays independent** — it grades the analyst's honesty against the rubric;
  folding it into the analyst would be marking its own homework.
- **understand/narrate + enrich stay as consumers** of the analyst's report (folding enrich
  into the analyst is a possible later step, not this one).
- **No model-written code execution, ever, on untrusted inputs** — extraction tools invoke
  fixed module code paths with validated path arguments only.
- No multi-agent orchestration, handoffs, or planner-executor hierarchies — one analyst,
  session-looped, called by the deterministic pipeline.
- graph_nav.py stays on disk (its tools are reused); only its pipeline seam retires.

## 6. Rollout

1. `investigate.py` (nav + extraction tools, session loop, partial doctrine) + `INVESTIGATE`
   capability + `StubReasoner` extension + `FunctionModel` loop tests.
2. Pipeline cutover in one cut: analyst session loop replaces the round loop; plan / reflect /
   classify-probes / opine_network / identify retire from the pipeline (llm_judge + graph_nav
   modules linger on disk until the cutover proves out on the corpus).
3. Corpus run vs the old path's stored results (same rubric the re-eval judge uses; grade
   honesty — a flagged unknown is fine, a silent one fails). This is also where the WEB-JAVA
   degeneracy gets its answer: convergence by analyst selectivity instead of an importance
   threshold.
4. The run-graph-first idea lands *inside* the analyst: turn-0 orientation = entry candidates +
   top-ranked graph nodes; the all-members residual sweep stays deterministic and its
   "unreached by the run graph" flags feed the leads.

## 7. Build addendum (2026-07-19) — the long-term shape was built directly

Decided during the build (supersedes the §6 staging): skip the intermediate "investigate replaces
only opine_network" step and go straight to **the investigator is the analyst, extraction
becomes its tools**:

- **Extraction tools**: alongside the read-only navigation tools, the agent gets `unpack(member)`
  (the existing nested-archive/installer/disk-image bridge) and `deep_read(member)` (the existing
  `RoutingDeepReader` dispatch) — jail-validated member paths only, existing deterministic code
  paths only, structured `unavailable`/`error` results, never a raise out of the loop. Outputs
  land in the workspace/KB as today; the agent reads them via nav tools next turn.
- **Identification folds in**: the `InvestigationReport` carries the graph-nav `report` fields
  (what-it-is / runtime / entry chain / confidence / citations); the pipeline no longer calls
  `identify` (`graph_nav.py` stays on disk; its `graph_accessors` + `match_citation` +
  `score_entry_candidates` are reused by the investigator).
- **Pipeline**: intake → static core (quick-pass classify kept as cheap orientation) → run-graph
  build + deterministic deep-read → **analyst session loop** → understand/narrate → artifacts.
  The session loop is thin + deterministic: run one session; if it died or self-reported
  incomplete, AND wall-clock remains AND sessions < `investigate.max_sessions` (default 3),
  start a new session seeded with the prior (partial) report via `kb.investigation` in the
  prompt. No other gating. Wall-clock is checked between sessions and between agent turns.
- **Port shrink**: `Reasoner` = `classify` + `investigate`. The `plan`/`reflect` one-shots, their
  prompts, and the round loop retired; `enrich` mode's single think pass now runs one analyst
  pass. `llm_judge.py` stays on disk as a standalone primitive.
- **Catalog**: optional per-runtime `investigation_hints` (free text, generic, never
  artwork-specific) injected into the session's deterministic leads (populated for
  director / dotnet / web_html as examples).

## 8. Human-in-the-loop chat (2026-07-20) — the researcher is on the loop, not just the gate

The analyst runs autonomously but a human RESEARCHER (a conservator who may know the work
first-hand) can now converse with it WHILE it runs — the same open-world instinct as the
`_fallback` module: a human knows provenance the evidence can't carry (which of several launchers
is the real work, what a dead endpoint served, whether a bundled installer IS the artwork).
Deliberately NOT a blocking wizard — the analyst keeps working; the chat is an optional side
channel that steers it.

Two directions, both optional callbacks threaded exactly like `on_activity`/`cancel`
(`ports.Reasoner.investigate` → adapter → `run_investigation`), so headless/CLI/test runs are
unchanged when absent:

- **Pull — `ask_researcher(question)`**: a tool the agent uses SPARINGLY when a human plausibly
  knows something it cannot derive. It BLOCKS for the answer off the event loop (`asyncio.to_thread`,
  so the heartbeat + cancel stay live); a null answer (skip / no researcher / cancel) → the agent
  proceeds and flags an unknown, never a stall. The question is recorded as a note the instant it
  is asked (death-proof, like every finding).
- **Push — unsolicited guidance**: the researcher can chime in at any time. Guidance is drained at
  the per-turn checkpoint (rides the existing cancel poll) and surfaced as `researcher_guidance` on
  the very next tool result (plus an explicit `check_messages` pull), and recorded as a
  high-authority note. The system prompt tells the analyst to treat it as steering and reconcile it
  into the report.

**Transport** reuses the pg job store — no new service, the same rails as `cancel_requested` and the
`AWAITING_CONFIRMATION` confirm/resume pause. A `job_messages` table carries `analyst` questions and
`researcher` guidance/answers; the child (`run-job`) posts questions + drains the researcher's
unconsumed rows between turns (`store.drain_guidance` / `answer_for`, delivered once so a child
restart can't re-surface acted-on guidance). The web live view splits into a self-polling
`#live-body` (status + phase log + chat message log) and ONE stable `.chat-say` input rendered as a
sibling OUTSIDE the polled region — so the ~2s refresh never wipes what the researcher is typing or
steals focus (the first cut put the forms inside the poll target: text and focus were destroyed
every refresh, so nothing could be sent). The single input is auto-routed server-side (`POST /say`):
an ANSWER to the analyst's open question if there is one (unblocking `ask_researcher`), else
GUIDANCE. `#live-body` retargets the swap to `#status` on completion so the report card takes over.
The CLI `analyze` path wires `ask` to a TTY prompt; unsolicited guidance is the
web's job (a blocking CLI has no side channel). `ask` is bounded (heartbeat kept alive; falls
through to "no answer" well under the runner's job timeout) — an interactive chat needs the session
LIVE in memory, so it can't use the process-pausing `AWAITING_CONFIRMATION` pattern.

**Hardening (cross-model review pass, 2026-07-20):**
- **Cancel during a blocking ask** unblocks to a null answer, and `ask_researcher` re-runs the
  per-turn checkpoint immediately after the wait — so a cancel that lands mid-ask raises to a
  graceful partial instead of the agent finalizing that turn and slipping the stop.
- **Ask ceiling is short (5 min)**: the runner's hard timeout is wall-clock from job start and a
  killed child composes no partial, so the ceiling sits well under the side-car headroom — a single
  slow ask can't tip a nearly-spent budget over the timeout. (The general SIGTERM→partial gap on
  timeout kill is a pre-existing, separately-tracked limitation, not specific to chat.)
- **`answer_for` is one atomic claim** (`UPDATE … WHERE id = (SELECT … FOR UPDATE SKIP LOCKED)
  RETURNING`) so a transient orphan+rerun double-poller can't double-deliver; `drain_guidance` is
  already a single `UPDATE … RETURNING`.
- **Resubmit wipes `job_messages`** alongside `job_events`, so a rerun on the same `job_id` never
  inherits stale guidance or old Q&A.
- **Accepted limitation**: guidance/answers are consumed-on-read (at-most-once) — a hard child crash
  between the DB consume and delivery to the model drops that message; the researcher re-sends. This
  is the deliberate dedup tradeoff (the alternative re-surfaces guidance every turn).
