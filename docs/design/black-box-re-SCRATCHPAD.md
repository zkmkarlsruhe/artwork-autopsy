# SCRATCHPAD — black-box RE + agentic understanding: findings + what to build

**For:** the next agent picking this up · **Date:** 2026-07-31 · **Branch:** `research/black-box-re-agentic`
**Full reasoning:** `docs/design/black-box-re-agentic-research.md` (5 web-verified research streams + thesis).
This scratchpad is the ACTIONABLE layer: the thesis in three lines, then **what is already built vs
net-new (checked against the code, file:line)**, then the ranked work with the exact seams to plug into.

---

## Thesis (three lines)

1. **Verification, not more decompilers, is the edge.** A CTF-agent failure study found decompiler
   dependence is low; the dominant failures are reasoning-loop failures (over-trust, context-rot,
   plan-persistence). Our side-car fleet is table-stakes.
2. **autopsy uniquely owns a ground-truth oracle the RE field lacks — the running VM** (rvmc revive +
   evmctl heartbeat + ready-snapshot reset). The move: static understanding → hypothesis → **verify
   against the running VM**. This IS the autopsy↔rvmc "north star" fusion from `cartography-roadmap`.
3. **The dynamic layer must tier agentless(outside-in) vs in-guest** — DOS/9x/Classic Mac can't run an
   agent, so ProcMon/Frida alone structurally miss the oldest half of the corpus.

---

## Reality check — checked against the code (do NOT rebuild these)

The research's "highest-ROI, build-first" tier (the verification spine) turns out to be **~70% already
implemented**. Verified 2026-07-31 against `src/autopsy/`:

| Proposed | Status | Where (file:line) | The remaining gap |
|---|---|---|---|
| Citation-grounding (reject uncited claims) | **BUILT** | `reason/investigate.py` `_citation_valid` :879, `match_citation` (graph_nav), hallucinated cites dropped+counted :1082 (`citations_hallucinated`); `understand.py` `_ground_citations` :328; `graph_refine.py` grounds every `map_*` call (drops ungrounded) | Grounding anchors to **node-id / path / member-basename**, NOT **line-range intervals**. Upgrade = interval precision, not a new system. |
| Plan-churn / anti-persistence breaker | **BUILT** | `investigate.py` `_STALL_FORCE_WINDOWS` :102, `stall_windows`→`force_finalize` :205, no-tool-churn detector :103, per-tool retry budget :108 | On stall it **forces finalize**; it does not **switch plan** or route to falsification/HITL. Small upgrade. |
| Independent-grader / reflexion loop | **BUILT (static only)** | `reason/reflexion.py` — `grade_recorded` :132, `recharacterize` :259, `escalate` :299, `eval_recorded_contracts` :356; consumed at `pydanticai.py:531` | Grades a revival-contract against **static evidence** only. Escalation verdicts `needs-runtime`/`needs-human` are **terminal labels** — nothing runs them. **This is the seam for the VM-oracle falsification loop.** |
| Run-graph cartographer overlay | **BUILT** | `reason/graph_refine.py` `run_graph_refinement` :179, grounded `map_node`/`map_endpoint`/`map_flow`; PageRank `domain/graph.py` `_pagerank` :596; Broder bow-tie `_reachability` :543; endpoint-provenance reclassify-after-overlay (commits 11a56d8/64db987) | Overlay only **GAINS** grounded edges. **No explicit convergence/divergence/absence diff report** (LLM edge vs deterministic edge). `cartography-roadmap` already flags this as "build first". |
| Provenance static-vs-observed tag | **BUILT (schema ready)** | `domain/behavior.py` `Provenance(source, from_finding, observed=...)` — `observed` already distinguishes `static` | The `observed` field is the hook a dynamic/runtime edge would set to `observed`. Nothing sets it yet. |

**Genuinely NOT built (greenfield) — confirmed by grep returning ZERO hits for**
`volatility|frida|procmon|angr|apitrace|drakvuf|panda|screenshot|vnc|framebuffer|pcap|automata|netzob|learnlib|differential`
`|leiden|louvain|community|cluster` across `src/autopsy/**.py`:

- **All of Pillar II** (dynamic/behavioral + active probing). autopsy is 100% static today; there is **no
  rvmc/runtime-feedback bridge** (the only "heartbeat" hits are the pg job-store, `cli.py:288`).
- **Leiden/community clustering** — PageRank exists, clustering does not.
- **Bottom-up call-graph summarization** — `understand.py:231` dumps the **whole `behavior_map` JSON** to
  the LLM in one shot; no leaf-first summarize-and-propagate.

---

## Ranked work (revised for what's already built)

### A. Finish the verification spine (small — the missing 30%). Do first.
- **A1. Line-range citations.** Extend `_citation_valid` (`investigate.py:879`) + `read_slice` so a
  citation carries `label:path:line-start-end` and the verifier confirms the range overlaps lines the
  analyst actually read. Interval overlap check. (Cited: arXiv 2512.12117, 100%/97% hallucination catch.)
- **A2. Convergence / divergence / absence report.** In `graph_refine.py`, after the overlay, diff the
  LLM's `map_flow` edges against the deterministic edges → three explicit lists (convergent / divergent /
  absent). Cheap post-hoc set comparison; turns the overlay from prose into an auditable artifact.
  (Already specced in `cartography-roadmap-research.md` Part 2 #1.)
- **A3. Plan-switch on stall.** When `force_finalize` trips (`investigate.py:356`), first route the
  stalled hypothesis to the falsification step (B1) or HITL chat before finalizing.

### B. Wire the VM oracle (medium — uniquely ours). The strategic play.
- **B1. Falsification loop off the `needs-runtime` verdict.** `reflexion.py` already produces
  `needs-runtime` + revival contracts carry `expected_response`/`response_use` (`investigate.py:474`).
  Net-new: when a claim grades `needs-runtime`, auto-design an experiment (drive the endpoint / replay
  the archived response / boot the revived VM) and check the observable, then feed refute/confirm back.
  Needs an **autopsy→rvmc experiment channel** (does not exist — greenfield seam). Set
  `Provenance.observed="observed"` on any edge the VM confirms.
- **B2. Differential / N-version execution.** Boot the same bundle under varied clock/locale/network/OS,
  diff framebuffer + file + pcap. **Only dynamic technique that works on DOS/9x/Classic Mac** (outside-in).
  LLM diffs screenshots. rvmc boots the VMs; net-new = capture+diff harness. Emits significant-properties.
- **B3. Volatility 3 on live RAM dumps.** `virsh dump` → ground-truth loaded-module set + live sockets;
  agentless, near-zero build; confirms/subtracts run-graph dependency edges. WinXP–11 + modern Linux.

### C. Understanding durability (medium).
- **C1. Bottom-up summarization + FTS node-summary store + Leiden clustering.** Replace the whole-map
  dump (`understand.py:231`) with leaf-first summaries propagated up the call graph (free divergence
  check). Store per-node summaries FTS-queryable (kills context-rot). Leiden clusters = de-facto
  subsystems = **authored-vs-commodity scoping for free**.

### D. New behavioral capability (medium-high — the flagship). Greenfield.
- **D1. Vision-driven GUI-exploration agent → reachable-screen graph** (behavioral twin of the static
  run-graph; the most conservation-legible deliverable). Ready-snapshot = frontier reset. Reuse
  content-prevalence hashing for screen dedup; LLM adjudicates semantic state-identity.
- **D2. angr concolic scoped to functions** — find the input that reaches a hidden state / unlock /
  time-bomb. Offline, arch-agnostic. Narrow-question agent tool.
- **D3. Protocol inference over WARC → rebuild dead servers** (Netzob + FSM); pairs with `wbc`.
- **D4. LLM-orchestrated automata learning (AALpy/TTT)** layered on D1's discovered alphabet → a provable
  Mealy-machine spec. Highest research novelty.

### Deploy-per-artwork specialists (Tier 4, wire as routed `deep_read`-style tools)
FakeNet-NG (non-HTTP network elicitation, any guest) · apitrace (generative/render draw-calls, WinXP+/Wine)
· PANDA taint2 (load-bearing-input, old guests) · Spice86 (DOS real-mode CFG) · DRAKVUF/LibVMI (gated
Win7/10) · WinDbg TTD / rr.soft (reverse-causality) · aidapal renaming (gated, low-confidence only).

### Deprioritized
Neural decompilers as tools (native-only, contamination-inflated benchmarks — keep the philosophy, skip
the models). Generic planner/reader/tester swarms (only the independent-verifier split has support —
already have it). GLADE input-grammar fuzzing (narrow; defer).

---

## Suggested sequence for the picking-up agent
A1→A2→A3 (days each, hardens what's shipping) → B1 (the oracle play; seam already half-there via
reflexion `needs-runtime` + revival contracts) → B3, B2 (low-build dynamic wins) → C1 → D1 (flagship) →
D4/D2/D3. Keep the AIxCC doctrine: deterministic scaffolding + cheap models in narrow gaps +
prove-before-report; do NOT grow a bigger free-roaming analyst.

## Caveat
Several 2026 arXiv IDs in the streams (HELIOS 2601.14598, CrackMeBench 2605.10597, Agent4Decompile
2604.23940, citation-grounding 2512.12117) sit past the research model's training cutoff — fetched+read,
but glance before any public citation.

## Open decisions for marc (not yet decided)
- Does the autopsy→rvmc experiment channel (B1/B2) live in autopsy, in rvmc, or a shared seam? (This is
  the pipeline boundary: autopsy=understand, rvmc=prove-it-runs. Falsification blurs it deliberately.)
- Start net-new capability at D1 (reachable-screen graph) or bank the cheap A+B wins first?
