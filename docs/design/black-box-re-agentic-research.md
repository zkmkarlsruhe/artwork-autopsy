# Black-box RE + agentic understanding — research synthesis

**Status:** research · **Date:** 2026-07-31 · **Companions:** `agentic-investigation-design.md`,
`analysis-arsenal-design.md`, `cartography-roadmap-research.md`, `runtime-modules-design.md`

Five decorrelated research passes (all web-verified against primary sources) on how to make
`artwork-autopsy` *understand mechanics* better — with a deliberate push past the static
"understand-mechanics" work into **black-box / behavioral RE** and **net-new agentic loop
designs**. This doc synthesizes the five streams into the cross-cutting thesis and a ranked build
plan. The raw streams (with per-technique citations) are archived at the end.

Streams:
- **A — Agentic RE systems (loop architectures to steal).**
- **B — Black-box *dynamic/behavioral* RE (observe it running).**
- **C — *Active* black-box inference (poke it and watch).**
- **D — LLM decompilation quality + self-verification.**

---

## The thesis (where the five streams converge)

Four independent surveys land on the same three ideas. These are the strategy.

### 1. The differentiator is VERIFICATION, not more decompilers.
A hand-labelled CTF-agent failure study (BAR 2026, Ricerca Security) found **decompiler dependence is
low** — 20/24 tasks had identical outcomes with vs. without a decompiler; 3 were solved *only after
removing* it (misleading pseudocode). The dominant failures are reasoning-loop failures, taxonomized
W1–W4: training bias, **over-trust in observations (W2, the top failure)**, context rot on long runs
(W3), and plan-persistence (W4, won't abandon a losing plan). Stream D reaches the same place from the
decompilation side: the neural-decompiler field's verification oracle (recompile → run → diff) simply
**does not exist** for a 2003 Director projector, so it must be replaced by *deterministic-fact
reconciliation + forced line-level citation*. **Implication:** our runtime-routed side-car fleet
(Ghidra/ProjectorRays/JADX/FFDec/ilspy/AssetRipper) is table-stakes plumbing, not the edge. The edge
is a verification spine that refuses to let the analyst assert un-grounded structure.

### 2. autopsy uniquely owns a ground-truth oracle the whole RE field lacks — the running VM.
Every other agentic-RE system reasons over dead bytes. We have **rvmc revive + evmctl heartbeat + the
ready-snapshot** (`revert = resume 3–5s`). Three streams independently seize on this:
- **A** wants a *falsification loop* wired to a ground-truth oracle — we already own one (archive
  replay + the revived VM's observable behavior).
- **C** notes the ready-snapshot is exactly the cheap deterministic **reset** primitive that makes
  automata-learning and GUI-exploration tractable — the asset the verification/learning field normally
  can't get.
- **B** builds its whole dynamic layer on the running VM (differential execution, memory dumps, taint).

So the strategic move is to close the loop: **static understanding → hypothesis → verify against the
running VM**. This is also precisely the autopsy↔rvmc "static↔dynamic fusion" that
`cartography-roadmap-research.md` already named the north star.

### 3. The dynamic layer must be tiered agentless(outside-in) vs in-guest — half the corpus can't run an agent.
DOS / Win9x / Classic MacOS cannot host ProcMon, Frida, or apitrace. The planned dynamic baseline
(ProcMon + Frida) **structurally cannot reach the oldest, most fragile half of the corpus.** Only
outside-in techniques — differential execution (host framebuffer/disk/pcap diff), memory-dump
forensics, PANDA/TCG-plugin whole-system tracing, host-side fake-network — touch those guests. Tier the
dynamic pass by *feasibility axis*, not by tool.

---

## What this becomes: two new pillars on the existing analyst

autopsy today is a **static** understand-loop: deterministic extraction → run-graph → analyst reads
artifacts → narrates `understand.md`. The research says add two pillars:

**Pillar I — a verification spine** (grounds every claim against deterministic facts *or* the running
VM). Cheap, compounding, attacks W2/W3/W4 directly.

**Pillar II — a behavioral/dynamic layer** (produces a *reachable-state graph* — the behavioral twin of
the static run-graph — by observing and probing the running VM). This is the autopsy↔rvmc fusion.

---

## Ranked build plan

### Tier 0 — Verification spine (cheap, no new infra, highest ROI). Build first.

1. **Mechanical citation-grounding.** Every analyst assertion about flow/structure must carry a
   `[path:line-range]` (or `source_tool:offset/address`) citation. An interval-overlap verifier rejects
   any citation to lines/addresses the analyst never actually read before the claim enters the report.
   The cited work (arXiv 2512.12117) reports 100% precision / 97% recall catching hallucinations this
   way. No model, no GPU — a citation contract + an interval checker node in `investigate.py`. *Directly
   kills "analyst asserts unsupported structure," our recurring failure.* **[D]**

2. **Convergence / divergence / absence reconciliation.** After the analyst overlays flow, diff every
   claim against already-extracted deterministic facts (`kb.findings`: strings, imports, symbols, the
   real call graph, `recorded_endpoints`): **convergent** (backed by a fact) / **divergent**
   (contradicts a fact → reject or repair) / **absent** (no support → downgrade to hypothesis or send to
   the researcher). `cartography-roadmap-research.md` already specs this for graph *edges* — generalize
   it to all analyst claims. **[A, D; already half-planned]**

3. **Plan-churn / anti-persistence breaker.** A cheap meta-controller detects "same tool/approach, N
   iterations, no new evidence" and forces a strategy switch or escalates to HITL chat. Extends the
   existing no-tool-churn breaker from *tool*-churn to *plan*-churn. Kills W4's expensive death-spirals.
   **[A]**

### Tier 1 — Leverage the VM oracle (medium; uniquely ours).

4. **Falsification loop wired to the revival oracle.** Turn a claim ("endpoint E returns cast X"; "this
   Lingo handler drives the network call") into an auto-designed *refutation experiment*: drive the
   endpoint / replay the archived response / run the revived VM and check the observable. Feed
   refutations back instead of letting the analyst explain contradictions away. POPPER (arXiv 2502.09858)
   is the reference loop shape (experiment-design → self-critique → judge → execute). We already have the
   reflexion judge + revival contracts; net-new is the experiment-design step + a refute/confirm gate
   wired to the runner side-cars. **[A]**

5. **Differential / N-version execution.** Boot the same bundle under varied environments (period vs
   modern, varied clock/locale/hardware, network present vs absent) and diff *observable* outputs —
   framebuffer-hash/screenshots, file writes, registry deltas, pcap. **The only dynamic technique that
   works unmodified on DOS/9x/Classic Mac** (strictly outside-in). Measures significant-properties and
   environmental dependence (time-bombs, hardware-fingerprint, network dependence) — exactly the
   emulation-fidelity question a museum must answer — and plays to the LLM's screenshot/diff-reasoning
   strength. rvmc already boots the VMs; net-new is a framebuffer-capture + diff harness. **[B #1]**

6. **Volatility 3 on live QEMU RAM dumps.** `virsh dump` → Volatility 3 → the **ground-truth loaded
   module set + live sockets**. Agentless, near-zero build (venv), confirms/subtracts the static
   run-graph's dependency edges with no instrumentation. WinXP–11 + modern Linux (needs an ISF; not
   DOS/9x/Classic Mac). Best value-per-effort of the dynamic set. **[B #2]**

### Tier 2 — Understanding quality + context durability (medium).

7. **Persistent summary knowledge-graph + bottom-up summarization + Leiden clustering.** Two streams
   independently converge on bottom-up call-graph summarization (summarize leaf handlers/functions first,
   propagate summaries up the *deterministic* call graph — caller/callee summary consistency is a free
   divergence check; language-agnostic across Lingo/AS/Java/C#). Store the summaries as
   **per-node, FTS-queryable** memory (GhidrAssist's semantic-graph pattern) so the analyst
   re-references cheaply instead of re-reading raw evidence into a rotting context (kills W3). Run
   **Leiden** community detection over the graph — the clusters *are* the de-facto subsystems, which
   doubles as the standing **authored-artwork vs commodity-runtime scoping** signal. We already have
   pg + the run-graph + cartographer; this is mostly assembly. **[A #3+#4, D #3; Leiden already in
   cartography-roadmap]**

### Tier 3 — Active behavioral layer (medium-high; the genuinely novel capability).

8. **Vision-driven GUI exploration agent → reachable-screen graph.** A screenshot→act→observe loop that
   autonomously explores the running work and records a state-transition graph (nodes = distinct
   screens, edges = the action that caused each transition). For pixel-canvas Projector-class works
   (Director/Flash/generative) with no accessibility tree, a VLM agent is the *only* black-box way to get
   this. The reachable-screen graph is the **behavioral twin of the static run-graph** and the most
   conservation-legible artifact we could produce ("here is every screen a visitor can reach and how").
   Highest synergy with existing infra (VM control, snapshot-revert as the frontier reset, VNC, guest
   agent, LLM analyst, screenshots). Reuse content-prevalence hashing for screen dedup; LLM adjudicates
   semantic state-identity for generative screens where pixels never repeat. Do **not** port Android
   crawlers (accessibility-tree bound) — build the vision loop. **[C #1]**

9. **angr concolic, scoped to functions.** The one capability the entire baseline lacks: *find the input
   that reaches an un-observed state* — hidden scenes, dongle/licence checks, `if date > X` time-bombs,
   easter eggs a conservator would otherwise never trigger. Offline + arch-agnostic (works for old
   MIPS/PPC Mac too). The agent lifts a target address range from the static graph, sets `find=`/`avoid=`,
   runs `explore`, reports the solved input. Narrow-question-in, concrete-answer-out — the most natural
   agent tool of the set. **[B #3]**

10. **Protocol / format inference over WARC → rebuild dead servers.** For net.art with a dead backend:
    Netzob-style field alignment + FSM inference over surviving/wayback-recovered request-response pairs
    → the **message grammar + server-side state machine to build a responsive mock server** (not just
    replayed recordings). Turns the `wbc` replay backend from "records" into "responds." Pairs with the
    existing wayback specialist sub-agent. **[C #4]**

11. **LLM-orchestrated active automata learning (AALpy/TTT).** The rigorous core layered *on top of* #8:
    the GUI-exploration agent discovers the input alphabet + rough states; L*/TTT turns that into a
    minimized, conformance-tested Mealy machine — a *provable* spec of the work a migration can be
    conformance-tested against. The ready-snapshot = the reset the algorithm needs; the LLM = the
    mapper + equivalence-strategist that dissolves the two classic blockers. Highest research novelty
    (nobody has aimed model-learning at cultural-heritage interactive works). **[C #3]**

### Tier 4 — Targeted specialists (deploy per-artwork, not always-on).

- **FakeNet-NG / INetSim** — host-side responder for **non-HTTP/raw** network elicitation from dead
  net.art; works on any guest incl. DOS/9x. Companion to pywb. Low build. **[B #8]**
- **apitrace (incl. DirectDraw + Wine path)** — the only way to recover a generative/render work's
  actual visual logic (draw calls, shaders, textures). WinXP+/Wine only. **[B #4]**
- **PANDA taint2** (file/clock/MAC → tainted-branch/output) — "which environmental input is
  load-bearing." Whole-system, works on old guests. Slow. **[B #5]**
- **Spice86 (+ DOSBox-X heavy logging)** — DOS real-mode CFG + re-runnable model; deploy only for DOS
  artworks. **[B #7]**
- **DRAKVUF / LibVMI on KVM** — agentless ideal for anti-tamper/fragile guests, but **gate strictly to
  Win7/10 + profiled Linux** (the profile wall kills it on XP/9x/DOS/Classic Mac). High build. **[B #6]**
- **WinDbg TTD / rr.soft** — reverse-causality replay ("which write set this pixel?") where the guest
  supports it. Heavy traces; surgical use. **[B #9]**
- **aidapal / Ghidra-LLM renaming, gated** — readability on the C-from-Ghidra track only; recovered
  names stay **low-confidence hypotheses**, never citable facts. **[A, D]**

### Deprioritized (with reasons)
Neural decompilers as *tools* (LLM4Decompile/Nova/SLaDe/DIRTY/VarBERT/HexT5) — native-binary-only,
benchmark numbers contamination-inflated (best real function-name recovery ≈ 27 F1; summaries barely
above baseline, arXiv 2504.21803). Keep their *philosophy* (executability > text-similarity; pin the
LLM to a deterministic analysis), skip the models. Generic multi-agent role swarms (planner/reader/
tester) — mixed evidence; the *only* role split with strong support is the **independent verifier** as a
separate agent (already covered by Tier 0). GLADE-style input-grammar fuzzing — real but narrow
(structured-file-driven works only); defer.

---

## Sequencing logic

Tier 0 first — it's cheap, needs no new infra, and hardens the existing analyst against its worst
failure mode immediately. Tier 1 next — it turns the VM we already drive into the verification oracle
the whole field lacks (differential execution + memory dumps are low-build and universal/near-universal;
the falsification loop reuses reflexion + revival contracts). Tier 2 makes long runs durable and gives
scoping for free. Tier 3 is the new behavioral capability — start with the vision GUI-exploration agent
(the reachable-screen graph is the flagship deliverable), layer automata-learning on top once the
alphabet-discovery works. Tier 4 specialists are per-artwork tools, wired as `deep_read`-style routed
capabilities the analyst invokes on demand.

**Structural rule for the dynamic pass:** split every added dynamic technique by feasibility axis —
(a) **outside-in / agentless** (differential execution, memory dumps, PANDA, TCG plugins, FakeNet, VMI)
= the *only* thing that touches DOS/9x/Classic Mac; (b) **in-guest** (Frida, ProcMon, TTD, apitrace)
gated to WinXP+/modern-Linux where rvmc already lands an agent.

**Caveat to carry forward:** several 2026 arXiv IDs cited in the streams (HELIOS 2601.14598,
CrackMeBench 2605.10597, Agent4Decompile 2604.23940, the citation-grounding 2512.12117) sit past the
research model's training cutoff — fetched and read, but worth a human glance before any public citation.

---

## Appendix — raw stream summaries

The four streams' full per-technique writeups (mechanics, primary URLs, maturity, autopsy-fit, build
effort, ranked shortlists) are preserved in the research session transcript. Key primary sources by
stream:

- **A (agentic RE):** BAR 2026 failure taxonomy `ndss-symposium.org/wp-content/uploads/bar2026-58.pdf`;
  CrackMeBench `arxiv.org/pdf/2605.10597`; POPPER `arxiv.org/pdf/2502.09858`; GhidrAssist semantic graph
  `github.com/symgraph/GhidrAssist`; Buttercup/AIxCC `trailofbits.com/buttercup/`; auto-re-agent
  `github.com/Dryxio/auto-re-agent`; ReVa `github.com/cyberkaida/reverse-engineering-assistant`.
- **B (dynamic/behavioral):** DRAKVUF/LibVMI `drakvuf.com`; PANDA `panda.re`; QEMU TCG plugins
  `qemu.org/docs/master/devel/tcg-plugins.html`; angr `angr.io`; Volatility 3; apitrace
  `github.com/apitrace/apitrace`; Spice86 `github.com/OpenRakis/Spice86`; FakeNet-NG
  `github.com/mandiant/flare-fakenet-ng`; WinDbg TTD; rr.soft `github.com/sidkshatriya/rr.soft`.
- **C (active inference):** LearnLib `learnlib.de`; AALpy `github.com/DES-Lab/AALpy`; TTT paper;
  Netzob `netzob.org`; PULSAR; DroidBot/Fastbot2; Ensom "Revealing Hidden Processes"
  (`resources.culturalheritage.org/emg-review/volume-5-2017-2018/ensom/`) — the conservation prior-art
  that active instrumentation is accepted museum practice.
- **D (LLM decompile + self-verify):** citation-grounding `arxiv.org/html/2512.12117v1`; DecLLM
  `dl.acm.org/doi/10.1145/3728958`; DeGPT (NDSS'24); MALSIGHT `arxiv.org/abs/2406.18379`; empirical
  reality check `arxiv.org/abs/2504.21803`; FidelityGPT `arxiv.org/html/2510.19615v1`.
