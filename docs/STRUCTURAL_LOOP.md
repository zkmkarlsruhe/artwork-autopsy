# The structural loop — run-graph-driven targeted analysis

> **STATUS 2026-07-19.** The core concept here — **the run graph as external memory**, built
> deterministically, with findings attached to nodes — shipped and **lives on inside the
> analyst**: the investigator's graph tools (`entry_candidates` / `top_by_rank` / `get_node` /
> `neighbors`) are exactly this graph, queried mid-loop. What is **superseded** is the round
> choreography described below (steps 3 and 5: think-tier *rank + plan* and *reflect + replan*
> rounds) — replaced by the analyst session loop, where one agent navigates, extracts, and judges
> with the graph as its map — see
> [`design/agentic-investigation-design.md`](design/agentic-investigation-design.md).
> The deterministic parts (static-1, build-graph, targeted deep-read, graph→manifest synthesis,
> the graph-completeness done gate) remain the pipeline's spine as described.

Refines the pipeline in [`DESIGN.md`](DESIGN.md). Motivated by the first real run (native-GL-exe):
the flat static→think→reflect loop *reasoned about* structure but never *built* it — so it missed
that the entry `.exe` reads `params208.txt` (which holds the `192.168.122.1` endpoint), and it
re-emitted ~54 near-duplicate findings across reflect rounds. The fix is to make structure a
first-class object: **build a run graph, then read deeply only where the graph says it matters.**

## The idea (marc)

> Build a run diagram of the app, then read the most important files.

Broad-and-cheap first; **deep only on the nodes the structure makes important.** This is the
"ladder" the design always called for, and it maps 1:1 onto host / guest / network.

## RunGraph — the new first-class object

A directed graph of the artwork's components, accumulated into the `IntakeReport`.

- **Nodes** (typed by role): `entry`, `binary`, `dll`/`runtime`, `data`, `config`, `asset`,
  `archive`, `network`. Each node = a file/member (or an external endpoint) with its findings.
- **Edges** (typed by relation): `entry-of`, `imports` (PE/ELF → runtime libs), `reads`/
  `references` (a binary or config names another member — e.g. exe→`params208.txt`), `contains`
  (archive→member), `connects` (→ a `network` node).
- **Findings attach to a node id** → the per-round duplication collapses (a node accretes facts;
  it isn't re-reported).

## Revised pipeline

1. **static-1 (broad, unchanged):** unpack, format-ID, magika, tree, metadata → the file tree +
   base findings.
2. **build-graph (NEW, deterministic):** construct the RunGraph from the entry-point resolution +
   PE/ELF imports (pefile) + **cross-references** (filenames/paths/URLs found *inside* a member
   that match other members or look like endpoints — this is what links exe→`params208.txt` and
   surfaces the network edge) + archive containment.
3. **rank + plan (think):** the model gets the graph + tree + facts and **ranks nodes by
   importance**, emitting a prioritized read-list (the entry point, the files it reads, central
   data/config) + the plan. Deterministic facts still own ground truth; the model prioritizes.
4. **deep-read (NEW, targeted "round two"):** drain **every** important not-yet-read node to a
   fixpoint (relooping for references a read surfaces; `top_n` is only an optional per-round
   backstop, not a coverage gate — `domain/graph/metrics.py::deep_read_targets`), running DEEP tools:
   - **text/config** (`params208.txt`, READMEs, ini) → full content + **URL/endpoint extraction**
     → `network` nodes/edges. *(Fixes the missed endpoint.)*
   - **binary** (the entry `.exe`) → **Ghidra via pyghidra-mcp** (decompile/strings/imports/
     referenced resources) — the RE/MCP layer finally earns its keep. *(Follow-up unit.)*
5. **reflect + replan (unchanged shape):** but "done?" is gated on **graph completeness** — entry
   resolved, important nodes read, network edges resolved-or-flagged — not on prose self-grade.
6. **synthesis (falls out of the graph):** project the graph → the structured manifest —
   `layers.guest.dependency_graph` (the `imports`/`reads` edges), `layers.network.endpoints`
   (the `network` nodes), `suggestions.base_vm` (from the runtime nodes), `verdict`/`work_kind`.
   This is the synthesis step the flat loop never did.

## Artifact: the run diagram

The RunGraph is a **first-class deliverable** — emitted as structured JSON **and** a **Mermaid
diagram** in the KB bundle + the web report card. A real "how this artwork runs" picture for the
rvmc handoff and the human driver.

## What this fixes (from the native-GL-exe run)

- **Missed `params208.txt` endpoint** → the `reads` edge makes it a must-read; deep text-read
  surfaces the `192.168.122.1` URL into the network layer.
- **54 duplicate findings** → findings attach to nodes; no per-round re-emission.
- **Empty structured layers/suggestions** → projected from the graph (the synthesis).

## Build order

1. **Core structural loop** — RunGraph model + `domain/graph/build.py` builder + pipeline integration
   (build-graph phase, deep-read phase calling deep tools by node priority, findings-on-nodes,
   graph-completeness done-gate, graph→manifest synthesis) + the deterministic **text/URL
   deep-read** tool + the **Mermaid diagram** in the KB output. *(Done.)*
2. **Ghidra-MCP binary deep-read** — wire pyghidra-mcp as the deep-reader for OWN-`binary`/`entry`
   nodes (NOT system DLLs — the graph distinguishes them by role). *(Done.)*

## Tiered-analysis refinements (built on top — spec items 2–5)

- **Intake context + a `HUMAN` authority tier** — a conservator drops free text + structured
  hints (`host_os`/`runtime`/`year`/`peripherals`/`network_notes`/`intended_behaviour`, the
  Variable-Media intent capture, DESIGN §9.1). These are seeded as **HUMAN-authority Findings**
  across host/guest/network **before static-1** (`domain/context.py`) and flow into the think
  model's priors via the KB digest. Precedence: **DETERMINISTIC (from bytes) > HUMAN
  (conservator) > LLM_FALLBACK** — a PE header beats a hint; HUMAN owns what bytes can't reveal.
  Wired on CLI (`--context` / `--hint k=v`), API (`POST /jobs` + `/enrich`), and the web drop form.
- **static-1 over ALL members** — the cheap deterministic tools (format-ID/magika, hash, metadata,
  quick scan) run over **every unpacked member**, with a **cap+sample** above a budget that is
  **LOGGED** in `phase_trace` (never a silent truncation).
- **Type-routed quick pass (fast tier)** — routes by the deterministic magika `is_text`: TEXT
  members → a fast-tier `Reasoner.classify` quick-read; BINARY members → the cheap `binary_parse`
  (no LLM). Degrades gracefully (the `--no-llm` path is a no-op here, never a crash).
- **Type-routed deep-read** — at the `_deep_read_phase` seam, OWN-binary nodes go to the
  `DeepReader` (pyghidra-mcp via `pyghidra_mcp_url`) → strings/imports/referenced-resources →
  Findings that re-enter the next build-graph as edges. Guard: unset/unreachable side-car →
  a **flagged note**, never a crash. System libraries are never decompiled.
- **Synthesis gaps closed** — `suggestions.base_vm` is projected from the runtime/host nodes
  (Windows + OpenGL → a Win-XP-class base VM) and **deterministic `fidelity_risks`** are seeded
  (full-screen OpenGL → CRT-vs-LCD display risk; WINMM `timeGetTime` + GUI loop → timing risk), so
  base-VM picks and risks exist even in `--no-llm` mode.
