# Architecture

How `artwork-autopsy` turns an unknown born-digital artwork into a runnable proposal. This is the
system at a glance; the depth lives in [`DESIGN.md`](DESIGN.md) (what it does),
[`STRUCTURAL_LOOP.md`](STRUCTURAL_LOOP.md) (the run-graph loop),
[`ENGINEERING.md`](ENGINEERING.md) (how the code is built), and the
[`design/`](design/) corpus (runtime modules, detection ladder, arsenal, classifier + fingerprint,
the agentic-investigation design).

The same diagram renders on the web hub at `/about` (vendored Mermaid; the page reads this file's
first mermaid block) — it is the canonical picture of the pipeline and is kept accurate to the
current design.

## The system

```mermaid
flowchart TD
    %% ── INTAKE ──────────────────────────────────────────────
    upload["Intake<br/>zip / disc image / bundle<br/>(web · API · Postgres job store)"]
    human["Human context (conservator)<br/>declared runtime · host OS · year ·<br/>peripherals · intended behaviour"]
    upload --> classify
    human -. HUMAN-authority priors .-> classify

    %% ── CLASSIFY + DISPATCH ─────────────────────────────────
    classify["Reconciling classifier<br/>deterministic bytes &gt; HUMAN &gt; LLM fallback<br/>(FITS-style: surface conflicts, never silently resolve)"]
    classify --> preflight

    %% ── STEP 1.5 — preflight installer checkpoint (human-in-the-loop) ──
    preflight["STEP 1.5 · preflight checkpoint<br/>bundled runtime-installer detected? → PAUSE<br/>(AWAITING_CONFIRMATION), ask the researcher.<br/>never auto-rejects — an installer can BE the art"]
    preflight --> orient

    %% ── ORIENT + ANCHOR-AWARE SCOPE COLLAPSE ────────────────
    orient["ORIENT · entry point + work-vs-commodity<br/>deterministic bundle portrait (tree + PE metadata) →<br/>LLM judge decides the entry + partitions work from runtime;<br/>ambiguity surfaces as a researcher question (tagged note)"]
    orient --> collapse["anchor-aware opaque collapse<br/>drop the commodity bulk (bundled runtime trees), but<br/>KEEP the judged work members + entry (orient_keep_members)<br/>— a Unity launcher never vanishes with its engine"]
    collapse --> dispatch

    subgraph DISPATCH["Runtime-module dispatch (data-driven · runtime-catalog.yaml)"]
        direction TB
        declared["DECLARED runtime?<br/>match JobContext.runtime / KB → module.aliases"]
        detect["AUTO-DETECT (undeclared)<br/>layered ladder: ext → magic → container → embedded-string"]
        modules["matched modules = {director, java, quicktime, flash,<br/>vrml_x3d, native_pe, dotnet, classic_mac, web_html, dos, …}<br/>MULTI-MODULE: an artwork needs several at once"]
        fallback["_fallback (open-world AI)<br/>no module fired → flag needs-human,<br/>cheap LLM hypothesis, never a forced guess"]
        declared --> modules
        detect --> modules
        detect -. none matched .-> fallback
    end

    dispatch --> reader

    %% ── DEEP READER ─────────────────────────────────────────
    reader["RoutingDeepReader<br/>per-runtime decompilers, by node role"]
    reader --> rays["Director → ProjectorRays / Lingo"]
    reader --> jadx["Java → JADX / CFR"]
    reader --> ghidra["native PE → Ghidra (pyghidra-mcp)<br/>managed .NET PE → dotnet reader (ilspycmd), not Ghidra;<br/>every Windows PE gets a baseline runtime + deep-read"]
    reader --> other["Flash → JPEXS · QuickTime → MP4Box/ffprobe ·<br/>VRML → X_ITE · (system DLLs never decompiled)"]
    rays --> rungraph
    jadx --> rungraph
    ghidra --> rungraph
    other --> rungraph
    fallback --> rungraph

    %% ── RUN GRAPH + LAYERS ──────────────────────────────────
    rungraph["RunGraph<br/>typed nodes (entry/binary/runtime/data/config/network)<br/>+ edges (imports/reads/contains/connects)<br/>findings attach to nodes — no per-round dup"]
    rungraph --> layers

    subgraph LAYERS["host / guest / network — the 3-layer conservation axis"]
        direction LR
        host["HOST<br/>base OS/VM · arch ·<br/>display (CRT vs LCD)"]
        guest["GUEST<br/>runtime · deps ·<br/>entry point · launch"]
        net["NETWORK<br/>dead backends ·<br/>URLs · proxy/replay"]
    end

    layers --> AI

    %% ── ANALYST SESSION LOOP ────────────────────────────────
    subgraph AI["The analyst — agentic investigator (PydanticAI · LiteLLM aliases)"]
        direction TB
        leads["deterministic leads (turn 0)<br/>run graph + entry candidates · net_probe blocks ·<br/>content-scan · catalog investigation_hints"]
        agent["one investigator session (dedicated AGENT tier)<br/>nav: list_tree · grep_sources · read_slice<br/>graph: entry_candidates · top_by_rank · get_node · neighbors<br/>extraction: unpack · deep_read (existing deterministic code)<br/>note_finding accumulator · path-jailed · NO caps (cancel + coherence)"]
        sessions["session loop (≤ 3, deterministic)<br/>died / incomplete → new session seeded with the<br/>partial report composed from note_finding"]
        leads --> agent --> sessions
        sessions -. reseed .-> agent
    end

    AI --> report

    %% ── ARTIFACTS + HANDOFF ─────────────────────────────────
    report["IntakeReport → THREE ARTIFACTS<br/>① KB (md + JSON manifest, RAG-ready)<br/>② Runbook (host→guest→network steps + FLAGS)<br/>③ Suggestions (base-VM + tool set)"]
    report --> handoff["rvmc handoff<br/>KB → project OWUI as RAG context;<br/>human (AI-assisted) builds env + runs.<br/>run-and-observe lives THERE, not here"]

    classDef intake fill:#eef4fb,stroke:#2b5d8a;
    classDef guestc fill:#f3eefb,stroke:#6a3d8a;
    classDef netc fill:#fbf2e8,stroke:#8a5a2b;
    classDef out fill:#eef9f0,stroke:#1f7a3d;
    class upload,human intake;
    class host intake;
    class guest guestc;
    class net netc;
    class report,handoff out;
```

## Reading the diagram

- **Intake (+ human context).** A bundle arrives by web upload, REST API, or the job queue. A
  conservator can attach **HUMAN-authority priors** (declared runtime, host OS, year, peripherals,
  intended behaviour) — the things the bytes can't reveal. Precedence is always
  **DETERMINISTIC (from bytes) > HUMAN (conservator) > LLM_FALLBACK**.

- **Reconciling classifier.** Deterministic header/manifest parses own ground truth; a contradicting
  byte signal is a hard override of any human or LLM guess. Conflicts are **surfaced** FITS-style,
  never silently resolved.

- **Orient + anchor-aware scope collapse** (after the preflight checkpoint, before quick-pass/
  dispatch). A deterministic **bundle portrait** (file tree + the per-executable metadata
  `binary_parse` already extracted) is judged by an LLM (`domain/phases/orient.py`): it decides the
  **entry point** (LLM authority — it never overrides a deterministic one) and partitions
  **work vs commodity** members; genuine ambiguity surfaces as a researcher question (tagged note).
  The verdict feeds the **anchor-aware opaque collapse**: bundled-runtime subtrees are dropped from
  the analysis, but the judged work members + entry (`orient_keep_members`) always stay — so a work
  interleaved with its runtime (a Unity launcher + its authored assembly) is judged, not subtracted.

- **Runtime-module dispatch.** A runtime is an *expert module* (data in `runtime-catalog.yaml`), not
  a passive row. A declared runtime routes straight to its module; undeclared works fall through the
  **layered detection ladder** (ext → magic → container → embedded-string). Crucially this is
  **multi-module**: real artworks need several runtimes at once (a Java/QuickTime-for-Java work = Java + QuickTime;
  a sample work = HTML + Flash + Java + Pulse3D), so the dispatcher loads *all* matches and composes
  their analysis plans, env recipes, fidelity notes and dead endpoints.

- **RoutingDeepReader.** Per-runtime decompilers run only on the nodes the graph says matter, routed
  by node role: ProjectorRays/Lingo for Director, JADX/CFR for Java, Ghidra (pyghidra-mcp) for native
  PE, JPEXS/MP4Box/X_ITE for the rest. A **managed .NET PE routes to the dotnet reader**
  (ilspycmd, IL → C#), not Ghidra — the CLR flag in `binary_parse` decides; and **every Windows PE
  gets a baseline runtime finding + deep-read**. System DLLs are never decompiled.

- **Run graph + the host/guest/network 3-layer.** Findings attach to typed graph nodes (so per-round
  duplication collapses), and the graph projects onto marc's evmctl conservation axis — **host**
  (what it runs *on*), **guest** (what the work *is* + how it launches), **network** (what it *reaches
  out to*, usually dead). The whole report and runbook are organized along these three layers. The
  behaviour map adds **ANNOTATION nodes** (the artist's authored notes — the human hand in the code)
  and an **interaction map** (input handler → the effect it drives), built in `domain/behavior.py`.

- **The analyst — agentic investigator session loop**
  ([`design/agentic-investigation-design.md`](design/agentic-investigation-design.md)). One
  pydantic-ai agent (a dedicated **AGENT** tier — not the fast classifier the earlier stages use;
  the fast model ignored the mandatory network review) is seeded with the deterministic leads — run graph + entry
  candidates, net_probe blocks, content-scan capabilities, catalog `investigation_hints` — and
  maps the artwork's crucial parts itself: navigation tools (`list_tree`/`grep_sources`/
  `read_slice`, read-only + path-jailed), graph tools (reused graph_nav accessors), and
  extraction tools (`unpack`/`deep_read` — the agent *sequences* the existing deterministic
  extraction code, it never becomes an extractor). `note_finding` accumulates as it goes, so a
  SIGTERM / wall-clock / gateway death composes a partial `InvestigationReport` instead of dying
  empty-handed. It runs **unbounded by default** — no step cap and no token/cost budgets: a work with
  300 endpoints reviews all 300. The only bounds are a cooperative `cancel` and the agent's own
  coherence judgment (an explicit deadline is optional runaway-insurance, off by default); a
  died/incomplete session is retried (≤ 3) seeded with its partial report. This superseded the earlier
  plan → lenses → judge → replan round loop; deterministic facts still own ground truth, and
  done vs done-partial stays deterministically gated.

- **Open-world AI fallback.** When no concrete module fires, `_fallback` keeps the zoo tail open: the
  cheap LLM proposes a hypothesis, flagged `needs-human` at lowest authority — never a confident wrong
  answer.

- **IntakeReport + runbook → rvmc handoff.** The pipeline emits exactly **three artifacts** — KB,
  Runbook, Suggestions — and stops. Analysis-only: it never builds an environment or runs the work.
  In fleet mode the KB loads into an rvmc project's OWUI as RAG context and a human (AI-assisted)
  builds the environment and executes the runbook. **Run-and-observe happens there, human in the
  loop**, never here.

- **How the stages actually run.** `run_pipeline` declares the post-preflight sequence as a
  **`Phase` plan** (each phase names what it reads/writes) and hands it to the tiny
  `domain/orchestration/` engine: `validate_plan` proves read-before-write at build time,
  `run_plan` executes sequentially with a cancel checkpoint between phases.

## Where this lives in the code

| Stage in the diagram | Code |
|---|---|
| Intake + human context | `domain/context.py`, `api/`, `web/`, `cli.py`, `jobs/` (Postgres store + runner) |
| Reconciling classifier / detection | `runtime/dispatch.py` + `runtime/models.py` (`CatalogModule.matches`), `domain/enums.py` (`Authority`) |
| Orient + scope collapse | `domain/phases/orient.py` + `domain/scoping/` (portrait, anchors, opaque detector) |
| Runtime-module dispatch | `runtime/runtime-catalog.yaml` (data, 26 modules + `_fallback`) + `runtime/catalog.py` (loader/dispatcher) |
| RoutingDeepReader | `readers/routing.py` + per-runtime readers (`readers/{director,dotnet,flash,unity,java,hypercard,hyperstudio,amiga,source_code,ghidra}.py` + `readers/content_scan.py` fallback), HTTP side-cars |
| Run graph + 3-layer | `domain/runtime_graph.py`, `domain/graph/` (build/edges/metrics/projection), `domain/model/` (findings/layers/report) |
| The analyst | `ai/investigate/` (loop/leads/report/tools), `ai/pydanticai.py`, `ai/tiers.py`, `ai/prompts/` |
| Phase plan / orchestration | `domain/pipeline.py` (declares the `Phase` plan) + `domain/orchestration/` (`validate_plan`/`run_plan` engine) |
| Artifacts + handoff | `domain/kb.py`, `domain/runbook.py`, `report/` (artifacts/report_html/svg_render), `composition.py` |

> Ports-and-adapters throughout: the `domain/` core imports no framework. See
> [`ENGINEERING.md`](ENGINEERING.md).
