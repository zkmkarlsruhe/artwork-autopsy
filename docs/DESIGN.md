# Artwork Analysis Service — Design (PLAN ONLY)

> **STATUS 2026-07-19 — historical document.** This is the June 2026 plan, kept as the record of
> what was designed and why. Most of it shipped as designed: the standalone service (API + web UI
> over one engine), the ANALYSIS-ONLY boundary and the three artifacts (KB / Runbook /
> Suggestions), the deterministic static core, deterministic entry-point authority, the
> host/guest/network layers, tiered LiteLLM aliases behind ports-and-adapters, and the
> enrichment consumer. Two load-bearing parts were **superseded by later designs**:
>
> - **The job engine.** The arq/Redis queue planned here (later built as taskiq/Redis) was
>   replaced by a **Postgres job store + subprocess-per-job runners** (`autopsy/jobs/`;
>   `queue.py` and Redis are gone) — see
>   [`design/job-orchestration-design.md`](design/job-orchestration-design.md).
> - **The AI loop.** The Phases 0–5 alternating static↔AI pipeline (plan → targeted static →
>   reflect, plus the later one-shot judge) was replaced by the **analyst session loop**: one
>   pydantic-ai investigator with navigation / graph / extraction tools over the evidence
>   workspace, step-capped, sessions ≤ 3 with partial-report seeding. Today's pipeline: intake →
>   static core (incl. quick-pass classify orientation) → run-graph build → analyst session loop
>   → understand/narrate → enrich → artifacts — see
>   [`design/agentic-investigation-design.md`](design/agentic-investigation-design.md).
>
> Read the body below as history, not as a description of the current system.

**Status:** design / plan-only · **Date:** 2026-06-23
**Component:** **artwork-autopsy** — a **standalone, ANALYSIS-ONLY** service for born-digital artworks
**Primary client:** research-vm-controller (rvmc) — but the service stands alone.
**Models / MCP / framework:** see the companion catalog **[`docs/MODELS.md`](MODELS.md)** (referenced
throughout, not duplicated here).
**Scope:** drop in an artwork archive (a born-digital work + its assets/dependencies); the service
characterizes it through an **alternating static↔AI pipeline** and produces **three artifacts** — a
per-artwork **Knowledge Base** (RAG-ingestible findings), a **Runbook** (steps to set up + run the
work), and **Suggestions** (base-VM + tool set). It does **not** build environments, install
dependencies, or boot/run the artwork — that is rvmc's job, human-in-the-loop.

> **Revised 2026-06-23 #2 (stamp by coordinator).** Two changes on top of revision #1.
> **PART A — ANALYSIS-ONLY boundary (marc's correction):** artwork-autopsy is a pure
> **file → artifacts** service. It does **not** build environments, resolve dependencies to
> completion, or boot/run the artwork — automated env-build is too unreliable to automate and is
> **out of scope** (it's rvmc's job). Its deliverables are exactly **three artifacts** (KB / Runbook
> / Suggestions). The analysis loop's accumulating *"possible KB"* **is** the exported KB. Items
> static analysis can't resolve (packed code, silent degradation, dead backends, copy protection)
> become **runbook FLAGS** ("requires execution to resolve — verify in rvmc"), **not** an automated
> run-and-observe phase here. (§§ 1.4, 3, 6, 7 rewritten; no VM-booting added.)
> **PART B — verified research-sweep improvements folded in:** a first-class `fidelity_risk` note
> class (§6); **entry-point authority inverted** — deterministic header/manifest parse OWNS it, LLM
> is fallback only, a contradicting header is a HARD OVERRIDE (§§3, 4, 6); reflection "done?" gated
> on **deterministic corroboration**, not the model's self-grade, with explicit **replanning** + a
> no-progress circuit-breaker (§3); two field rules — never destroy the original, flag every guess
> (§§6, 10); **tiered widened ingest** — v1 fork-aware / disk-image-first + human Variable-Media
> intent capture; v2 flux imaging + live web-archive + §1201 gate (§§9, 10); tooling per
> `MODELS.md` — **PydanticAI** loop, open-first models, RE MCP servers (§§5, 4); and a field-gap
> note that automated runtime-behavior analysis is an **open gap** (§10). Revision #1 already made
> it standalone + pipeline-as-control-flow + two model tiers + pluggable LiteLLM/S3 +
> art-not-malware + enrichment-first. Research/tooling content + citations retained.

> This is a **plan**, not an implementation.

---

## 0. TL;DR

- **Standalone, self-contained service.** Its own container + compose stack, runnable and testable
  with **no rvmc infrastructure**. Two front-ends over one engine: **(a)** a simple **web UI** for
  manual/standalone use (disabled in fleet mode), **(b)** a **REST/HTTP API** for programmatic +
  AI-agent use. An **async job queue** decouples upload from processing. rvmc is merely one client.
- **The core control flow is an alternating static↔AI pipeline** (marc's loop, section 3):
  Intake → **Static round 1** (deterministic, fast, no LLM: unpack, file tree, Siegfried/magic/hash,
  Tika/exiftool/mediainfo/ffprobe, pefile/LIEF) → **Thinking pass** (deep model plans + finds the
  **entry point**) → **Static round 2** (plan-driven targeted extraction, fast model for light AI) →
  **Reflection** (done? or loop) → **Report**. Knowledge accumulates in a growing KB each round.
- **ANALYSIS-ONLY — it produces THREE artifacts, then stops.** No env-build, no dependency install,
  no booting the artwork (out of scope; rvmc's job). The deliverables:
  **(1) Knowledge Base** — the structured findings (file tree, formats, entry point, dependency
  picture, fidelity risks, provenance/citations) as **RAG-ingestible docs** (markdown + a JSON
  manifest);
  **(2) Runbook** — human/AI-followable steps to set up the environment + run the work, with explicit
  **FLAGS** for what only execution can resolve ("verify in rvmc");
  **(3) Suggestions** — base-VM + tool set.
  **Key continuity:** the loop's accumulating *"possible KB"* (its working memory) **is** the
  exported KB — the same structure, promoted to a deliverable.
- **Two model tiers**, LiteLLM aliases so they swap without code change — **`analysis/fast`** and
  **`analysis/think`** (+ vision/code tiers); models, MCP servers, and the agent framework live in
  **[`MODELS.md`](MODELS.md)** (open-first: Qwen3-30B-A3B fast, gpt-oss-120b / Claude Opus 4.8 think;
  framework **PydanticAI**). The LiteLLM endpoint is **pluggable** (fleet gateway or standalone) via
  one config switch (base_url + key).
- **Wrap the preservation canon, don't reinvent it.** Siegfried/PRONOM, JHOVE, Apache Tika,
  ExifTool, MediaInfo/ffprobe, pefile/LIEF, archive walk + RE MCP servers (pyghidra-mcp, radare2,
  binwalk — `MODELS.md §2`). Architecture mirrors **FITS** (run N tools → normalize → surface
  conflicts) and **Archivematica's FPR** (format → policy).
- **It's art, not malware.** Inputs are collection artworks, not hostile software — **no virus
  scanning by default** (optional, off). Sandboxing/isolation is for legacy-runtime **CVE hygiene**
  and **clean reproducible processing**, not threat mitigation. Binaries are *parsed, never
  executed* — good preservation practice (don't fire legacy installers mid-analysis), not a
  security control.
- **Entry-point authority is DETERMINISTIC.** A header/manifest parse OWNS the entry point (PE
  `AddressOfEntryPoint`, ELF `e_entry`, JAR `Main-Class`, `autorun.inf open=`, `package.json` main,
  `.desktop Exec=`); the LLM is only a **fallback + intent-disambiguator**, and a contradicting
  header is a **hard override**.
- **Two consumers of the one engine:** **(1)** artwork intake (the pipeline → 3 artifacts);
  **(2)** fleet tools-box **enrichment** — same engine over known catalog binaries to propose
  metadata (human reviews via stub→draft→reviewed→published). **Build enrichment first** (known
  binaries, lower risk, immediate payoff).
- **Handoff to rvmc:** the three artifacts go to an rvmc project; the **KB loads into the project's
  OWUI as RAG context**; a **human** creates the env and the rvmc AI — grounded in that KB — helps
  build it and execute the runbook. **Run-and-observe / verification happens there, human-in-the-loop.**

---

## 1. Goal, consumers & UX (drop archive → result)

### 1.1 Two consumers, one engine

The service exposes **one analysis engine** behind two entry points:

- **(1) Artwork intake** — the alternating static↔AI pipeline (section 3) over a dropped artwork
  archive. Produces the **three artifacts** (KB + Runbook + Suggestions, section 6). Analysis-only:
  it never builds an environment or runs the work.
- **(2) Fleet tools-box enrichment** — the *same* engine run over a known binary already in rvmc's
  tools-box catalog, to **propose its metadata** (`category`, `tool_class`, `handles_mime[]`,
  `handles_ext[]`, `browser_integration`, `completeness`, …; research 65). The model proposes; a
  human reviews via the existing `stub→draft→reviewed→published` workflow (`enrichment_status`).
  This is **lower-risk than artwork intake** (the binaries are known, in-catalog) and pays off
  immediately by filling the AI-resolvable registry — hence **build it first** (section 8).

### 1.2 The intake flow (standalone OR fleet — same engine)

```
                    ┌──────────────── Analysis Service (standalone container/stack) ──────────────┐
 web UI  ──drop──►  │  REST API  POST /jobs  (multipart archive  |  {source_uri})                  │
 (manual)          │      └─ store input (S3 if configured, else local)  →  enqueue job            │
 API   ──POST──►   │      └─ async workers run the pipeline (Phases 0–5)                            │
 (agent/rvmc)      │  GET /jobs/{id}        → status + live phase log (SSE/poll)                    │
                   │  GET /jobs/{id}/artifacts → KB (md+json) · Runbook (md) · Suggestions (json)   │
                   └────────────────────────────────────────────────────────────────────────────────┘
        ◄── live phase log: "static-1 done · 142 files, 3 unknown · think: entry point = PLAY.exe …"
        ◄── THREE ARTIFACTS:
            (1) Knowledge Base  — file tree, formats, ENTRY POINT (PLAY.exe), dependency picture,
                  fidelity risks, provenance/citations   → md docs + JSON manifest (OWUI/RAG-ready)
            (2) Runbook — ordered steps to set up + run the work; FLAGS: "copy-protection suspected —
                  requires execution to resolve, verify in rvmc"
            (3) Suggestions — base-VM: Windows XP (alt: Win98) · tools: shockwave-12.3.5.205,
                  quicktime-7.7.9 …
```

**rvmc is just an API client.** When embedded ("fleet mode"), rvmc's `/admin` (or a project intake
panel) POSTs the archive to the service's API, polls, and pulls the three artifacts; the
**service's own web UI is disabled** in this mode. When standalone, the web UI is the front-end and
anyone (another institute, a conservator on a laptop) can use it with no rvmc at all.

**Analysis-only — it never acts.** The service never spawns a VM, never installs anything, never
runs the artwork. It produces the three artifacts; in fleet mode they seed rvmc's project, where a
**human** drives env-build + execution (section 7). Governance: no surprise VM state, and no
unreliable automated env-build.

### 1.3 What the user sees (web UI, standalone mode)

1. **Drop zone** (drag-drop / file picker / paste a `source_uri`). Accepts `.zip`, `.7z`, `.rar`,
   `.tar.*` (via libarchive); large uploads chunked or referenced by URI/S3 key.
2. **Live phase log** — each pipeline phase + tool emits a one-line status (transparency is an
   Anthropic "Building effective agents" principle: show the planning/steps). The user watches it
   reason, round by round.
3. **Artifacts view** — the three deliverables (section 6): the KB (browsable tree + notes incl.
   **fidelity risks**, **entry point** highlighted), the **Runbook** (ordered steps + flags), and
   **Suggestions** (base-VM + tools).
4. **Buttons:** *Download artifacts* (KB md+json, runbook md, suggestions json), *Re-run deeper*
   (raises step/time/token budget). In fleet mode the rvmc UI adds *Create project from this analysis*
   (section 7).

---

## 1A. Governing principles

These cut across the whole design.

- **ANALYSIS-ONLY.** artwork-autopsy is a pure **file → artifacts** service. It does not build
  environments, resolve dependencies to completion, or boot/run the artwork. Automated env-build is
  too unreliable to automate and is **out of scope** — it is rvmc's job, human-in-the-loop.
- **MODIFY THE ENVIRONMENT, NOT THE ART (env-first, art-untouched).** Approaching a black-box
  artwork, we **never alter the artwork itself**; we build/adapt the *environment around it* — the
  "own the original, supply the runtime" pattern (ScummVM/OpenMW bring the engine, never touch the
  game assets). The **Runbook therefore describes ENVIRONMENT construction**, not art-patching.
  Patching the artwork itself is a **last-resort, explicitly-flagged deviation** in the runbook
  (`patch_art` flag with rationale), never the default. This is the operational form of the field
  rule *never destroy/alter the original*.
- **DETERMINISTIC OWNS GROUND TRUTH; AI ANNOTATES.** Header/manifest parses own the facts (entry
  point, dependencies, formats); the LLM plans, disambiguates intent, and writes prose — it never
  overrides a deterministic fact. A contradicting header is a **hard override** of any LLM guess.
- **FLAG EVERY GUESS; cite every fact.** Each KB/runbook claim carries evidence + a confidence;
  inferred-not-verified items are marked, and access-copy-vs-preservation-master is always stated.
- **REUSABLE APPROACH PLAYBOOK, not ad-hoc.** The *strategies* for cracking a black box are captured
  as a reusable, teachable **playbook** (section 3A) that also feeds the think-model as priors — so
  the method generalizes across artworks instead of being reinvented each time.

---

## 1B. The host / guest / network conservation model (the organizing axis)

artwork-autopsy characterizes each work — and **structures the KB, the report, and the runbook** —
along **marc's evmctl 3-layer conservation model (host / guest / network)**, the same three layers
along which rvmc intervenes downstream (so an artifact organized this way maps directly onto rvmc's
actions). *(Source: marc's evmctl 3-layer conservation model — see exhibition-vm-controller
`docs/architecture.md`.)*

| Layer | The substrate question | What analysis characterizes | What the runbook does | rvmc downstream |
|---|---|---|---|---|
| **1. Host / machine** | what does it run *on*? | base OS/VM, CPU/arch, hardware/peripherals, **display** (CRT-vs-LCD), resolution | pick + boot the base VM; set display/peripherals | host-level orchestration, snapshot/revert |
| **2. Guest / application** | what *is* the work + how does it launch? | runtime, plugins/dependencies, **entry point**, launch + behavior | install runtimes; mount art read-only; launch entry point | in-guest monitoring / watchdog |
| **3. Network / service** | what does it *reach out to*? | backends / servers / URLs (likely **dead**), protocols | proxy / stub / serve-from-archive the dead endpoints (wayback-cache-proxy) | network-level service replacement / conservation proxy |

This is a **real organizing principle**, not a tentative idea: every KB note, dependency, and runbook
step is tagged with its layer (`layer: host|guest|network`). The red-team's **dead-backend** failure
mode **is** the network layer; **`fidelity_risk`** items distribute across all three (display →
host; timing/latency → guest; live-service behavior → network). The runbook is ordered
**machine → application → network**.

---

## 2. Architecture — a standalone service

The service is its own deployable: an API + worker pool + queue + storage, shipped as a compose
stack that runs with **zero rvmc dependencies**. rvmc (or any other client) talks to it over the
REST API. The exact same image runs **standalone** (own web UI, own LiteLLM, local disk) or
**fleet-embedded** (web UI off, fleet LiteLLM + MinIO) — switched by config, not by code.

```
┌──────────────── analysis-service  (docker compose: api · worker · redis · [minio]) ───────────────┐
│                                                                                                    │
│  ┌── api  (FastAPI) ─────────────────┐     ┌── web UI (HTMX/Jinja) ──────────────────────────┐     │
│  │  POST /jobs            enqueue     │     │  drop zone · live phase log · report card        │     │
│  │  GET  /jobs/{id}       status/log  │◄───►│  ENABLED standalone · DISABLED in fleet mode      │     │
│  │  GET  /jobs/{id}/report report     │     │  (config: web_ui.enabled)                         │     │
│  │  POST /enrich  (tools-box binary)  │     └───────────────────────────────────────────────────┘    │
│  └───────────────┬───────────────────┘                                                              │
│                  │ enqueue (job id)                                                                  │
│         ┌────────▼─────────┐   pull jobs    ┌──────────────────────────────────────────────────┐    │
│         │ queue: Redis     │◄──────────────►│ worker(s)  — run the pipeline (Phases 0–5)        │    │
│         │ broker (arq)     │                │   static rounds: siegfried/jhove/tika/exiftool/   │    │
│         └──────────────────┘                │     mediainfo/ffprobe/pefile/lief  (parse-only)   │    │
│                                             │   AI rounds: LiteLLM (analysis/fast · /think)     │    │
│  ┌── storage (PLUGGABLE) ──────────────┐    │   accumulating KB → 3 artifacts (KB/Runbook/Sugg) │    │
│  │ S3 if configured  ──┐               │◄──►└──────────────────────────────────────────────────┘    │
│  │ else local disk     │ inputs,        │                 │ inference (OpenAI-compatible /v1)         │
│  │ (state/jobs/<id>/)  │ artifacts,     │                 ▼                                           │
│  └─────────────────────┘ reports        │     ┌── LiteLLM endpoint (PLUGGABLE) ───────────────┐     │
│                                         │     │ standalone: bundled LiteLLM (own key)          │     │
│                                         │     │ fleet:      point at fleet gateway (lab key)   │     │
│                                         │     │ aliases: analysis/fast · analysis/think        │     │
│                                         │     └─────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────────────────────────────────┘
                  ▲ POST /jobs (multipart) ─────────────  rvmc /admin  (one of many clients)
```

### 2.1 The four pluggable seams (one config file)

| Seam | Standalone default | Fleet-embedded | How |
|---|---|---|---|
| **Web UI** | enabled | **disabled** | `web_ui.enabled: false`; API still serves. |
| **LiteLLM** | bundled LiteLLM container (own models/key) | point at fleet gateway | `llm.base_url` + `llm.api_key` (OpenAI-compatible). Engine only ever uses **aliases** `analysis/fast`/`analysis/think`, so the backing models swap in the LiteLLM config, never in code. |
| **Object storage** | **local disk** `state/jobs/<id>/` | fleet **MinIO** (or a standalone MinIO) | `storage.s3: {endpoint,bucket,key,secret}` if set, else local. Holds inputs, extracted artifacts, reports. **Optional — degrade to disk gracefully** when no S3 configured. |
| **Job queue** | bundled Redis | fleet Redis (or its own) | `queue.redis_url`. |

**Job queue choice — recommend [arq](https://arq-docs.helpmanual.io/).** *(Superseded: shipped as
taskiq/Redis, then replaced by the Postgres job store —
[`design/job-orchestration-design.md`](design/job-orchestration-design.md).)* The work is
**async-I/O-heavy** (shell out to characterization binaries, await LiteLLM HTTP, await S3) and the
API is already FastAPI/asyncio. arq is **asyncio-native, tiny, Redis-only** — no separate result
backend, no Celery's threadpool/prefork weight, no RQ's fork-per-job (RQ is sync and fork-based,
awkward for an async pipeline). Justification: arq matches the runtime model (one event loop,
long-ish jobs with many awaits), ships retries + job timeouts + cron out of the box, and keeps the
standalone footprint to **one Redis** — the lightest fit. (Celery stays a drop-in alternative if a
deployment already standardizes on it; the queue is behind a thin `enqueue()`/`worker` seam.)

### 2.2 Execution isolation — for hygiene, not threat defense

Workers run the characterization binaries in a **contained worker process/container** for two
*preservation* reasons, **not** as malware defense (section: it's art, not malware):

1. **Legacy-runtime CVE hygiene** — when later phases touch deliberately-insecure legacy runtimes
   (Flash 32.0.0.371, old Java, Shockwave; research 10), keeping that work off any production host
   and **offline** is sound hygiene, independent of any "threat."
2. **Clean, reproducible processing** — a fixed image with pinned tool + PRONOM-signature versions
   makes a report **reproducible**: the same archive yields the same characterization.

**Binaries are parsed, never executed.** During analysis we read PE/ELF imports (pefile/LIEF,
`readelf -d`), never run the artwork, never run its installers, never `ldd` (which invokes the
loader). This is **good preservation practice** — you don't want a legacy installer firing during
characterization — stated as practice, not as a security control. The standalone container is a
plain worker; the optional fleet deployment can additionally reuse rvmc's hardened sandbox
(research 34) if a site wants stricter isolation, but the service does **not depend** on it.

### 2.3 rvmc integration (when embedded) — handoff + reuse map

rvmc consumes the **three artifacts** over the API. The pivotal wiring: the **KB loads into the rvmc
project's OWUI as RAG context**, and a **human** (helped by the rvmc AI, grounded in that KB) builds
the environment and executes the runbook — **run-and-observe lives there, not here.** Nothing below
is a *dependency of the service*; it's how the **rvmc client** consumes the artifacts:

| rvmc need | Existing rvmc/core piece | Source anchor |
|---|---|---|
| **Load KB as RAG context** into the project chat | OWUI per-project workspace + retrieval | PLAN.md §5; research 06 |
| Fleet inference gateway | LiteLLM `lab/*` aliases (alias-first) | PLAN.md §5; research 06 §5 |
| Fleet object storage | MinIO / GARR-Cubbit S3 | PLAN.md §6 |
| Hand the archive in / store it | `UploadStore`, `controller.add_upload` | `rvmc/controller.py:164,1671` |
| Resolve runtime → catalog tools (Suggestions) | `Tool` w/ `handles_mime[]`,`handles_ext[]`,`os_compat[]`,`tool_card` | `vmctl_core/tools.py`; research 65 |
| Base-VM taxonomy for the pick | `OS_TAXONOMY`, `BaseImage.os`, `GuestOSRegistry.for_os` | `vmctl_core/tools.py`; `vmctl_core/guestos/registry.py` |
| Enrichment write-back (review workflow) | `enrichment_status`, `history[]` events, `ToolPatch` | research 65 §C; `vmctl_core/tools.py` |
| Expose engine tools to OWUI/Continue too (optional) | aggregating FastMCP server | `rvmc/mcp_tools.py:build_mcp`; research 06 §4 |

> **Optional MCP facet (fleet only).** If rvmc wants the *same* characterization tools available to
> its OWUI chat and in-IDE Continue, the service's tool layer can *additionally* be surfaced as
> `analyze_*` MCP tools on rvmc's existing `build_mcp` aggregation (research 06) — one tool library,
> more consumers. This is a fleet convenience, **not** how the standalone service runs its own
> pipeline (the engine calls the tools directly, in-process in the worker).

See **§1B** for the host/guest/network conservation model that organizes the KB, report, and runbook
— it is the same model rvmc intervenes along downstream, so artifacts produced along it map directly
onto rvmc's actions.

---

## 3. The core control flow — the static↔AI pipeline

> *Superseded 2026-07-19: the alternating plan/reflect rounds were replaced by the analyst
> session loop — [`design/agentic-investigation-design.md`](design/agentic-investigation-design.md).
> The deterministic static core, entry-point authority, and the accumulating-KB idea live on.*

This is **the** engine. It alternates **STATIC rounds** (deterministic, fast, no/low LLM) with **AI
rounds** (plan / reflect), with a **growing knowledge base (KB)** carried across rounds — each round
reads the accumulated KB and writes more into it. This is the explicit loop marc specified.

### 3.1 Why this shape (grounded in the web research)

The alternating static↔AI structure realizes three established patterns where each fits best:

- **Deterministic-bulk + AI-on-top.** The static rounds run the *deterministic* characterization
  (Siegfried over every file, etc.) with **no LLM at all** — cheap, exhaustive, reproducible. The AI
  rounds spend tokens only on **planning, entry-point reasoning, and reflection** over the digest.
  This is the cost discipline of **plan-and-execute** (small/no model for the mechanical steps, the
  reasoning model reserved for planning/synthesis —
  https://www.langchain.com/blog/planning-agents) and Anthropic's **augmented-LLM + routing**
  workflows (https://www.anthropic.com/research/building-effective-agents).
- **Thinking pass = plan-and-solve.** Phase 2's deep model "first understands the problem and
  devises a plan, then carries it out" — the plan-and-solve pattern (Wang et al., ACL 2023 —
  https://arxiv.org/abs/2305.04091), here producing both a *plan for round 2* and the **entry-point
  hypothesis**.
- **Reflection loop = Reflexion / evaluator-optimizer.** Phase 4 has the agent verbally reflect on
  rounds 1–3 (what's still unknown? entry point found? confidence?) and decide DONE-or-loop —
  verbal self-critique that improves the next round without retraining (Reflexion, NeurIPS 2023 —
  https://arxiv.org/abs/2303.11366 · Anthropic evaluator-optimizer —
  https://www.anthropic.com/research/building-effective-agents).
- The AI rounds read the **KB digest** (file tree + facts), never raw bytes — let the engine
  grep/slice big files rather than dumping them into context (Anthropic Agent SDK —
  https://www.anthropic.com/engineering/building-agents-with-the-claude-agent-sdk).

The escalate-only-where-warranted economics are the **LLM cascade / FrugalGPT** idea (cheap pass
first, spend on the hard parts; arXiv:2305.05176 — https://arxiv.org/abs/2305.05176) — here
expressed as static-first rounds + a two-tier model split (`analysis/fast` vs `analysis/think`).

### 3.2 The phases (state, what runs, which model)

```
┌── PHASE 0 ─ INTAKE ────────────────────────────────────────────────────────────────────────┐
│ archive arrives (web upload | API POST | source_uri) → stored (S3 if configured, else disk) │
│ → job enqueued (Redis/arq). Worker picks it up.                                              │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
            ▼
┌── PHASE 1 ─ STATIC CHARACTERIZATION  (deterministic · fast · NO LLM) ──────────────────────┐
│ unpack (FORK-AWARE; see §9) → build the FILE TREE; per member:                                │
│   siegfried (PUID/MIME/basis/warning/ext_mismatch) + libmagic + sha256 + size;               │
│   archive-of-archives recursion; metadata (Tika /rmeta, exiftool, mediainfo, ffprobe);       │
│   binary/dependency PARSE (pefile/LIEF imports, readelf -d) — never executed.                │
│   ENTRY-POINT EXTRACT (authoritative): PE AddressOfEntryPoint, ELF e_entry, JAR Main-Class,  │
│     autorun.inf open=, package.json main, .desktop Exec=  →  this OWNS the entry point.       │
│ OUTPUT: file tree + a structured bag of gathered facts = the initial KB ("possible KB" —      │
│         this IS the deliverable KB, just earlier in its life).                                │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
            ▼  (KB v1 — incl. deterministic entry point if found)
┌── PHASE 2 ─ THINKING PASS  (model: analysis/think) ────────────────────────────────────────┐
│ present the file tree + ALL gathered static facts + the approach playbook (§3A) as priors:    │
│   • DEVELOPS A PLAN: what to unpack next, which members to probe, with which tool;            │
│   • entry point: if Phase 1 found one deterministically, the model ONLY disambiguates intent  │
│     (which of several launchers is "the work") — it MUST NOT override the header. If none was  │
│     found, the model proposes a FALLBACK hypothesis, clearly marked low-trust.                │
│   • forms hypotheses about work-kind, runtime, candidate base-VM.                             │
│ OUTPUT: a plan + (disambiguated|fallback) entry point + hypotheses written into the KB.       │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
            ▼  (KB v2 + plan)
┌── PHASE 3 ─ STATIC ROUND 2  (plan-driven · fast · light AI = analysis/fast) ───────────────┐
│ execute the plan: targeted unpack/extraction + fast processing on the ENTRY POINT and the    │
│ flagged members (deeper JHOVE validate, deeper Tika, strings scan, manifest parse,           │
│ nested-archive descent, RE-MCP decompile of packed/obfuscated binaries). The FAST model      │
│ handles light AI steps (classify a member, summarize a manifest). Gather more facts → KB grows.│
│ Any new header fact HARD-OVERRIDES a prior LLM guess (entry point, deps).                     │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
            ▼  (KB v3)
┌── PHASE 4 ─ REFLECTION  (model proposes · DETERMINISTIC gate decides) ─────────────────────┐
│ the model critiques rounds 1–3 (what's still unknown?), but "DONE" is NOT its self-grade.    │
│ DONE requires DETERMINISTIC corroboration:                                                    │
│   ✓ entry point resolved by a header/manifest (not just an LLM hypothesis), AND               │
│   ✓ the dependency graph is closed (every needed lib/runtime identified or explicitly         │
│     flagged "requires execution to resolve"), AND                                             │
│   ✓ the plan's probes all ran (or were budget-capped).                                        │
│ Else → REPLAN: reflection may INVALIDATE + REGENERATE the plan (not just loop the old one)    │
│        → back to Phase 2/3 with the richer KB.                                                 │
│ CIRCUIT-BREAKER: if kb.unchanged() across a full round → stop looping (no-progress).          │
│ Bounded by max-rounds / time / token budgets (§3.3) → graceful partial on exhaustion.         │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
            ▼  (loop ↺ to Phase 2/3, or fall through when gate passes / budget / no-progress)
┌── PHASE 5 ─ OUTPUT: the THREE ARTIFACTS  (model: analysis/think) ──────────────────────────┐
│ promote the accumulated KB → the deliverable KB (md docs + JSON manifest); compose the        │
│ RUNBOOK (env-construction steps + FLAGS for execution-only unknowns) and SUGGESTIONS          │
│ (base-VM + tool set). ARTIFACTS, never actions. status: done | done-partial.                  │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Entry-point authority is inverted (Part B #2).** The deterministic header/manifest parse in
Phase 1 **owns** the entry point — the LLM is a **fallback + intent-disambiguator only**, and a
contradicting header is a **hard override**. This avoids the failure mode where the model invents a
plausible-but-wrong launcher. For born-digital art the *launch file* determines runtime and base-VM
more than any single format does — EaaSI/UVI's lesson that format alone is ambiguous and the
*interaction application* is what counts (https://www.softwarepreservationnetwork.org/eaasi/).

**Reflection is gated, not self-graded (Part B #3).** "DONE" is decided by **deterministic
corroboration** (entry point resolved by a header, dependency graph closed), not the think-model's
own confidence — documented Reflexion confabulation (a study where 0/121 self-reflections found the
right target) means the model's self-grade can't be the verifier. **The static rounds ARE the
external verifier.** Reflection can **replan** (invalidate + regenerate, not just loop) and a
`kb.unchanged()` **circuit-breaker** stops dead-end looping.

**The "possible KB" IS the deliverable KB (Part B continuity).** The loop's accumulating working
memory is the same structure the service exports in Phase 5 — promotion, not re-derivation. Nothing
is recomputed for output; the KB simply graduates from working state to deliverable.

### 3.3 Termination & guardrails (the loop must be bounded)

Iterative agents carry compounding-error and runaway-cost risk; bound the Phase 4 loop with layered
controls (Anthropic *Building effective agents*; agent-loop guardrail literature —
https://datasciencedojo.com/blog/agentic-loops-explained-from-react-to-loop-engineering-2026-guide/ ·
https://relayplane.com/blog/agent-runaway-costs-2026):

| Guardrail | Value (default, config) | On hit |
|---|---|---|
| **Deterministic DONE gate** | entry point header-resolved AND dep graph closed AND probes run | only then may the loop terminate "done" (else replan) |
| **Max rounds** (Phase 2↔4 loops) | 3 | force Phase 5, `done-partial` |
| **Max probes / round** (Phase 3) | 15 flagged members, ranked | defer the rest, note in KB |
| **Token / cost budget** | per-job ceiling on the `analysis/*` key | budget-pressure message → jump to Phase 5 |
| **Wall-clock timeout** | 10 min/job (config) | circuit-break → `done-partial` |
| **No-progress circuit-breaker** | `kb.unchanged()` across a full round | stop looping → Phase 5 |
| **Reflection retry cap** | bounded by Max rounds | accept best KB, flag `confidence: low` |

**Graceful degradation:** budget exhaustion yields **partial artifacts with a confidence flag**,
never a crash — Phase 5 always emits from whatever the KB holds. A **budget-pressure** system message
is injected as the token budget runs low so the model wraps up and writes the artifacts instead of
spending the last steps on more probes (iteration-budget-pressure pattern —
https://github.com/NousResearch/hermes-agent/issues/414). The static rounds carry the deterministic
bulk, so even a 0-AI-round fallback (Phase 1 → Phase 5) still produces a useful format/tree KB.

### 3.4 Pipeline skeleton (pseudo)

```python
def run_pipeline(job):
    kb = phase1_static(job)                    # unpack(fork-aware) + identify/meta/binparse + ENTRY
                                               # POINT from headers (authoritative)  — NO LLM
    for _round in range(MAX_ROUNDS):
        plan = phase2_think(kb, playbook=PLAYBOOK, model=THINK)   # plan; entry pt = disambiguate|fallback
        kb = phase3_static_round2(kb, plan, model=FAST)           # targeted static + light AI;
                                                                  # header facts HARD-OVERRIDE LLM guesses
        kb, replan = phase4_reflect(kb, model=THINK)              # model proposes; gate below decides
        if deterministic_done_gate(kb):        # entry pt header-resolved AND dep graph closed AND probes ran
            break
        if budget.exhausted() or kb.unchanged():   # circuit-breaker
            break
        # else: replan invalidates+regenerates the plan, loop again
    return phase5_artifacts(kb, model=THINK)   # KB (md+json) + Runbook (md) + Suggestions (json)
```

### 3.5 Same engine, enrichment mode

Fleet tools-box **enrichment** (consumer 2) reuses Phases 1–2 + 5 with a different target and
output: Phase 1 characterizes a **known catalog binary**; a single think pass proposes the catalog
fields (`category`, `tool_class`, `handles_mime[]`, `handles_ext[]`, `browser_integration`, …);
Phase 5 emits an **`EnrichmentProposal`** instead of the three artifacts. No deep loop is needed (the
binary is known and bounded), so enrichment is cheaper and is the **first thing to build**
(section 8).

---

## 3A. The black-box approach playbook (reusable strategies)

So the method is **reusable and teachable**, not reinvented per artwork, the *strategies* for
cracking an unknown work are captured as a versioned playbook. It serves two roles: documentation
for conservators, and **priors fed to the think-model** in Phase 2 (a strategy library it pattern-
matches the file tree against). Each entry: a **trigger** (what in the KB activates it) and a
**move** (what to do / what to write into the runbook). All moves obey **env-first, art-untouched**.

| Strategy | Trigger (from the KB) | Move |
|---|---|---|
| **Format → runtime matching** | known PUID/MIME with a known player (Flash/Director/VRML…) | name the runtime; (fleet) resolve to tools-box rows; runbook installs the *runtime*, not the art |
| **Autorun / entry-point reading** | `autorun.inf`, projector `.exe`, JAR `Main-Class`, `index.html` | deterministic entry point (§3); runbook launches *that* |
| **Supply-the-engine** | open assets + a re-implementable engine exists (ScummVM/OpenMW/Ruffle/DirPlayer) | bring the engine to the original assets; **never touch the assets** — the cleanest env-first move |
| **Fork-aware / disk-image-first** | Mac OS 9 / HyperCard / resource-fork carriers; PRONOM blind here | preserve the resource fork (don't zip-flatten it); treat as disk image; runbook notes Classic env |
| **Dependency closure** | PE/ELF imports list libs/runtimes | resolve each to a provisioning step; any unresolved → runbook FLAG "requires execution to resolve" |
| **Packed/obfuscated** | high-entropy sections, packer signature | RE-MCP decompile (pyghidra/radare2, `MODELS.md §2`) to read intent; if still opaque → runbook FLAG |
| **Dead-backend / network dependency** | embedded URLs, server calls (`scan_strings`) | runbook FLAG: provision a capture/replay or Wayback proxy in rvmc; note "dead-soon, capture early" |
| **Copy-protection suspected** | CD-checks, dongle strings, odd disc geometry | runbook FLAG "requires execution to resolve" + (v2) flux-imaging note — **do not** attempt a crack here |
| **Fidelity-defining properties** | frame-rate-sensitive, CRT-look, latency-critical, networked | record as `fidelity_risk` (§6); runbook tells the rvmc operator what to watch when running |
| **Patch-the-art (LAST RESORT)** | nothing above resolves it without altering the work | explicit `patch_art` runbook flag + rationale; **never** the default; original stays untouched on disk |

The playbook is data (a YAML/JSON the think-model reads), so it grows as conservators learn new
black-box patterns — the approach compounds instead of resetting each artwork.

---

## 4. The characterization tool set

The engine calls these **in-process in the worker** (no MCP needed for the service's own pipeline;
the optional fleet MCP facet of section 2.3 can re-expose them). Each wraps a preservation binary
and returns **normalized JSON** — the wrapper smooths the inconsistent typing across tools
(MediaInfo all-strings, ffprobe fraction-strings, JHOVE's single-file-JSON quirk). The design
mirrors **FITS**: many tools → one normalized model → conflicts **surfaced, not silently resolved**
(https://github.com/harvard-lts/fits). Which phase each runs in is noted.

| Tool | Wraps | Phase | Output (normalized) |
|---|---|---|---|
| `unpack` | libarchive / `zipfile` / 7z (**fork-aware**, §9) | 1, 3 | file tree: path, size, is_dir, exec-bit, **resource-fork preserved**, nested-archive flag; extracts to job workspace |
| `identify` | **Siegfried** (`sf -json -z -hash sha256`) + python-magic fallback | 1 | per file `{puid, format, version, mime, basis, warning, ext_mismatch, sha256}` (Siegfried fields verbatim — https://github.com/richardlehane/siegfried) |
| `extract_meta` | **Apache Tika** `/rmeta/text` (containerized) | 1, 3 | recursive `[{embedded_path, Content-Type, metadata, text}]` — the one tool that walks the archive tree (https://tika.apache.org) |
| `media_info` | **MediaInfo** + **ffprobe** | 1, 3 | tracks[]: codec, container, duration, w×h, fps, sample rate, bit depth (https://mediaarea.net/MediaInfo · https://ffmpeg.org/ffprobe.html) |
| `exif` | **ExifTool** `-json -G -a` | 1, 3 | `{Group:Tag}` map incl. **creating-application** (an entry-point clue), GPS, thumbnails (https://exiftool.org) |
| `validate` | **JHOVE** (per file, JSON handler) | 3 | `{format, version, status(well-formed/valid), profiles[], messages[]}` — once-per-file to dodge the multi-file JSON bug (https://github.com/openpreserve/jhove) |
| `binary_parse` | **pefile** + **LIEF** (parse-only) | 1, 3 | `{format, machine, imports[](dll→funcs / DT_NEEDED sonames), exports[], sections[], is_dotnet, subsystem}` — deps WITHOUT executing (`readelf -d`, never `ldd`) (https://lief.re · https://github.com/erocarrera/pefile) |
| `dvd_ifo` | pure-python IFO walker + VM command decode | 1, 3 | DVD-Video VMG/VTS identity (titles/chapters/PGCs/menu languages), navigation-program **behavior verdicts** (aleatoric rnd branching, self-loops, infinite stills), VOB NAV-pack button scan — the interactivity a stream-level probe can't see |
| `entry_point` | header/manifest parse (**authoritative**) | 1 | PE `AddressOfEntryPoint`/subsystem, ELF `e_entry`, JAR `Main-Class`, `autorun.inf open=`, `package.json` main, `.desktop Exec=` → the entry point the LLM may **not** override |
| runtime dispatch (`runtime/dispatch.py`, catalog-driven) | ext + magic + container + embedded-string ladder over `runtime-catalog.yaml` | dispatch phase | runtime/interpreter signals: shebang, .NET (`BSJB`), Java (`CAFEBABE`), SWF (`[FC]WS` → Ruffle), Director (`XFIR`/`RIFX` → DirPlayer), console/ROM magic, dep manifests |
| `decompile` *(MCP)* | **pyghidra-mcp / radare2-mcp / binwalk** (`MODELS.md §2`) | 3 | decompiled functions, strings, structure for **packed/obfuscated** binaries — read intent without executing |
| `scan_strings` | strings + regex scan | 3 | embedded URLs / absolute paths / launch refs → **portability**, **dead-link / Wayback** and **network-dependency** notes (preservation concerns, not threat IOCs) |
| `resolve_toolbox` *(fleet)* | rvmc tools-box catalog query | 5 | candidate `Tool`s ranked via `handles_mime`/`handles_ext`/`os_compat`/`relations` + their `tool_card` (research 65 — `vmctl_core/tools.py`) |
| `suggest_base_vm` | OS-taxonomy mapping | 5 | ranked base-VM list over `OS_TAXONOMY` / guest-OS labels, with rationale |

Notes:
- **The entry point is deterministic, not an LLM hypothesis (Part B #2).** `entry_point` (Phase 1)
  **owns** it from headers/manifests; the think-model only disambiguates *intent* when several
  launchers exist, and a header **hard-overrides** any LLM guess. This is the design's answer to
  "format alone is ambiguous" (EaaSI/UVI) without trusting the model to invent the launcher.
- **MCP RE servers** (`decompile`) are consumed via the **PydanticAI** loop's native MCP support
  (`MODELS.md §2`, §3) — pyghidra-mcp (headless Ghidra), radare2-mcp, binwalk, filesystem. These run
  in Phase 3 on flagged packed/obfuscated members; the rest of the tool set is in-process.
- **Parse, don't execute** — `binary_parse`/`decompile` read statically; never `ldd`, never run the
  artwork or its installers. **Good preservation practice** (don't trip a legacy installer mid-
  characterization), not a security control. Same for `scan_strings` (portability/dead-link, not
  malware-IOC).
- `resolve_toolbox` is **fleet-only** (it reads rvmc's catalog). Standalone, the Suggestions stop at
  "needs Director/Shockwave + QuickTime 6" without resolving to specific catalog rows; `suggest_base_vm`
  still works from the OS taxonomy alone.

---

## 5. Model tiers, framework & inference wiring

> **Catalog lives in [`MODELS.md`](MODELS.md).** This section gives the *wiring*; the concrete model
> picks, MCP servers, and agent-framework decision are there — referenced, not duplicated.

**Agent framework: PydanticAI** (`MODELS.md §3`). It gives **own-the-loop** control (the explicit
static↔think↔reflect loop of §3, not a hidden agent runtime), is **LiteLLM-native**, supports
**native MCP** (for the RE servers of §4), and `Agent.iter` exposes a **bounded** loop we can gate
on the deterministic DONE check (§3.3). *(Note: the "pi framework" marc mentioned is
earendil-works/pi — TS/alpha; PydanticAI is the Python pick with the same own-the-loop philosophy.)*

The engine uses model **tiers**, exposed as **LiteLLM aliases** so each swaps without code change
(alias-first; never a raw model id). Concrete models — **open-first** — are in `MODELS.md §1`:

```yaml
# litellm config — standalone bundles its own; fleet points at the fleet gateway. Same alias names.
# concrete models: see MODELS.md §1 (open-first; EU-license note: avoid Llama 3.2 Vision + Pixtral Large)
model_list:
  - model_name: analysis/fast    # Qwen3-30B-A3B-Instruct — classify/summarize/scale (Phase 3 light AI)
  - model_name: analysis/think   # gpt-oss-120b  | Claude Opus 4.8 (API) — plan, entry-point intent, reflect
  - model_name: analysis/vision  # Gemma 4 12B-it + Molmo2-8B — rendered output / on-screen text (when needed)
  - model_name: analysis/code    # Qwen3-Coder-30B-A3B — decompiled code / scripts / binary-structure reasoning
```

- **`analysis/fast`** — Phase 3 light AI (classify a member, summarize a manifest), high-volume
  per-file labeling. Cheap, parallelizable.
- **`analysis/think`** — Phase 2 planning + entry-point intent-disambiguation, Phase 4 reflection,
  Phase 5 artifact synthesis, any preflight. The reasoning tier.
- **`analysis/vision` / `analysis/code`** — used as needed (rendered-output/asset ID; decompiled-code
  reasoning); see `MODELS.md §1.3–1.4`.

**Pluggable endpoint (one config switch).** The engine is an OpenAI-compatible client pointed at
`llm.base_url` with `llm.api_key`. Standalone → a **bundled LiteLLM** with the operator's own
models/key. Fleet → point at the **fleet LiteLLM gateway** (rvmc's `lab/*` deployment) and reuse its
virtual-key budgets. Either way the engine only ever names the aliases, so the backing models live
entirely in the LiteLLM config.

> **Provider-agnostic.** No model id is hard-coded in the engine. The pipeline, tool-calling, and
> budget mechanics work regardless of which provider serves an alias; the cited loop patterns
> (plan-and-solve, reflection, cascade) apply across providers. Per-job spend is capped by the
> LiteLLM key budget, giving the §3.3 cost guardrail for free.

---

## 6. The deliverables — three artifacts (KB · Runbook · Suggestions)

Artwork intake produces **exactly three artifacts**, served at `GET /jobs/{id}/artifacts` and stored
in S3 (or `state/jobs/<id>/`). They are designed for **OWUI / RAG ingestion**: human-readable
markdown for retrieval + a structured JSON manifest for machine use. **Two field rules are baked in**
(Part B #4): *never destroy/alter the original* (the runbook constructs the **environment**, never
patches the art — §1A) and *flag every guess* (every claim carries evidence + confidence; access-copy
vs preservation-master is always stated).

### 6.1 Artifact (1): the **Knowledge Base** — RAG-ingestible findings

A **bundle of markdown docs + one JSON manifest**, chunk-friendly for OWUI retrieval. The findings
docs are organized along the **host/guest/network** layers (§1B):

```
kb/
  00-overview.md         verdict, work-kind, entry point, one-paragraph summary
  10-file-tree.md        the tree + per-format counts (PUID/MIME/validity), unknowns
  20-layer-host.md       LAYER 1 — base OS/arch, hardware/peripherals, display (CRT-vs-LCD), resolution
  30-layer-guest.md      LAYER 2 — runtime, dependencies, the entry point + how it launches/behaves
  40-layer-network.md    LAYER 3 — backends/servers/URLs reached out to (likely dead), protocols
  50-fidelity-risks.md   experiential properties that define identity (tagged by layer; see below)
  60-provenance.md       tools+versions, citations, access-copy vs master, every guess flagged
  manifest.json          the structured form below (machine-readable; source of the md docs)
```

`manifest.json` (shape borrows FITS provenance + evidence-linking — every value tagged with the tool
that produced it):

```jsonc
{
  "job_id": "job-2026-06-23-abcd",
  "source": { "key": "s3://.../artwork.zip | local", "filename": "artwork.zip",
              "sha256": "...", "members": 142, "copy_role": "access-copy" },   // field rule: state which
  "status": "done | done-partial",
  "confidence": "high | medium | low",
  "verdict": "Macromedia Director CD-ROM work (projector + Shockwave assets)",
  "work_kind": "interactive-multimedia",
  "entry_point": {                                 // AUTHORITY = deterministic (Part B #2)
    "path": "PLAY.exe", "kind": "director-projector",
    "authority": "deterministic",                  // deterministic | llm-fallback
    "evidence": "PE subsystem GUI; autorun.inf open=PLAY.exe",
    "confidence": "high"
  },
  "structure": {
    "tree_summary": "…",
    "formats": [ { "puid": "x-fmt/179", "format": "Macromedia Director",
                   "mime": "application/x-director", "count": 7, "validity": "n/a",
                   "evidence": "main.dir (siegfried byte-match)", "source_tool": "siegfried 1.11" } ],
    "unknown": [ "weird.bin (no PUID; magic: data)" ],
    "fork_carriers": [ ]                            // resource-fork-bearing members (Mac OS 9 etc.)
  },
  "layers": {                                      // §1B host/guest/network conservation model
    "host":    { "base_os": "windows-xp", "arch": "x86", "display": "CRT-intended" },
    "guest":   { "runtime": ["Director/Shockwave","QuickTime 6"], "entry_point": "PLAY.exe",
                 "dependency_graph": [ { "from": "PLAY.exe", "needs": ["QuickTime","DirectX"],
                                         "status": "closed", "evidence": "PE imports: qtmlclient.dll" } ] },
    "network": { "endpoints": [ { "url": "http://now-gone.example", "status": "likely-dead",
                                  "handling": "proxy/serve-from-archive" } ] }
  },
  "notes": [
    { "kind": "no-emulator", "layer": "guest", "note": "Director/Shockwave: VM path needed",
      "evidence": "x-fmt/179" },
    { "kind": "dead-link", "layer": "network",
      "note": "http://now-gone.example referenced; capture early / Wayback proxy" },

    // NEW — fidelity_risk: identity-defining EXPERIENTIAL properties (Part B #1), tagged by layer.
    // If wrong, it is a DIFFERENT work. Documented: a 1990s Director piece ran too fast to read on
    // modern HW (guest/timing); a net-art CD-ROM looked dead-flat on LCD vs CRT (host/display).
    { "kind": "fidelity_risk", "layer": "guest", "property": "frame-rate/timing",
      "note": "playback speed is identity-defining; modern HW may run too fast",
      "verify_in_rvmc": true, "evidence": "Director tempo channel" },
    { "kind": "fidelity_risk", "layer": "host", "property": "display (CRT vs LCD)",
      "note": "designed for CRT; LCD flattens the intended look", "verify_in_rvmc": true }
  ],
  "guesses": [ { "claim": "work is single-player kiosk", "confidence": "low",
                 "basis": "no network imports found", "verify_in_rvmc": true } ],  // field rule: flag guesses
  "phase_trace": [ "static-1: 142 files, 3 unknown, entry point = PLAY.exe (header)",
                   "think: disambiguate launcher; plan: probe XFIR + qtmlclient",
                   "static-2: validated main.dir, parsed imports, strings scan",
                   "reflect: gate PASS (entry point header-resolved, deps closed)" ],
  "budgets": { "rounds_used": 1, "max_rounds": 3, "tokens": "...", "wall_clock_s": 38 }
}
```

**`fidelity_risk` is first-class (Part B #1):** the experiential properties that, if reproduced
wrong, make it a *different work* — timing / frame-rate, CRT-vs-LCD look, interaction latency,
network behavior. These are surfaced in `40-fidelity-risks.md` and each gets a runbook check.

### 6.2 Artifact (2): the **Runbook** — env-construction steps + flags

A markdown doc the **rvmc operator (human + AI)** follows. It describes building the **environment**
around the untouched artwork (env-first; §1A), never patching the art. It is **structured along the
host/guest/network layers (§1B)** — machine → application → network — which is exactly the order rvmc
intervenes. Items static analysis cannot resolve become explicit **FLAGS** — *not* an automated
phase here (Part A):

```markdown
# Runbook — <artwork>

## Layer 1 — HOST / machine (env-first; the original is never modified)
1. Base VM: Windows XP SP3  (alt: Win98)        # from Suggestions
2. Display: CRT or CRT-emulating profile        # fidelity (see flags)

## Layer 2 — GUEST / application
3. Install runtimes: Shockwave 12.3.5.205, QuickTime 7.7.9   # supply the engine, not the art
4. Mount the artwork READ-ONLY; launch ENTRY POINT: PLAY.exe  (deterministic, header-resolved)

## Layer 3 — NETWORK / service
5. Backend http://now-gone.example is likely dead → provision wayback-cache-proxy / serve-from-archive
   BEFORE first run

## Verify (run-and-observe — happens in rvmc, human-in-the-loop)
- [ ] HOST/fidelity: view on CRT/CRT-emulating profile (LCD flattens the look) ⚑
- [ ] GUEST/fidelity: confirm playback timing/frame-rate (identity-defining; may run too fast) ⚑
- [ ] NETWORK: confirm the work behaves with the proxied/stubbed backend ⚑

## FLAGS — require EXECUTION to resolve (verify in rvmc; not done by analysis)
- ⚑ [guest] copy-protection suspected (CD-check strings) — verify on boot; (v2) flux image if it fails
- ⚑ [network] dead backend http://now-gone.example — provision capture/replay before first run
- ⚑ [guest] packed section in helper.dll — decompiled partially; confirm behavior at runtime
- ⚑ LAST RESORT ONLY: if it cannot be made to run env-side, patch_art is a flagged deviation —
     document rationale; never the default
```

### 6.3 Artifact (3): the **Suggestions** — base-VM + tool set

```jsonc
{ "suggested_base_vm": { "pick": "windows-xp", "alternatives": ["windows-9x"],
                         "rationale": "Director-era runtime peaks on XP; QT6 ceiling fits 98 too" },
  "suggested_tools": [   // fleet: resolved against the tools-box catalog; standalone: generic names
    { "tool_id": "shockwave-12.3.5.205", "why": "handles application/x-director", "match": "handles_mime" },
    { "tool_id": "quicktime-7.7.9", "why": "PE imports qtmlclient.dll", "match": "dependency" } ] }
```

UI: the KB browsable (tree + format chips, fidelity-risk callouts, entry point highlighted), the
Runbook rendered with flags as checkboxes, Suggestions as an editable base-VM pick + selectable
tool-cards. `phase_trace` shown collapsed (transparency).

### 6.4 `EnrichmentProposal` (tools-box enrichment)

For consumer 2: proposed catalog fields for one known binary, each with a confidence + source so the
reviewer can accept/reject. Maps directly onto research 65's `history[]` event model
(`action:"enrich"`, `confidence:"inferred"` until a human confirms).

```jsonc
{ "tool_id": "shockwave-12.3.5.205",
  "proposed": { "category": "shockwave-director", "tool_class": "browser-plugin",
                "browser_integration": "activex+npapi",
                "handles_mime": ["application/x-director"],
                "handles_ext": [".dir",".dxr",".dcr"], "implements_spec": [] },
  "confidence": { "category": "high", "handles_ext": "high", "browser_integration": "medium" },
  "evidence": "siegfried x-fmt/179; PE exports; filename pattern",
  "enrichment_status_suggestion": "draft" }      // human promotes draft→reviewed→published
```

---

## 7. Hand-off (fleet mode) — artifacts → rvmc project, human drives execution

When embedded, rvmc is just an API client. The three artifacts are **inputs to a human-driven
process**, never auto-applied. This is the **analysis→execution boundary** (Part A / the tentative
Layer 2 → Layer 3 of §2.3):

1. rvmc `/admin` POSTs the archive to the service, polls, pulls the **three artifacts**.
2. **Create project from this analysis** → rvmc creates a project and:
   - **loads the KB into the project's OWUI as RAG context** — the rvmc AI is now *grounded in the
     analysis* and can answer "how do I run this?" from real findings;
   - pre-fills the base-VM pick + tool selections from **Suggestions** (editable; conservator toggles);
   - writes the **Runbook** into the project (`notes/runbook.md`) as the build checklist;
   - carries the archive over as the project's first upload (rvmc's `UploadStore`).
3. **A human builds the environment** — confirm base → linked-clone → boot → install the suggested
   runtimes (research 10 bundles) → mount the artwork read-only → launch the entry point — **helped
   by the rvmc AI grounded in the KB**, working through the runbook. **Env-first: the original is
   never altered;** any `patch_art` step is an explicit flagged deviation.
4. **Run-and-observe / verification happens HERE, human-in-the-loop** — the runbook's FLAGS and
   fidelity checks (copy-protection, dead backend, timing, CRT-look) are resolved by *running* the
   work in rvmc, not by artwork-autopsy. This is the only place execution happens. Findings can be
   fed back to enrich the KB.

**Why the boundary:** automated end-to-end env-build + dependency resolution + run is **too
unreliable to automate** (Part A) — so artwork-autopsy stops at the artifacts and a human (AI-
assisted) takes it from there. artwork-autopsy adds **no VM-booting**.

**Enrichment hand-off:** rvmc POSTs a catalog binary to `/enrich`, gets an `EnrichmentProposal`,
writes it into the tools-box as `draft` `history[]` events — surfaced in the existing ToolMetaDrawer
for a conservator to promote to `reviewed`/`published` (research 65 §C/§E).

In **standalone** mode there is no rvmc hand-off: the user downloads the three artifacts and uses
them with any environment-build process they like (the KB + runbook are tool-agnostic).

---

## 8. Phased build plan (standalone + enrichment-first)

Lead with the **standalone skeleton** and the **enrichment** consumer (known binaries, lower risk,
immediate payoff) before the untrusted-artwork pipeline depth.

| Phase | Deliverable | Notes |
|---|---|---|
| **P0 — standalone skeleton** | compose stack (api · worker · redis), `POST /jobs` → enqueue → worker, `GET /jobs/{id}`; **local-disk** storage; LiteLLM seam (bundled or external); **PydanticAI** loop scaffold; minimal web UI w/ `web_ui.enabled` switch | Service runs + is testable with **no rvmc**. The chassis everything else slots into. |
| **P1 — DETERMINISTIC static core (no LLM)** | Phase 1 tools: `unpack`(**fork-aware**), `identify`(Siegfried), `extract_meta`(Tika), `media_info`, `exif`, `binary_parse`, **`entry_point`** (authoritative); runtime detection via the catalog dispatch phase; normalized KB + file tree + host/guest/network tagging; static-only KB artifact | Demo-able: drop archive → format/tree KB. Pure preservation tool, valuable with zero AI. The deterministic ground truth everything else builds on. |
| **P2 — ENRICHMENT consumer** | `POST /enrich`; Phase 1 + one `analysis/think` pass → `EnrichmentProposal`; (fleet) write-back as `draft` `history[]` events | **Build before artwork intake.** Known catalog binaries; immediate payoff filling the AI-resolvable registry (research 65). |
| **P3 — the AI pipeline → three artifacts** | Phases 2–5: thinking pass (entry-point intent-disambiguation, **deterministic owns it**), plan-driven Phase 3 (+RE-MCP decompile), **gated** reflection loop (replan + circuit-breaker), `analysis/fast`+`analysis/think`, the approach playbook (§3A) as priors, all guardrails, `validate`(JHOVE)+`scan_strings`; emit **KB + Runbook + Suggestions** incl. `fidelity_risk` | The artwork intake loop. First end-to-end "drop archive → three artifacts". |
| **P4 — S3 + fleet embedding** | optional S3 storage (MinIO/Cubbit) w/ disk fallback; fleet LiteLLM target; rvmc client: `resolve_toolbox`, **KB→OWUI RAG load**, runbook into project, "Create project from this analysis"; web UI disabled in fleet | Wires the standalone service into rvmc as one client; the human-driven handoff (§7). |
| **P5 — polish + v2 ingest** | FITS-style conflict surfacing, `phase_trace` UI, re-run-deeper, per-format JHOVE hints, tools-box `relations[]` ranking; **v2 widened ingest** (flux disc images KryoFlux/Aaru, live web-archive Webrecorder, §1201 legal gate) | Quality + the v2 ingest tier (flagged future in §9–10). |

First demo-able artifact = **end of P1** (drop archive → deterministic format/tree KB, no AI). P2
(enrichment) ships real AI value over safe, known inputs before the artwork pipeline is built.

---

## 9. Libraries / binaries to install (the worker image)

The service's **own worker image** bundles these (no rvmc image dependency). Group by install method:

- **apt:** `libmagic1`, `libarchive-tools` (bsdtar), `p7zip-full`, `mediainfo` + `libmediainfo0v5`,
  `ffmpeg` (ffprobe), `libimage-exiftool-perl`, `binutils` (readelf/objdump), `default-jre` (for
  JHOVE; or containerize the Java tools, below).
- **Go / binary:** **Siegfried** (`sf`) — static binary; run `sf -update` once at build to **bake
  PRONOM signatures** into the image (reproducible, offline-friendly).
- **Java tools (prefer side-car containers over a JRE in the worker):** **JHOVE** fat jar
  (`jhove-apps`), **Apache Tika** via `apache/tika` server on localhost (`/rmeta`). Compose adds them
  as services; keeps the worker slim.
- **pip:** `python-magic`, `libarchive-c`, `pefile`, `lief`, `capstone`, `pymediainfo`,
  `pyexiftool`, `ffmpeg-python` (opt), `opf-fido` (portable PRONOM fallback), plus `arq`, `redis`,
  `fastapi`, `boto3`/`minio` (S3), `litellm`/`openai` client. `pillow`, `lxml`, `beautifulsoup4`,
  `warcio` for ad-hoc parsing.
- **Optional, OFF by default:** **ClamAV** — a *toggle* (`scan.clamav: false`) for sites whose
  ingest policy demands an AV pass, **not** a default requirement. These are collection artworks,
  not hostile software (section: it's art, not malware). Also optional later: `capa` (richer
  evidence-linked capability rules — useful for *characterization*, not threat), a bundled **FITS**
  container if a site prefers its ready-made normalize/reconcile XSLT over the thin in-house one.

All offline-capable; PRONOM signatures baked at image build. No pip/apt at runtime → reproducible
characterization.

### 9.1 Tiered ingest (Part B #5)

**v1 — fork-aware / disk-image-first (build now).** Many legacy-Mac works (Mac OS 9, HyperCard,
Director projectors) carry their program in the **resource fork** — and **PRONOM has no HyperCard
entries**, so format-ID alone is blind here. A **fork-blind zip/tar silently strips the resource
fork**, destroying the work. So `unpack` must be **fork-aware**: preserve AppleDouble/`._*` sidecars,
detect HFS/HFS+ disk images and walk them as images (not flatten), and flag resource-fork carriers in
the KB (`structure.fork_carriers`). Tools: `libarchive` (AppleDouble), `hfsutils`/`hfsexplorer`,
`python` resource-fork readers.

**v1 — human inputs at handoff (first-class).** Capture **hardware / device-aesthetic + artist
intent** as **Variable-Media-Questionnaire-style** structured human inputs at the rvmc handoff (which
display, intended interaction, what "correct" looks like). These seed `fidelity_risk` items the
static tools can't infer and belong to the host/guest/network layers (§1B).

**v2 — flagged future (marc: flux + §1201 are v2):**
- **Flux-level disc images** (KryoFlux / Aaru) — for copy-protected media where a logical image
  isn't enough; pairs with the runbook copy-protection flag.
- **Live web-archive capture** (Webrecorder/conifer) — for **dead-soon backends**: capture the live
  service *now* so the network layer can be served from archive later.
- **§1201 legal-eligibility gate** — a DMCA-anticircumvention check before any copy-protection work,
  recording exemption eligibility (a gate, not a crack).

---

## 10. Risks & open questions

**Field-gap framing (Part B #7) — this is novel, not reinventing.** Automated *"how do I run this
unknown interactive artwork"* is an **open gap** in the field: academic/practice tooling stops at
**format-ID + file statistics** (PRONOM/DROID/Siegfried) and **environment matching** (EaaSI/UVI) —
**nobody automates runtime-behavior analysis** of an unknown interactive work. artwork-autopsy's
contribution is the **LLM-orchestrated, deterministically-gated** characterization that reasons about
cross-file structure, entry point, dependency closure, and **fidelity** — and hands a human-followable
runbook to a human-in-the-loop executor. So we are filling a gap, not duplicating Archivematica/FITS.

**Risks**
- **Format ≠ runtime for interactive art.** EaaSI/UVI's known weakness: identification alone is
  ambiguous for interactive works; the *creating/interaction application* matters
  (https://www.softwarepreservationnetwork.org/eaasi/). Mitigation: the **deterministic entry-point**
  (Phase 1, header-authoritative), dependency tools + (fleet) tools-box `relations[]`, the approach
  playbook (§3A), plus the human confirm step. Never present the base-VM pick as authoritative.
- **Getting fidelity wrong = a different work (Part B #1).** Timing/frame-rate, CRT-vs-LCD,
  interaction latency, network behavior are identity-defining; static analysis can flag but not
  confirm them. Mitigation: first-class `fidelity_risk` notes (§6) + runbook verify-checks routed to
  rvmc's human-in-the-loop run-and-observe (we never claim them resolved from static analysis alone).
- **Resource-fork / HyperCard blindness.** PRONOM has no HyperCard entries and a fork-blind unpack
  silently destroys the program. Mitigation: fork-aware ingest (§9.1) as a v1 requirement, not an
  afterthought.
- **LLM hallucinated findings / self-grade confabulation.** Reflexion confabulation is documented
  (0/121 self-reflections found the right target in one study). Mitigation: the DONE gate is
  **deterministic** (§3.3), not the model's self-grade; evidence-linking on every claim; the static
  rounds are the external verifier; `confidence` + `guesses[]` flags.
- **Cost / time runaway on huge archives.** Mitigation: static rounds carry the bulk with no LLM;
  probe cap; max-rounds + token + wall-clock budgets; budget-pressure synthesis; degrades to a
  static-only report.
- **Legacy-runtime CVE hygiene (not a threat-model risk).** When later work touches deliberately
  insecure legacy runtimes (research 10), keep that processing **offline** and in the contained
  worker — hygiene, not malware defense. We never execute the artwork or its installers during
  analysis (parse-only).
- **JHOVE multi-file JSON bug / inconsistent tool typing.** Mitigation: invoke JHOVE once-per-file;
  normalize types in each wrapper (documented quirks in section 4).
- **Standalone usability vs fleet features.** `resolve_toolbox` needs rvmc's catalog; standalone
  reports stop at generic runtime names. Mitigation: degrade gracefully — `suggest_base_vm` works
  from the OS taxonomy alone; the catalog resolve is an additive fleet feature.
- **Repo churn.** Plan-only; another agent owns research-vm-controller main. No code written here.

**Open questions**
1. **Queue: arq (recommended) vs Celery vs RQ.** *Lean arq* — asyncio-native, Redis-only, lightest
   for an async-I/O pipeline (section 2.1). Confirm no deployment forces Celery.
2. **Where does the web UI's fleet-disable switch live?** Proposed: a single `web_ui.enabled` config
   key read at API startup (don't serve the web-UI route + return 404), so the *same image* is fleet or
   standalone. Alternative: a separate compose profile. Confirm marc's preference (one image + env,
   vs two profiles).
3. **Standalone-vs-fleet LiteLLM defaults.** Standalone should ship a sane bundled LiteLLM config
   (which models? local/Ollama vs a hosted key?) so it works out-of-box; fleet points at the
   `lab/*` GWDG gateway. What's the standalone default model behind `analysis/fast`/`analysis/think`?
4. **S3 default off, but where do artifacts live standalone?** `state/jobs/<id>/` on local disk by
   default; S3 only if `storage.s3` configured. Confirm retention/cleanup policy for local artifacts.
5. **Build our own FITS-style normalizer, or run FITS?** FITS gives ready XSLT normalize+reconcile
   but is heavy (Java) and doesn't recurse archives. *Lean:* thin in-house JSON normalizer (we
   control the shapes); FITS as an optional later add (section 9).
6. **Work-kind controlled vocabulary.** Define the enum (interactive-multimedia, net-art, video,
   software-art, 3d-vrml, …) — align with the tools-box `category` vocab + PRONOM `class`.
7. **Mac OS 9 / PPC characterization gaps.** Resource-fork / Director-projector `.app` bundles,
   HyperCard — preservation tools are weak here; fork-aware ingest (§9.1) + a bespoke runtime-catalog module
   rules (research 10 §1.3 / research 50 VRML).
8. **Long-term KB storage (fleet).** KB into project + OWUI RAG on hand-off + cross-project
   provenance — but KB domain (ZKM vs private-lab) must be confirmed, not guessed.
9. **Confirm the evmctl 3-layer source.** §1B cites marc's evmctl host/guest/network model
   (exhibition-vm-controller `docs/architecture.md`) — verify the exact section/wording against that
   repo (not checked out locally) so the layer definitions stay faithful.
10. **Approach-playbook governance (§3A).** Where does the playbook live (a YAML in this repo? the
    KB?), who curates it, and how do conservators add new black-box patterns over time?
11. **Variable-Media human-input schema (§9.1).** Define the structured intent/hardware questionnaire
    captured at handoff — which fields, and how they map to `fidelity_risk` + the three layers.
12. **v2 gating (flux + §1201).** When do flux imaging (KryoFlux/Aaru), live web-archive capture, and
    the §1201 legal gate move from flagged-future to built? (marc: v2.)
13. **Models / framework specifics** — deferred to **[`MODELS.md`](MODELS.md)** (open-weight tier
    picks, PydanticAI vs alternatives, RE-MCP server selection, EU-license constraints).

---

## 11. Cited web sources

**Agent-loop / ladder architecture**
- Anthropic, *Building Effective Agents* (augmented LLM; routing; orchestrator-workers;
  evaluator-optimizer; guardrails) — https://www.anthropic.com/research/building-effective-agents
- Anthropic, *Building agents with the Claude Agent SDK* (gather→act→verify loop; large-file
  handling) — https://www.anthropic.com/engineering/building-agents-with-the-claude-agent-sdk
- Anthropic, *Effective harnesses for long-running agents* —
  https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents
- Wang et al., *Plan-and-Solve Prompting* (ACL 2023), arXiv:2305.04091 — https://arxiv.org/abs/2305.04091
  *(Phase 2 thinking pass: understand → plan → execute)*
- Shinn et al., *Reflexion* (NeurIPS 2023), arXiv:2303.11366 — https://arxiv.org/abs/2303.11366
  *(Phase 4 self-observation / verbal self-critique loop)*
- Chen, Zaharia, Zou, *FrugalGPT* (LLM cascade), arXiv:2305.05176 — https://arxiv.org/abs/2305.05176
  *(cheap-first economics → static rounds + fast/think model split)*
- Yao et al., *ReAct* (ICLR 2023), arXiv:2210.03629 — https://arxiv.org/abs/2210.03629
  *(interleaved reason+act, background for the per-round tool use)*
- LangChain, *Plan-and-Execute Agents* (planner/executor cost split; ReWOO; LLMCompiler DAG) —
  https://www.langchain.com/blog/planning-agents
- LangGraph, *Plan-and-Execute* tutorial —
  https://langchain-ai.github.io/langgraphjs/tutorials/plan-and-execute/plan-and-execute/
- OpenAI, *Function calling guide* — https://developers.openai.com/api/docs/guides/function-calling
- Data Science Dojo, *Agentic Loops* (guardrails) —
  https://datasciencedojo.com/blog/agentic-loops-explained-from-react-to-loop-engineering-2026-guide/
- RelayPlane, *Agent Runaway Costs* (budgets) — https://relayplane.com/blog/agent-runaway-costs-2026
- NousResearch hermes-agent #414 (iteration-budget pressure) —
  https://github.com/NousResearch/hermes-agent/issues/414

**Service infrastructure & framework**
- arq — async Redis job queue — https://arq-docs.helpmanual.io/
- LiteLLM proxy (OpenAI-compatible alias/gateway) — https://docs.litellm.ai/docs/proxy/configs
- MinIO (S3-compatible object storage) — https://min.io/docs/minio/linux/index.html
- PydanticAI (own-the-loop agent framework, LiteLLM-native, MCP, `Agent.iter`) —
  https://ai.pydantic.dev/  *(full model/MCP/framework catalog: [`MODELS.md`](MODELS.md))*

**Conservation: env-first, fidelity, fork-aware, widened ingest**
- "Supply the engine, own the original" — ScummVM https://www.scummvm.org/ · OpenMW https://openmw.org/
- Variable Media Questionnaire / approach (artist-intent capture) — http://variablemedia.net/ ·
  Forging the Future / VM Network
- Documented fidelity-loss cases — a 1990s Director piece ran too fast to read; a net-art CD-ROM flat
  on LCD vs CRT (Rhizome / *Digital Preservation Coalition* born-digital-art literature)
- Resource forks / HFS imaging — AppleDouble (libarchive) · hfsutils · HFSExplorer
  https://github.com/unsound/hfsexplorer
- Flux imaging — KryoFlux https://kryoflux.com/ · Aaru https://aaru.app/
- Live web-archive capture — Webrecorder / Conifer https://webrecorder.net/
- DMCA §1201 anticircumvention exemptions (preservation) — https://www.copyright.gov/1201/

**File-introspection / preservation tooling**
- Siegfried — https://github.com/richardlehane/siegfried ·
  https://github.com/richardlehane/siegfried/wiki/Identifying-file-formats
- DROID / PRONOM (The National Archives) — https://github.com/digital-preservation/droid ·
  https://www.nationalarchives.gov.uk/PRONOM/
- fido (OPF) — https://github.com/openpreserve/fido
- python-magic / libmagic — https://github.com/ahupp/python-magic
- JHOVE — https://github.com/openpreserve/jhove · https://jhove.openpreservation.org/ ·
  well-formed vs valid: https://jhove.sourceforge.net/using.html
- Apache Tika — https://tika.apache.org/ · recursive metadata:
  https://cwiki.apache.org/confluence/display/tika/RecursiveMetadata · https://hub.docker.com/r/apache/tika
- ExifTool — https://exiftool.org/ · PyExifTool — https://github.com/sylikc/pyexiftool
- MediaInfo — https://mediaarea.net/en/MediaInfo
- ffprobe (FFmpeg) — https://ffmpeg.org/ffprobe.html
- FITS (Harvard) — https://github.com/harvard-lts/fits · https://projects.iq.harvard.edu/fits/introduction
- NLNZ Metadata Extractor — https://github.com/DIA-NZ/Metadata-Extraction-Tool
- pefile — https://github.com/erocarrera/pefile · LIEF — https://lief.re/ ·
  capstone — https://www.capstone-engine.org/
- readelf/objdump (binutils) — https://sourceware.org/binutils/docs/binutils/ ·
  ldd caveat — https://man7.org/linux/man-pages/man1/ldd.1.html
- lucasg/Dependencies (Dependency Walker successor) — https://github.com/lucasg/Dependencies
- Ruffle (Flash emulator) — https://ruffle.rs/ · ProjectorRays / DirPlayer (Director) —
  https://github.com/ProjectorRays/ProjectorRays · https://github.com/igorlira/dirplayer

**Prior art — automated preservation & investigation pipelines**
- Archivematica + Format Policy Registry — https://www.archivematica.org/en/docs/latest/ ·
  https://wiki.archivematica.org/Format_policy_registry_requirements
- Emulation-as-a-Service / EaaSI / UVI — https://www.softwarepreservationnetwork.org/eaasi/ ·
  https://openpreservation.org/blogs/emulation-service/ ·
  https://www.dpconline.org/blog/wdpd/designing-a-uvi-for-digital-objects
- CAPA (Mandiant/FLARE) — feature-extraction + declarative rule engine pattern (borrowed for
  *characterization*, not threat) — https://github.com/mandiant/capa
- LLM-assisted digital forensics (closest agent prior art) —
  https://eai.eu/blog/llm-assisted-digital-forensics-eai-icdf2c-2025/

**rvmc / evmctl grounding (codebase anchors — for the fleet-embedding client, not service deps)**
- **evmctl 3-layer conservation model (host/guest/network)** — exhibition-vm-controller
  `docs/architecture.md` (the §1B organizing axis; not checked out locally, see open question 9).
- rvmc PLAN.md §3/§5/§6 · research 06 (MCP+LiteLLM, optional fleet facet) · research 65 (tools-box
  metadata + enrichment workflow) · research 10 (legacy runtimes) · research 34 (rvmc's hardened
  sandbox — optional stricter-isolation reuse, not a dependency) · `rvmc/controller.py`
  (UploadStore) · `vmctl_core/tools.py` · `vmctl_core/guestos/registry.py`.
- Models / MCP / agent-framework catalog — **[`MODELS.md`](MODELS.md)** (companion doc).
