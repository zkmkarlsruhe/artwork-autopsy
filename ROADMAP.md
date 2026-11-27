# Roadmap

Where `artwork-autopsy` is and where it's going. Derived from the consolidated build plan
([`docs/DESIGN.md`](docs/DESIGN.md) §8, [`docs/STRUCTURAL_LOOP.md`](docs/STRUCTURAL_LOOP.md), and the
[`docs/design/`](docs/design/) corpus). For *what actually shipped when*, see the git-derived
[`docs/TIMELINE.md`](docs/TIMELINE.md) (regenerate with `make timeline`).

The north star: **automate "how do I run this unknown interactive artwork"** — an open gap in the
field (format-ID tools stop at statistics; emulation services stop at environment matching; nobody
automates runtime-behaviour analysis). We fill it with an LLM-orchestrated, deterministically-gated
characterization that hands a human a runbook.

---

## ✅ Shipped

- **The standalone chassis** — FastAPI + HTMX/Jinja web UI (disable-able via `web_ui.enabled`) +
  the **Postgres job store with subprocess-per-job runners** (superseded the arq→taskiq/Redis
  queue — [`docs/design/job-orchestration-design.md`](docs/design/job-orchestration-design.md)) +
  local-disk storage + S3 stub + LiteLLM/PydanticAI seams. Ports-and-adapters,
  domain-framework-free, with a CI import-ban guarding the boundary.
- **The pg job orchestrator** — `jobs`/`job_events` tables, atomic `FOR UPDATE SKIP LOCKED`
  claims, heartbeat-based requeue (a healthy hours-long job is never stolen), live progress
  events polled by the UI, runner replicas as the scaling unit.
- **The deterministic static core (no LLM)** — `unpack` (fork-aware), Siegfried `identify`, magika,
  `extract_meta`, `media_info`, `exif`, `binary_parse`, authoritative `entry_point`; runtime
  detection via the catalog dispatch (`runtime/catalog.py` + `runtime/dispatch.py`);
  normalized findings tagged host/guest/network.
- **The structural loop** — RunGraph as a first-class object (typed nodes + edges), a deterministic
  build-graph phase, targeted **deep-read** (text/URL extraction + Ghidra via pyghidra-mcp on
  OWN-binary nodes), findings-attach-to-nodes (kills the per-round duplication), a
  **graph-completeness DONE gate**, and graph→manifest **synthesis**. Emits the RunGraph as JSON **and**
  a Mermaid diagram in the KB + web report card.
- **Tiered refinements** — intake context + a **HUMAN authority tier** (conservator priors seeded
  before static-1; precedence DETERMINISTIC > HUMAN > LLM_FALLBACK), static-1 over **all** members
  (cap+log, never silent truncation), a type-routed fast-tier quick pass, type-routed deep-read, and
  closed synthesis gaps (`suggestions.base_vm` + deterministic `fidelity_risks` even in `--no-llm`).
- **Detection fix** — legacy-runtime detection, the dependency-graph codec leak, and URL hygiene.
- **The runtime-module framework** — every catalog entry materialized as a `RuntimeModule`
  (detection + analysis plan + env recipe + re-runner + fidelity notes + endpoints), with the
  declared/detected dispatcher and multi-module composition. Single source of truth:
  [`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml)
  (**26 modules** plus a `_fallback`, per-family `investigation_hints`).
- **Per-runtime deep readers** — decompiled sources persisted onto the drive for the analyst:
  Director/**Lingo** (ProjectorRays deep read), .NET (ilspycmd source tree), Flash (FFDec
  export), Unity (AssetRipper export), Java (JADX/CFR), HyperCard (full HyperTalk scripts),
  HyperStudio (stack walk), Amiga (m68k HUNK via the Ghidra side-car), server/script source
  (`source_code` + `codesem`), Ghidra (pyghidra-mcp) for native PE/ELF/Mach-O, and the
  `content_scan` fallback for everything else.
- **The analyst** — the agentic investigator
  ([`docs/design/agentic-investigation-design.md`](docs/design/agentic-investigation-design.md)):
  one pydantic-ai tool loop on a dedicated AGENT tier (navigation + graph + extraction tools, no
  caps by default — bounded by cancel + coherence, sessions ≤ 3 seeded with partial reports) that
  superseded the plan/reflect rounds and the one-shot
  network/identify judges. Plus the extended fully-offline `report.html` (investigation section,
  judged endpoints, revival plan, provenance).
- **Human-in-the-loop chat** — the researcher is on the loop, not just the preflight gate: the
  running analyst can `ask_researcher` a question and BLOCK for the answer, and the researcher can
  push unsolicited guidance at any time (surfaced as `researcher_guidance` on the next tool result).
  A conservator who knows the work steers the agent past runtime dead-ends toward the real artwork.
  Both are optional callbacks on the same pg-store transport as cancel/confirm (`job_messages`
  table); the web live view carries the chat panel; the CLI wires `ask` to a TTY prompt
  ([`docs/design/agentic-investigation-design.md`](docs/design/agentic-investigation-design.md) §8).
- **The re-eval judge** — the `eval` phase (`src/autopsy/ai/reflexion.py`) grades each recorded
  revival contract on the separate FINALIZE tier, so the analyst never marks its own homework.
- **The design corpus** — runtime-modules protocol, the runtime catalog, the layered
  detection ladder, the beyond-Ghidra analysis arsenal, and the classifier+fingerprint design.

## 🚧 In progress

The analyst era — the accepted design is
[`docs/design/agentic-investigation-design.md`](docs/design/agentic-investigation-design.md):

- **Corpus A/B validation of the analyst** — run the CYF corpus against the old path's stored
  results, grade honesty with the re-eval rubric (a flagged unknown is fine, a silent one fails).
  Deploy is deliberately deferred until the agentic-analyst goal is reached.
- **The web / net.art module as composition hub** — enumerate a page's plugin embeds and delegate
  to each embed's module; period-browser VM + every plugin + a wayback/pywb serve-from-archive
  proxy. Highest leverage in the ZKM corpus.
- **SOTA-model evaluation** — evaluate state-of-the-art models behind the `analysis/think` /
  `analysis/fast` aliases (open-first, with API think tiers as an option) and pin the wiring.

## 🗺️ Backfill order (runtime modules)

Driven by the ZKM corpus — build the modules that cover the most works first. The single source of
truth for what's implemented is
[`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml):

1. **Web-first** — the HTML+JS net.art / Chrome-kiosk module (11 works) and the period-browser
   IE-era module (5 works). The biggest coverage and the canonical composition case.
2. **Director / Java** — Director/Shockwave/Lingo (ProjectorRays, 3 works) and Java + QuickTime
   (JADX/CFR + QuickTime atom dump, the Java/QuickTime-for-Java work archaeology).
3. **Classifier + fingerprint** — strengthen the layered detector + format/runtime fingerprinting for
   the undocumented binaries (three net-art browser works ship one) where no runtime is declared.
4. **Ensemble AI** — multi-lens AI (code/vision/judge) and the SOTA-model ensemble over the
   decompiled output, for the open-world tail.

## 🌍 Open-world / zoo goal

Keep the **open world open**: the `_fallback` module ensures an unrecognized work degrades to a
flagged `needs-human` guess (lowest authority), never a confident wrong answer. As the collection's
"zoo" grows, the *catalog* grows (data, not code) — the approach compounds instead of resetting per
artwork.

## 📦 Examples-corpus drive

The system gets sharper with every real example. We are gathering a corpus of born-digital artworks
(the ZKM cloud share + the one-zip-with-top-level-description format) to validate detection,
composition, and the runbooks against ground truth. **Contributions of example artworks are the
single highest-leverage way to help** — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Later (v2 ingest + fleet)

- S3 + full fleet embedding (KB → rvmc project OWUI as RAG context; "create project from this analysis").
- v2 widened ingest: flux disc imaging (KryoFlux/Aaru) for copy-protected media, live web-archive
  capture (Webrecorder) for dead-soon backends, and a DMCA §1201 legal-eligibility gate.
- FITS-style conflict surfacing in the UI, re-run-deeper, and the enrichment write-back workflow.
