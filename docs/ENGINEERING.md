# Engineering charter — artwork-autopsy

How the code is built. Companion to [`DESIGN.md`](DESIGN.md) (what it does) and
[`MODELS.md`](MODELS.md) (which models/MCPs/framework). Validated 2026-06-23.

## The goal that drives every choice here

The two things that churn fastest — **AI models and agent frameworks** — are isolated behind
stable seams. When a model changes, a framework's API breaks, or a better one appears, we swap
**one adapter** (or one config line), and the pipeline, data model, and KB/runbook logic do not
move. Everything below serves that, plus: self-contained, small/modular, fully typed.

## Stack & toolchain (decided)

- **Python 3.13**, **Poetry** (deps + lockfile). *A consistency choice* with
  `research-vm-controller` / `vmctl-core` — uv is the faster-moving 2026 default, but
  consistency wins here.
- **`src/` layout.**
- **ruff** (lint + format), **mypy** strict on `domain/`, **pytest**, **pre-commit**.
  (Optionally run **pyright** in CI too — free, faster, catches what mypy misses; mypy stays
  for the pydantic plugin.)
- **pydantic** models + **pydantic-settings** for config.
- **FastAPI** for the REST API. Web UI = **HTMX + Jinja**, server-rendered — no node build
  chain, trivially mountable + disable-able (`web_ui.enabled: false` → 404).
- **Postgres job store + subprocess-per-job runners** (`autopsy/jobs/`: store + runner +
  execute). Jobs are rows claimed via `FOR UPDATE SKIP LOCKED`; each runs in its own child
  process with heartbeat liveness and progress events in the store. Replaced the brokered
  queue (arq plan → taskiq/Redis build) after live failure modes — see
  [`design/job-orchestration-design.md`](design/job-orchestration-design.md).
- Storage: local filesystem **or** S3-compatible (MinIO), behind a port.
- LLM via **LiteLLM** (OpenAI-compatible, **alias-only** — the engine names `analysis/fast` /
  `analysis/think`, never model IDs); agent loop via **PydanticAI** — both behind ports.

## Architecture — ports & adapters (hexagonal)

The **domain core imports no framework and no adapter**. The composition root supplies concrete
tools and readers through domain ports. The domain may read the unpacked workspace only through
`domain/workspace.py`. It never writes and never touches the network.

| Port (stable) | Adapter today | When it churns/breaks |
|---|---|---|
| `Reasoner` (classify / investigate) | PydanticAI | new framework = new adapter — core untouched |
| `LLM` (fast / think tiers) | LiteLLM | model swap = one config line (best-isolated seam) |
| `Tool` (a static analyzer) | siegfried, binwalk, exiftool, magika, … | add/remove via registry |
| MCP servers | pyghidra-mcp, radare2-mcp (PydanticAI-native) | add a server in `mcp/` config |
| `Storage` | local fs / S3 | flip in config |
| `KBSink` (export target) | files (md+json) | add an OWUI/RAG sink later |

The **job store is NOT a port** — it's a deployment seam. The API inserts a `jobs` row, a runner
claims it and spawns `autopsy run-job <id>` in a child process; `domain/` never knows a store
exists (it gains only the framework-free `Progress` Protocol; `psycopg` stays confined to
`autopsy/jobs/`).

### Framework-isolation rules (these are what actually make swaps non-rippling)

1. **`pydantic_ai` may be imported ONLY inside `ai/`.** Enforced by a lint/grep ban
   (`pydantic_ai` outside `ai/` fails CI — `scripts/check_import_ban.py`). `RunContext`,
   `@agent.tool`, `ModelRetry`, `Agent` are framework-specific and must never escape the adapter.
   (The LLM-free deep-readers live in `readers/` and are outside the allowed path by design.)
2. **Static tools are plain callables returning plain pydantic/dataclass results** — called
   in-process by the worker, **never** written as `@agent.tool` functions. Only
   `ai/pydanticai.py` wraps a subset of them as agent tools. (This is the highest-value
   rule: it's what keeps a framework swap out of the tool layer.)
3. **MCP uses PydanticAI's native toolsets** (idiomatic — we don't fight the framework here).
   `mcp/` is just where MCP **server config** lives (which servers + URLs/commands), not a
   pretend isolation layer. Rationale: an agent-framework swap is the *least*-likely churn
   (PydanticAI is Pydantic-team, v1-stable, we're all-pydantic); the real moat — the domain
   core imports no framework — is nearly free, and re-wiring MCP during a hypothetical swap is
   cheap and lives in `ai/` anyway.
4. **Domain models stay dumb data.** Parsing of LLM output lives in `ai/`; the domain is
   handed a finished `Finding`. No `model_validator` that imports an adapter, no tier objects.

## Config

One typed `Settings` (**pydantic-settings**): env-first, overlaid by an optional `config.toml`,
validated at startup, **injected** (never read ad-hoc deep in the code). Ship `.env.example` +
`config.toml.example`. Secrets only via env/file — never committed.

## Module layout

```
src/autopsy/
  config.py            # pydantic-settings: env + config.toml
  composition.py       # the ONE composition root: builds the wired pipeline from Settings
  domain/              # STABLE core — imports no framework and no adapter
    workspace.py       #   read-only workspace walks, metadata and bounded reads
    model/             #   Finding, Layer(host/guest/network), IntakeReport, manifest, fidelity_risk
    pipeline.py        #   thin orchestrator: declares the Phase plan (each phase names reads/writes)
    orchestration/     #   the tiny plan engine: validate_plan (read-before-write proof) + run_plan
    phases/            #   the phase bodies (orient, quick-pass, dispatch, deep-read, codesem, …)
    scoping/           #   bundle portrait + anchors + opaque-subtree detection (the scope collapse)
    graph/             #   RunGraph build/edges/metrics/projection
    ports.py           #   Protocols: Reasoner, LLM, Tool, Storage, KBSink
    kb.py  runbook.py  #   compose the 3-layer (host/guest/network) KB + runbook artifacts (pure transforms;
                       #     bytes are written via the Storage port)
  static/              # deterministic analyzers, one plain-callable file each
    tools/{siegfried,binwalk,exiftool,magika,unpack,pe_entry,...}.py
    registry.py        #   EXPLICIT registration (not entry-points — we control all plugins)
  ai/                  # the pydantic_ai harness — the ONLY place pydantic_ai is imported
    pydanticai.py      #   implements Reasoner; wraps select static tools as agent tools
    tiers.py           #   fast/think (+vision/code) routing via LiteLLM
    investigate/       #   the analyst session loop (loop/leads/report/tools)
    prompts/           #   versioned templates (prompts are config, not code)
  readers/             # LLM-free deep-readers (director, flash, java, dotnet, unity, hypercard,
                       #   ghidra, codesem/, content_scan, net_probe) + routing.py
  report/              # report renderers: artifacts.py, report_html.py, svg_render.py
  runtime/             # runtime-catalog.yaml (data) + catalog.py/dispatch.py (the detector)
  mcp/                 # MCP server config (PydanticAI-native toolsets: ghidra, radare2)
  storage/{local,s3}.py
  jobs/                # Postgres job store (psycopg, seam-owned) + runner (claim -> spawn ->
                       #   heartbeat) + execute (the run-job child body)
  api/                 # FastAPI REST
  web/                 # HTMX/Jinja UI, mountable + disable-able
  cli.py               # standalone entry
tests/  docker/  config/
```

A new static tool = a ~50-line file + one registry line, not surgery.

## Container

The worker image stays **slim**: Siegfried (static binary) + Magika + the Python app + the
lightweight CLIs (binwalk, exiftool, mediainfo). The **JVM-heavy and Ghidra-heavy tools run as
`docker-compose` side-car services**, not baked into the worker:

- **pyghidra-mcp** (Ghidra + JVM, ~1.2–1.5 GB) → its own service, reached via the `McpClient`
  port.
- **JHOVE / Apache Tika** (JVM) → side-car services the `Tool` adapters call over HTTP.

This keeps the fast deterministic core's deploy decoupled from the heavy, most-beta RE layer
(it can be upgraded/swapped without rebuilding the worker), and the image small. compose also
runs **autopsy-db** (Postgres — the job store) and **optional minio**. Every binary + base image
**version-pinned**;
`sf -update` bakes a fixed PRONOM at build for reproducibility.

## Testing

- `domain/` tested in isolation with synthetic workspaces. The import gate and filesystem AST test enforce its boundaries.
- Adapters tested against fakes; integration tests behind a `pytest` marker.
- Each static-tool plugin ships a tiny fixture-based test.

## Plugin model

Static analyzers and MCP clients implement the `Tool` / `McpClient` port and self-register via
an **explicit registry** (import the module, it registers). Adding capability = one small
module + one line; removing = delete the module. The core never changes. (Entry-points are for
out-of-tree third-party plugins — a non-goal here.)
