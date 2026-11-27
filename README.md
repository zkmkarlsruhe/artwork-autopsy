# Artwork Autopsy

[![ZKM](https://img.shields.io/badge/ZKM-Karlsruhe-blue)](https://zkm.de)
[![ZKM Open Source](https://img.shields.io/badge/ZKM-Open%20Source-blue)](https://github.com/zkmkarlsruhe)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An automated analysis service that tears into an unknown, undocumented born-digital artwork and works out what it is, what it needs to run, and how to bring it back to life.

## Overview

`artwork-autopsy` ingests a born-digital artwork (a zip, a disc image, a loose bundle) and produces
a concrete, actionable proposal for **how to bring it back to life** — what it is, what's inside,
where the *entry point* is, which legacy runtime/OS it needs, the network hosts it reaches, and
which tools to throw at it. It writes a report, a revival runbook, and a set of suggestions.

Developed at **ZKM | Center for Art and Media Karlsruhe** for the conservation of born-digital art —
works that depend on obsolete operating systems, browser plugins, or multimedia engines (Flash,
Director/Shockwave, early Java–QuickTime, native Win32/Mac binaries). It is the intake/triage brain
in front of a legacy-VM workbench ([`research-vm-controller`](https://github.com/zkmkarlsruhe/research-vm-controller)),
but it **stands alone**: you can run it, test it, and use it with zero of that infrastructure.

> **Researcher hub.** New here? Start with the [**Architecture**](docs/ARCHITECTURE.md) (system
> diagram) · [**Roadmap**](ROADMAP.md) · [**Contributing**](CONTRIBUTING.md) · git-derived
> [**Timeline**](docs/TIMELINE.md) · [**what it can do today**](CAPABILITIES.md). Running the
> service? The web UI serves a researcher **`/about`** page (when `web_ui.enabled`).

## Quickstart

**Prerequisites:** Docker + Docker Compose. An **OpenAI-compatible LLM endpoint** is *optional* —
without one you get the full deterministic report (see below); with one you also get the AI analyst,
so point it at a model that is genuinely good at tool use (a LiteLLM proxy, OpenAI, or any local
`/v1` server).

```bash
# 1. get the code — clone the SUPERSET recursively, not this repo alone.
#    The compose stack builds a side-car (wayback-mcp) from a SIBLING submodule
#    (../wayback-mcp), so autopsy needs its siblings present. The superproject
#    places them for you:
git clone --recurse-submodules https://github.com/zkmkarlsruhe/vmctl vmctl && cd vmctl/artwork-autopsy

# 2. configure the seams
cp .env.example .env
#    Works AS-IS: the default key `sk-nokey` runs deterministic-only (no LLM, no network calls).
#    To also run the AI analyst, set a reachable endpoint + real key in .env:
#      AUTOPSY_LLM__BASE_URL=https://your-endpoint/v1
#      AUTOPSY_LLM__API_KEY=sk-...
#    (the capability→alias names — analysis/fast, analysis/agent, … — must exist on that endpoint.)

# 3. vendor the sibling vmctl-core into the image build context. The Compose build context is
#    this directory, but vmctl-core is a SIBLING submodule (../vmctl-core), and the Dockerfile
#    installs it (the 'drive' storage backend). CI vendors it the same way.
./docker/vendor-core.sh

# 4. bring up the stack — the default is db (Postgres) + api + runner.
#    (The decompiler / RE side-cars are profile-gated: add `--profile re --profile sidecars`
#     for them; without them each deep-reader degrades to a flagged note — that's expected.)
docker compose up -d --build
#    (`make up` does steps 3 + 4 in one go.)

# 5. submit a born-digital work. A ready-made sample ships in this repo:
curl -F file=@examples/sample-netart.zip -F mode=intake http://localhost:8099/jobs
#    -> {"job_id":"job-…","status":"queued"}     (or your own .zip — disc images go INSIDE it)
#    or in the browser: http://localhost:8099/ — drop the .zip, optionally say what you know,
#    confirm the preflight and answer the analysis' questions there.

# 6. watch it and read the report
#    web UI:  http://localhost:8099/?job=<job_id>   (live progress + chat, then the report page)
#    or API:  GET http://localhost:8099/jobs/<job_id>            (status + verdict)
#             GET http://localhost:8099/jobs/<job_id>/artifacts  (JSON: kb, runbook, suggestions)
#             GET http://localhost:8099/jobs/<job_id>/files[/<path>] (every record file)
#             GET http://localhost:8099/jobs/<job_id>/results.zip   (the whole record)
#    (the JSON artifacts carry the same findings as the rendered report page.)
```

**No LLM endpoint?** That's the default. With `sk-nokey` the Docker job runs the full deterministic
core (unpack, formats, run-graph, entry point, dead-endpoint flags) and writes a complete report,
fast — the AI-analyst stages are cleanly skipped (no calls, no timeouts). Set a real endpoint + key
to add the analyst.

**No Docker either — the local static pass:**

```bash
# needs Python >=3.13 and poetry (https://python-poetry.org/docs/#installation)
poetry install                        # add -E drive only for the vmctl-core drive integration
poetry run autopsy analyze --no-llm examples/sample-netart.zip
```

That runs the unpack + format/dependency/runtime detection + run-graph locally and prints the
structured facts — the same static core the agent builds on, without the AI analyst.

The LLM endpoint, storage (local disk, or a vmctl artwork drive via the `drive` extra; S3/MinIO is
not implemented yet), and the side-car tools are all **config seams**
(`.env` / `config.toml`) — see [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full knobs and for
running the decompiler side-cars. State (the Postgres job store + `/state` artifacts) lives in
**named Docker volumes that persist across `up`/`down`** — to start clean, `docker compose down -v`.

> **On the `wayback-mcp` side-car:** it is a *read-only archive **lookup*** — the analyst asks the
> public Internet Archive "was this dead endpoint captured, when, as what content-type?" (it needs
> outbound internet, nothing else). It is **not** a caching/serve-from-archive proxy. Actually
> *replaying* an archived server back to a running artwork is a **revival-time** concern that lives
> in `research-vm-controller`, not here — analysis only asks the question, it does not serve the answer.

## How this software was written: AI vibe-coded, on purpose

**This codebase was written by AI agents, directed by one conservator at ZKM.** Not assisted,
not autocompleted — the code, the tests and most of this documentation were produced by agents
working from prompts and reviewed by a human. You should know that before you weigh anything this
tool tells you about an artwork.

**Why we work this way.** Media-art conservation has an enormous surface and a tiny workforce.
Every work is a different decade, a different runtime, a different undocumented format: a Max 2.x
binary patcher, an Amiga video system, a DVD whose navigation program *is* the artwork. Covering
that surface by hand, at the pace works are decaying, is not something a one-person team does. The
honest comparison is not "AI-written tool vs. hand-written tool" — it is "this tool vs. no tool",
and meanwhile the disks keep failing.

**What we do about the obvious risk.** An agent that writes confident nonsense is worse than no
tool at all, so the design pushes judgement out of the generated code and onto evidence:

- **Deterministic extraction, agentic judgement.** Tools read bytes and report facts; an agent
  interprets them. A finding without a byte behind it is a bug, not a feature.
- **Every finding carries its evidence** — the file, the offset, the magic, the string. You can
  check any claim against the artwork yourself.
- **Coverage is reported honestly.** A walk that only got halfway says so ("partial, N bytes not
  interpreted") instead of presenting a fragment as a whole.
- **Tests are the contract**, and they run on synthetic bytes rather than a lucky fixture, so a
  parser that works by accident fails visibly.
- **Formats we reverse-engineer get written down** under `docs/formats/`, so a finding can be
  re-derived by someone who does not trust us.

**What this does not fix.** Generated code carries generated blind spots, and reviews by the same
family of models share them. Anything this tool asserts about an artwork is a starting point for a
conservator, never a verdict — which is also why the pipeline separates what bytes prove from what
a model concluded, and marks the latter as needing human verification.

## Stance: access-first, not precious

This is about **re-exhibition, not reverent preservation**. We use any tool, rip through the
files, and accept some loss if it means the work *runs and can be shown again*. This is the
proven, mainstream practice of everyone who actually keeps old interactive media alive
(Internet Archive, Rhizome, the demoscene, abandonware). Two rules we keep from that world:

1. **Never destroy the original.** The raw bundle is preserved untouched; everything we do is a
   derived access copy.
2. **Label what we guessed.** Every automated finding is a fallible proposal, flagged as such,
   for a human to accept — never silently applied.

## How it works (the pipeline)

**Deterministic static passes feed a run-graph; an agentic analyst investigates it until the work
is understood.** Facts accumulate on the graph; the LLM judges, it never extracts.

1. **Intake** — a file arrives (web upload / API / Postgres job store), stored as-is.
2. **Static core** (no LLM) — unpack (fork-aware), build the file tree, identify formats
   (Siegfried/magika), extract metadata, parse binaries, detect + dispatch runtime modules. A
   fast quick-pass orients. Scale caps keep a multi-thousand-member bundle from exploding
   (capped-and-logged, never silently truncated). Output: a structured bag of facts, tagged
   host/guest/network.
3. **Orient** — a deterministic bundle portrait (tree + executable metadata) is judged by an LLM:
   it decides the entry point and partitions work from bundled-runtime commodity, then an
   anchor-aware collapse drops the commodity bulk while keeping the judged work members visible.
4. **Run-graph** — the facts become a first-class graph: typed nodes (entry/binary/runtime/data/
   config/network) + edges (imports/reads/contains/connects). **Deep-read** drains every important
   unread node to a fixpoint (per-runtime decompilers, Ghidra via pyghidra-mcp on own-binary
   nodes) and persists recovered sources onto the drive. Findings attach to nodes — no per-round
   duplication.
5. **Analyst session loop** — one pydantic-ai investigator (a dedicated **AGENT** tier) is seeded
   with the deterministic leads and maps the artwork itself, using navigation / graph / extraction
   tools. It runs **until solved or coherent** (no step or token caps by default — a work with 300
   endpoints reviews all 300), bounded only by cooperative cancel and its own coherence judgment;
   a died/incomplete session is re-seeded with its partial report, up to the `max_sessions`
   ceiling (default 100, a runaway backstop). A **network-scope
   gate** keeps it from wandering into opaque runtime internals, and a **researcher on the loop**
   can answer the analyst's questions or push guidance mid-run — the circle-check that steers it
   past dead ends toward the real work. Dead backends get a **wayback prognosis** (capture / serve
   -from-archive proposal).
6. **Synthesis + report** — the graph projects to an `IntakeReport` and the three artifacts:
   verdict, file tree, entry point, runtime/dependency picture, revival runbook, suggested base-VM
   + tool set. A proposal, never auto-applied.

## Two jobs, one engine

- **Artwork intake** — the pipeline above, on an unknown work.
- **Fleet enrichment** — the same engine pointed at a catalog of known legacy-runtime tools, to
  fill their metadata automatically (model proposes → human reviews).

## Shape

- **Standalone or embedded.** Runs as its own service; rvmc (or anything else) is just an API
  client. A simple **web UI** for manual use (disable-able in fleet mode) and a **REST API** for
  agents, over one core.
- **Async** — a **Postgres job store** with subprocess-per-job runners; each job runs isolated in
  its own child process, with heartbeat liveness and live progress events. Scale = more runner
  replicas.
- **Pluggable seams** — LiteLLM endpoint (standalone *or* a fleet gateway), storage (local disk
  or a vmctl artwork drive; an S3/MinIO backend is not implemented yet), all flipped by config.
- **Tiered models** — a fast tier for the quick-pass/classify orientation and a dedicated **agent
  tier** for the analyst investigator, named by alias (`analysis/fast` · `analysis/agent`; plus `analysis/think`, `analysis/vision`,
  `analysis/code`, `analysis/finalize`), never a raw model id.

## Status

The standalone chassis, the Postgres job orchestrator, the deterministic static core, the
run-graph, the runtime-module framework (26 modules plus a `_fallback`), the per-runtime deep readers, and the
agentic analyst (with human-in-the-loop chat) are built. The web / net.art composition module and
the corpus A/B validation of the analyst are in progress. See the
[**Roadmap**](ROADMAP.md) for shipped / in-progress / backfill, and the git-derived
[**Timeline**](docs/TIMELINE.md) for what landed when (`make timeline` regenerates it from `git log`).

## Contribute a module

The system gets sharper with every runtime it learns. A **runtime module** is the unit of
contribution — and in the common case it's just **data**: one entry in
[`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml) describing how to detect a runtime, which
era → base-VM it implies, the ordered conservation recipe, the engines that re-run it, its
identity-defining fidelity risks, and its dead servers. Optionally you add a **deep-reader**
(`src/autopsy/readers/<runtime>.py`) and a **side-car Dockerfile** when a real decompiler can recover
behaviour from the runtime's container.

The model is **polyrepo, modules contributed in-repo via PR** — add the files, open one pull request,
the dispatcher picks it up. Start here:

- [**Add a runtime module — author guide**](docs/CONTRIBUTING-MODULES.md) — step-by-step flow, a
  worked example (the Director module / a bundled Director projector), and a copy-paste catalog template.
- [**Scaffolds**](docs/scaffold/) — an annotated
  [`module-template.yaml`](docs/scaffold/module-template.yaml) and a
  [`deep_reader_stub.py`](docs/scaffold/deep_reader_stub.py) (the `DeepReader` contract +
  degrade-to-flagged-note).
- [**CONTRIBUTING.md**](CONTRIBUTING.md) — dev setup (poetry), running the side-cars, and the charter
  gates (ports-and-adapters, framework-free domain, the import-ban). Be kind:
  [Code of Conduct](CODE_OF_CONDUCT.md).

Bug reports and new-module proposals use structured issue templates (no more "it doesn't work") —
open an issue to see them.

## Documentation map

| Doc | What it is |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The system at a glance — a Mermaid diagram + how to read it |
| [`docs/DESIGN.md`](docs/DESIGN.md) | The full plan: stance, the static↔AI pipeline, the three artifacts, build plan |
| [`docs/STRUCTURAL_LOOP.md`](docs/STRUCTURAL_LOOP.md) | The run-graph-driven targeted-analysis loop |
| [`docs/ENGINEERING.md`](docs/ENGINEERING.md) | The engineering charter (ports & adapters, the import-ban) |
| [`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml) | The runtime-module DATA (where new runtimes land) |
| [`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md) | Add a runtime module — step-by-step, worked example, templates |
| [`docs/design/`](docs/design/) | Runtime modules, detection ladder, arsenal, classifier + fingerprint, agentic-investigation design |
| [`ROADMAP.md`](ROADMAP.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`docs/TIMELINE.md`](docs/TIMELINE.md) | Direction · how to help · build history |

## Part of the vmctl family

An artwork flows **analysis → workbench → exhibition**:

1. **Analysis** — [`artwork-autopsy`](https://github.com/zkmkarlsruhe/artwork-autopsy) (this repo) works out what the artwork is and what it needs to run.
2. **Workbench** — [`research-vm-controller`](https://github.com/zkmkarlsruhe/research-vm-controller) revives it in a period VM.
3. **Exhibition** — [`exhibition-vm-controller`](https://github.com/zkmkarlsruhe/exhibition-vm-controller) runs a self-healing exhibition copy.

Superproject with the family repositories as submodules: [`zkmkarlsruhe/vmctl`](https://github.com/zkmkarlsruhe/vmctl) · project site: [vmctl.org](https://vmctl.org)

## License

MIT — see [`LICENSE`](LICENSE). © 2026 Marc Schütze @ ZKM | Center for Art and Media Karlsruhe.
A **ZKM Open-Source project**, part of the vmctl family, led by Marc Schütze as head researcher.
