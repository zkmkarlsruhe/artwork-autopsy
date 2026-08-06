# Contributing

`artwork-autopsy` is a researcher-facing conservation tool. There are four ways to help, roughly in
order of leverage. Start with the design corpus to understand the stance:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (the system),
[`docs/DESIGN.md`](docs/DESIGN.md) (the why),
[`docs/ENGINEERING.md`](docs/ENGINEERING.md) (the charter).

By participating you agree to our [Code of Conduct](CODE_OF_CONDUCT.md).

> **The model: polyrepo, modules contributed in-repo via PR.** A new runtime is a small set of files
> you add here (a catalog entry + optionally a deep-reader + a side-car Dockerfile) and submit as one
> pull request. The full author guide is [`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md).

---

## (a) Send example artworks — the highest-leverage contribution

The system gets sharper with every real born-digital work it sees. We are building an
**examples corpus** to validate detection, multi-module composition, and the runbooks against ground
truth.

**Format — one zip with a top-level description.** Bundle the artwork as a single archive with a
short plain-text/Markdown description **at the top level** (e.g. `README.txt` / `description.md`)
covering whatever you know:

- title · artist · year
- the runtime(s) you believe it uses (this becomes a **HUMAN-authority** declared-runtime prior)
- the intended host OS / display (CRT vs LCD) / peripherals
- intended behaviour ("full-screen, runs forever", "reaches a now-dead server", …)
- anything the bytes can't reveal

That description maps straight onto the intake-context fields the pipeline already accepts
(`host_os` / `runtime` / `year` / `peripherals` / `network_notes` / `intended_behaviour`).

**Where to send.** ZKM contributors use the **ZKM cloud share** (ask marc for the drop link).
External researchers: open an issue describing the work and we'll arrange transfer — please confirm
you have the rights to share it.

> Preservation rule we keep: **never destroy the original**. The raw bundle is preserved untouched;
> everything the tool produces is a derived access copy.

## (b) Add a runtime MODULE

A runtime is an **expert module**, expressed as **data** in
[`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml) — not code. Adding support for a new runtime
(or sharpening an existing one) is a catalog entry. Each module co-locates everything needed to
*identify, analyse, re-run, and conserve* one runtime.

> **Full author guide:** [`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md) — the
> step-by-step flow, a WORKED example (the `director` module / a bundled Director projector), the three contribution
> surfaces (catalog entry · optional deep-reader · optional side-car), when/how to add a deep-reader,
> and the PR checklist. Copy-paste scaffolds live in [`docs/scaffold/`](docs/scaffold/): an annotated
> [`module-template.yaml`](docs/scaffold/module-template.yaml) and a
> [`deep_reader_stub.py`](docs/scaffold/deep_reader_stub.py) showing the `DeepReader` contract +
> degrade-to-flagged-note. To file a proposal first, use the **new runtime module** issue template.

The `RuntimeModule` shape
([`docs/design/runtime-modules-design.md`](docs/design/runtime-modules-design.md)):

```yaml
- name: <human label>
  id: <stable dispatch key>          # also the declared-runtime alias target
  aliases: [...]                     # strings a curator/KB "declared runtime" may use
  layer: host | guest | network      # primary conservation layer
  extensions: [".ext", ...]          # cheap first-pass signal (low confidence alone)
  magic_bytes: [{offset, hex, ascii, note}]   # byte signatures (high confidence)
  container: {...}                   # structural signals (RIFF/ZIP/PE-dir/atom 4cc)
  embedded_strings: {...}            # signatures that pin a packaged projector/runtime EXE
  pronom: [{puid, desc}]             # PUID(s) where they exist (many legacy formats have none)
  confidence: high | medium | low    # of a positive match on the STRONGEST signal present
  era_os_hint: {eras, base_vm}       # era → base-OS class (feeds suggestions.base_vm)
  analysis_plan: [{tool, action, extract}]    # runtime-specific deep-read (decompiler/dumper)
  env_recipe: [{layer, step}]        # ORDERED runbook: base-OS → install player → deps → config
  re_runner: {modern: [...], original: [...]} # engines (Ruffle/DirPlayer/CheerpJ/X_ITE/…)
  fidelity_notes: [{layer, risk}]    # identity-defining experiential risks for THIS runtime
  known_endpoints: [{host, use, status}]      # the runtime's known (dead) servers → proxy
  notes: >                           # caveats / disambiguation
```

Rules for a good module:

- **Parse, never execute** — detection reads bytes and parses headers; it never runs the artwork.
- **Cite your bytes** — magic offsets, container signatures, PRONOM PUIDs, and disambiguation gotchas
  belong inline (see the Director RIFX/XFIR and Java `CAFEBABE`/Mach-O entries for the bar).
- **"Modify the environment, not the art"** — `env_recipe` builds the *environment around* the
  untouched work (the supply-the-engine pattern); patching the art is a last-resort flagged deviation.
- **Multi-module is normal** — real artworks need several runtimes at once; modules compose
  (union analysis plans, merge env recipes in host→guest→network order). You don't wire composition;
  the dispatcher does. Just describe your one runtime well.

The detection ladder that consumes the catalog is
[`docs/design/runtime-detection-design.md`](docs/design/runtime-detection-design.md).

## (c) Dev setup + the charter rules

```bash
poetry install            # Python 3.13, src/ layout
make check                # lint (ruff) + types (mypy on domain/) + import-ban + tests — the gates
make run                  # uvicorn API + web UI on :8099 (standalone; run a runner for jobs)
make up                   # full docker compose stack: db (Postgres) · api · runner
make timeline             # regenerate docs/TIMELINE.md + timeline.json from git
```

Jobs run through a **Postgres job store** with subprocess-per-job **runners** (`autopsy runner`) —
there is no separate broker. `make up` starts `db` + `api` + `runner`; the deep-read/RE side-cars are
profile-gated (`docker compose --profile re --profile sidecars up`).

`make check` runs every gate a PR must pass; run it before opening one. The pieces individually:
`make lint` (ruff), `make type` (mypy on `domain/`), `make import-ban` (the `pydantic_ai` confinement
grep), `make test` (pytest).

**Running the deep-reader side-cars.** Heavy/native decompilers (pyghidra-mcp, ProjectorRays for
Director, JADX for Java) run as `docker-compose` side-cars — the worker image stays slim. `make up`
brings the stack up; each deep-reader **degrades to a flagged note** when its side-car is absent, so
`make check` and `autopsy analyze … --no-llm` stay green with no containers running. The side-car
service URLs are configured in `SidecarSettings` (`*_deep_read_url`) and wired in
`docker-compose.yml`; a deep-reader calls its side-car over HTTP (OpenAPI,
`readers/_sidecar_client.py`).

**Where a contributor adds things** (the module surface, see
[`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md)):

| You're adding… | It goes in… |
|---|---|
| A runtime's detection + recipe (the common case) | `src/autopsy/runtime/runtime-catalog.yaml` (one entry under `modules:`) |
| A runtime-specific decompiler | `src/autopsy/readers/<runtime>.py` (the `DeepReader` contract) |
| A heavy/native decompiler's container | `docker/<runtime>-deep-read.Dockerfile` + `docker-compose.yml` |
| Wiring a new deep-reader to its module id | `src/autopsy/readers/routing.py` (one line) |
| A new deterministic static tool | `src/autopsy/static/tools/<tool>.py` (~50 lines + one registry line) |

**The charter rules** (enforced; see [`docs/ENGINEERING.md`](docs/ENGINEERING.md)) — these are what
keep model/framework churn from rippling through the codebase:

1. **Ports & adapters (hexagonal).** The `domain/` core depends only on `Protocol`s; concrete
   frameworks live in adapter packages. A model swap is one config line; a framework swap is one
   adapter.
2. **The domain is framework-free.** No web/queue/LLM framework may be imported in `domain/`.
3. **The import-ban.** `pydantic_ai` may be imported **only** inside `ai/` — a CI grep
   (`scripts/check_import_ban.py`, `make import-ban`) fails the build otherwise. `Agent`,
   `RunContext`, `@agent.tool`, `ModelRetry` must never escape the adapter.
4. **Static tools are plain callables** returning plain pydantic/dataclass results, registered in an
   **explicit** registry. A new static tool = a ~50-line file + one registry line, not surgery.
5. **Catalogs/playbooks are data, not code** — runtimes, the approach playbook, and prompts are config
   a conservator can extend without touching the engine.
6. **LLM via aliases only** — the engine names `analysis/fast` / `analysis/think`, never a model id.

Docker: the worker image stays slim (Siegfried + magika + light CLIs); JVM/Ghidra-heavy tools
(pyghidra-mcp, JHOVE, Tika) run as `docker-compose` side-cars behind ports.

## (d) The design corpus — pointers

| Doc | What it covers |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The system diagram (Mermaid) + how to read it |
| [`docs/DESIGN.md`](docs/DESIGN.md) | The full plan: stance, the static↔AI pipeline, artifacts, build plan |
| [`docs/STRUCTURAL_LOOP.md`](docs/STRUCTURAL_LOOP.md) | The run-graph-driven targeted-analysis loop |
| [`docs/ENGINEERING.md`](docs/ENGINEERING.md) | The engineering charter (ports & adapters, the import-ban) |
| [`docs/MODELS.md`](docs/MODELS.md) | Model tiers, MCP servers, the agent-framework decision |
| [`src/autopsy/runtime/runtime-catalog.yaml`](src/autopsy/runtime/runtime-catalog.yaml) | The runtime-module DATA (where (b) lands) |
| [`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md) | **Add a runtime module** — step-by-step, worked example, templates |
| [`docs/scaffold/`](docs/scaffold/) | Copy-paste module-entry template + a deep-reader stub |
| [`docs/design/`](docs/design/) | Runtime modules, detection ladder, arsenal, classifier + fingerprint, agentic-investigation design |
| [`ROADMAP.md`](ROADMAP.md) | Shipped / in-progress / backfill order |
| [`docs/TIMELINE.md`](docs/TIMELINE.md) | Git-derived build history (`make timeline`) |

### Submitting changes

Work on a branch, run `make check` (and `make timeline` if you've added commits), keep commits in
logical chunks with conventional-commit subjects (`feat:` / `fix:` / `docs:` — the timeline groups by
these), and open a PR. Don't commit secrets (env/file only).
