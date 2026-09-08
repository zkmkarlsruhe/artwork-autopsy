# Add a runtime module — author guide

This is the **concrete, step-by-step** way to teach `artwork-autopsy` a new legacy runtime. The model
is **polyrepo, contributed in-repo via PR**: you add a few files to this repo, open a pull request
against `main`, and the dispatcher picks your module up automatically — no engine code to touch for
the common case.

A runtime module is, at minimum, **one YAML entry** in [`src/autopsy/runtime/runtime-catalog.yaml`](../src/autopsy/runtime/runtime-catalog.yaml).
That entry is DATA (charter rule #5: *catalogs are data, not code*). Optionally — when a runtime
needs a real decompiler — you add a **deep-reader** (`src/autopsy/readers/<runtime>.py`) and a
**side-car Dockerfile** (`docker/<runtime>-deep-read.Dockerfile`).

> Read first, for the *why*: [`runtime-modules-design.md`](design/runtime-modules-design.md) (the
> `RuntimeModule` contract + dispatch/composition) and
> [`runtime-detection-design.md`](design/runtime-detection-design.md) (the layered detection ladder).

---

## What a module is — the three surfaces

| Surface | Where it lives | Required? | What it does |
|---|---|---|---|
| **Catalog entry** | `src/autopsy/runtime/runtime-catalog.yaml` | **Yes** | Detection + `era_os_hint`→`base_vm` + `env_recipe` + `re_runner` + `fidelity_notes` + `known_endpoints`. Pure data; the dispatcher reads it. |
| **Deep-reader** | `src/autopsy/readers/<runtime>.py` | Optional | The runtime-specific *decompile* (ProjectorRays/JADX/JPEXS/…). Implements the `DeepReader` contract; **must degrade to a flagged note** when its side-car is absent. |
| **Side-car Dockerfile** | `docker/<runtime>-deep-read.Dockerfile` | Optional | Packages a heavy/native decompiler (C++/JVM) as an OpenAPI HTTP service the deep-reader calls (`readers/_sidecar_client.py`). |

**Most modules are catalog-only.** Add a deep-reader *only* when there is a real tool that recovers
behaviour from the runtime's container (Lingo from a `.dir`, bytecode→source from a `.jar`). If there
is no such tool, leave the deep-reader out — the routing layer already degrades to a precise flagged
note for you.

Where each piece is consumed (no plumbing for you to write):

- The dispatcher ([`src/autopsy/runtime/dispatch.py`](../src/autopsy/runtime/dispatch.py)) runs every
  module's detection over every member, **composes** all that fire (union plans, merge env recipes
  host→guest→network), and emits `Finding` objects.
- The graph projection ([`src/autopsy/domain/graph/projection.py`](../src/autopsy/domain/graph/projection.py))
  folds those into `layers.guest.runtime`, `suggestions.base_vm` (from your `era_os_hint`), the
  runbook, the network layer, and the fidelity risks.
- The routing deep-reader ([`src/autopsy/readers/routing.py`](../src/autopsy/readers/routing.py)) sends a
  node to your deep-reader by `module_id`; without one it emits a flagged note naming the tool to wire.

---

## The flow, in five steps

1. **Pick the id + aliases.** Choose a stable `id` (the dispatch key, e.g. `director`, `java`) and the
   `aliases` a conservator might *declare* (`shockwave`, `lingo`, …). The id is also how the routing
   deep-reader finds your reader.
2. **Describe detection.** `extensions` (cheap, low-confidence alone) + `magic_bytes` (high) +
   `container`/`embedded_strings` (the structural/packaged-EXE signatures). **Parse, never execute.**
3. **Set the era → base VM.** `era_os_hint.base_vm` is what feeds `suggestions.base_vm`. Use a concrete
   class (`windows-xp`, `windows-98`, `mac-os-9`, …) when the runtime pins an OS; use `any` /
   `any-browser` for OS-agnostic runtimes (JVM/Flash) — the projection resolves those to the period
   replay base, it will **not** collapse to `None`.
4. **Write the conservation recipe.** `env_recipe` (ORDERED: base-OS → install engine → deps →
   config — *modify the environment, not the art*), `re_runner` (modern + original engines),
   `fidelity_notes` (identity-defining experiential risks), `known_endpoints` (dead servers → proxy).
5. **(Optional) Add the deep-reader + side-car**, then add tests. Open the PR.

Validate locally with `make check` (ruff + mypy on `domain/` + the import-ban + the full test suite).

---

## Worked example — how the **Director** module was added (a bundled Director projector)

Director is the reference because it uses **all three surfaces**. Trace it end-to-end:

### 1. The catalog entry (`src/autopsy/runtime/runtime-catalog.yaml`)

```yaml
  - name: Macromedia/Adobe Director & Shockwave
    id: director
    aliases: [director, shockwave, macromedia director, lingo, dcr, dxr, dir]
    layer: guest
    extensions: [".dir", ".dxr", ".dcr", ".cst", ".cxt", ".cct", ".x32", ".x16"]
    magic_bytes:
      - {offset: 0, hex: "52 49 46 58", ascii: "RIFX", note: "RIFF-like container, BIG-endian"}
      - {offset: 0, hex: "58 46 49 52", ascii: "XFIR", note: "byte-reversed little-endian on-disk form"}
    container:
      codec_4cc:       # the 4cc at offset 8 decides DIR vs cast vs compressed
        - {cc: "MV93", means: "movie (uncompressed)", ext: ".dir/.dxr"}
        - {cc: "APPL", means: "projector wrapper (movie embedded in EXE)", ext: "inside .exe"}
    embedded_strings:  # how to tell a Director PROJECTOR .exe from a generic PE
      projector_movie_marker: ["XFIR....LPPA", "RIFX....APPL"]
      dlls: ["IML32.DLL", "DIRAPI.DLL", "Proj.dll", "lingo"]
    confidence: high
    era_os_hint:
      eras:
        - {era: "D6-D8.5 1997-2001", os: "win98/2000/xp + Mac OS 8/9"}
      base_vm: windows-xp          # → suggestions.base_vm
    analysis_plan:
      - {tool: "ProjectorRays", action: "decompile", extract: ["Lingo source", ".dcr/.dxr → .dir"]}
    env_recipe:
      - {layer: host,  step: "Provision a Win-XP-class VM (Win98/2000/XP per era hint)."}
      - {layer: guest, step: "Install the matching Shockwave/Director Player runtime IN THE VM."}
      - {layer: guest, step: "Launch the projector .exe. Original assets stay untouched."}
    re_runner:
      modern:   ["DirPlayer (Rust/WASM)", "ScummVM Director engine"]
      original: ["Shockwave Player (EOL 2019) in a period browser/VM"]
    fidelity_notes:
      - {layer: guest, risk: "frame-rate/tempo timing — runs TOO FAST on modern CPUs (pacing IS the work)."}
      - {layer: host,  risk: "if fullscreen: CRT-vs-LCD look (palette/dithering tuned for phosphor)."}
    known_endpoints:
      - {host: "download.macromedia.com", use: "Director Xtras auto-download", status: "dead → proxy"}
    notes: >
      Endianness tracks the authoring CPU, not Win-vs-Mac. Decide format from the offset-8 codec.
```

That single entry already gives a Director artwork: a `runtime` finding, a merged runbook
(host→guest→network), `suggestions.base_vm = windows-xp`, fidelity risks, and the dead Macromedia
endpoint flagged for proxying — **with zero engine code**.

### 2. The deep-reader (`src/autopsy/readers/director.py`)

Director needs a *real* decompiler — Ghidra produces nothing on a RIFX/XFIR container, so the
`DirectorDeepReader` shells into a **ProjectorRays** side-car to recover Lingo (and runs a pure-Python
RIFX chunk-map locally so it yields *something* even with no side-car). It implements the `DeepReader`
contract (`available` + `deep_read_binary`) and — critically — **degrades to a flagged note** when the
side-car is absent. See [`scaffold/deep_reader_stub.py`](scaffold/deep_reader_stub.py) for the
copy-paste skeleton of exactly this shape.

### 3. The side-car (`docker/director-deep-read.Dockerfile`)

Packages ProjectorRays (C++/CMake) into a container exposing a small OpenAPI HTTP service the
deep-reader calls (`readers/_sidecar_client.py`). Wired in `docker-compose.yml`; the service URL
lands in `SidecarSettings.director_deep_read_url`.

### 4. Wiring (already generic — usually nothing to do)

The router in [`src/autopsy/readers/routing.py`](../src/autopsy/readers/routing.py) maps `module_id →
deep-reader`. For Director it is already wired in `build_routing_deep_reader_from_settings`. If you add
a brand-new deep-reader, add one line there binding your `id` to your reader; until then the router
emits a flagged note naming your tool, so the pipeline stays green.

### 5. Tests

Mirror [`tests/test_director_deep_reader.py`](../tests/test_director_deep_reader.py): assert the
degrade-to-flagged-note path (no side-car) and the parse path on a tiny synthetic container. A
catalog-only module needs no deep-reader test, but **do** add a dispatch/detection assertion (see
[`tests/test_runtime_modules.py`](../tests/test_runtime_modules.py)).

---

## Copy-paste catalog-entry template

Every field documented. Drop this under `modules:` in
[`src/autopsy/runtime/runtime-catalog.yaml`](../src/autopsy/runtime/runtime-catalog.yaml), fill it in, delete what doesn't apply. A
fuller annotated copy lives at [`scaffold/module-template.yaml`](scaffold/module-template.yaml).

```yaml
  - name: <Human label of the runtime>
    id: <stable_dispatch_key>          # lowercase; ALSO the deep-reader routing key + alias target
    aliases: [<declared>, <runtime>, <names>]  # case-insensitive substrings a curator/KB may declare
    layer: guest                       # primary conservation layer: host | guest | network
    extensions: [".ext"]               # cheap first-pass signal (LOW confidence alone)
    magic_bytes:                       # byte signatures (HIGH confidence) — parse, never execute
      - {offset: 0, hex: "AA BB CC DD", ascii: "MGK", note: "what this proves + disambiguation gotchas"}
    container:                         # OPTIONAL structural signals (RIFF chunks, ZIP members, atoms)
      header: "<how the header is laid out>"
    embedded_strings:                  # OPTIONAL: signatures that pin a PACKAGED projector/runtime EXE
      dlls:    ["RUNTIME.DLL"]
      strings: ["Vendor", "Player name"]
    pronom:                            # OPTIONAL PUID(s) where they exist (many legacy formats have none)
      - {puid: "fmt/xxx", desc: "<format>"}
    confidence: high                   # confidence of a POSITIVE match on the STRONGEST signal present
    era_os_hint:                       # era → base-OS class — THIS feeds suggestions.base_vm
      eras:
        - {era: "<era label + years>", os: "<period OS>"}
      base_vm: windows-xp              # concrete class, OR `any`/`any-browser` for OS-agnostic runtimes
    analysis_plan:                     # runtime-specific deep-read (the decompiler/dumper to run)
      - {tool: "<Decompiler>", action: "decompile", extract: ["<what>"], url: "<repo>"}
    env_recipe:                        # ORDERED runbook: base-OS → install engine → deps → config
      - {layer: host,  step: "Provision a <era> VM."}
      - {layer: guest, step: "Install the <runtime> engine IN THE VM."}
      - {layer: guest, step: "Launch <entry>. Original assets stay untouched."}
    re_runner:                         # the engines that actually RUN it
      modern:   ["<modern re-implementation>"]
      original: ["<period engine in a VM>"]
    fidelity_notes:                    # identity-defining experiential risks for THIS runtime
      - {layer: guest, risk: "<timing / behaviour risk — what breaks the work's identity>"}
      - {layer: host,  risk: "<display / scaling / CRT-vs-LCD risk>"}
    known_endpoints:                   # the runtime's known (now-dead) servers → proxy/serve-from-archive
      - {host: "<host>", use: "<what it served>", status: "dead → wayback/pywb proxy"}
    notes: >                           # caveats / disambiguation prose
      <gotchas a future contributor needs>
```

---

## When (and how) to add a deep-reader + side-car

Add a deep-reader **only when a real tool recovers behaviour** from the runtime's own container
(decompile bytecode → source, dump scripts, map a proprietary container). Skip it otherwise — the
flagged-note seam already documents the gap precisely.

**The `DeepReader` contract** (from [`src/autopsy/domain/ports.py`](../src/autopsy/domain/ports.py)):

```python
@property
def available(self) -> bool: ...                 # is a side-car configured + reachable?
async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]: ...
```

**Three non-negotiable rules** (charter + the graceful-degradation contract):

1. **Degrade, never crash.** If the side-car is unset/unreachable, return **one flagged `re-deep-read`
   note** (`detail.status == "flagged"`) — do not raise into the deterministic pipeline.
2. **Parse, never execute** the artwork; the side-car runs the *decompiler*, not the work.
3. **No `pydantic_ai`** — deep-readers live in `readers/` and are LLM-free; the import ban allows
   `pydantic_ai` only inside `ai/` (`scripts/check_import_ban.py` enforces this).

Start from [`scaffold/deep_reader_stub.py`](scaffold/deep_reader_stub.py) — it shows `available`,
`deep_read_binary`, the optional always-on pure-Python pass, and the `_flag(...)` degrade path. Then
package the heavy tool in `docker/<runtime>-deep-read.Dockerfile` (model:
[`docker/director-deep-read.Dockerfile`](../docker/director-deep-read.Dockerfile)), add the container
to `docker-compose.yml`, expose it in `SidecarSettings`, and bind it in
`build_routing_deep_reader_from_settings`.

---

## Checklist (the PR template enforces this)

- [ ] Catalog entry added under `modules:` in `src/autopsy/runtime/runtime-catalog.yaml`, all fields filled or
      intentionally omitted.
- [ ] `era_os_hint.base_vm` set (concrete class, or `any`/`any-browser` for OS-agnostic runtimes).
- [ ] Detection cites real bytes (magic offsets / container 4ccs / PUIDs).
- [ ] `env_recipe` is ordered host→guest→network and *modifies the environment, not the art*.
- [ ] (If a deep-reader) implements the `DeepReader` contract **and degrades to a flagged note**.
- [ ] (If a side-car) `docker/<runtime>-deep-read.Dockerfile` + compose wiring + settings + routing.
- [ ] Tests added (detection/dispatch; deep-reader degrade path if applicable).
- [ ] `make check` green (ruff + mypy(domain) + import-ban + tests).

## Before you write a parser: check whether it already exists

A file-format walker is the most tempting thing to hand-write and the most likely to already exist.
Search PyPI and GitHub **before** building one, and record the decision in the module docstring.

- `amiga_hunk` parses the container with **amitools** (maintained, dependency-free, knows more block
  types than our hand-rolled walk did) and keeps only the conservation question as our code: which
  `*.library` / `*.device` the program opens at run time.
- `amiga_icon` deliberately does NOT use `amigainfo`: it would pull in Pillow to read 78 header bytes
  plus a bitmap length. A dependency has to earn its seam.
- `amiga_iff` is our own because no usable IFF/ILBM package exists on PyPI.

The rule: **the library owns the container, we own the judgement.** Parsing BMHD is a solved problem;
deciding that `hires+lace` at 736×482 means NTSC overscan and is identity-defining is ours.

**Open task:** the tools written before this rule (`quicktime`, `director_cast`, `nes_rom`,
`hypercard_behavior`, `java_fingerprint`, `mac_resource`, `dvd_ifo`, `amiga_iff`) have not been
audited against it. When you touch one, check it.

When a format turns out to be genuinely undocumented, write the description down under
`docs/formats/` so the next collection does not have to rediscover it — see
`docs/formats/max-pmax-binary-patcher.md`.
