# runtime-detection-design.md — how the runtime dispatch consumes the catalog

**Status:** IMPLEMENTED (superseded framing) · **Date:** 2026-06-24, revised 2026-08-03 · **For:** `artwork-autopsy`
**Reads:** `runtime-catalog.yaml` (the data) · **Companion:** `runtime-modules-design.md` (the `RuntimeModule` protocol + dispatch + composition)

> **2026-08-03 — the design below is now the shipped reality, with one change:** the old
> `static/tools/detect_runtime.py` (a shallow `ext → (label, engine)` dict) has been **deleted**. The
> catalog dispatch — `runtime/dispatch.py` + `CatalogModule.matches` (`runtime/models.py`), invoked by
> `_dispatch_phase` — is the **single** runtime detector. It is pure-Python (parse-never-execute), so
> there is no separate deterministic tool behind it. Where this doc says "`detect_runtime`", read "the
> runtime dispatch". Palm OS `.prc` (mapped by the old flat dict) is a **deliberately dropped** format —
> no catalog module covers it.

---

## 0. The problem this fixes

The current `detect_runtime.py` is a shallow `ext → (label, engine)` dict with a tiny magic-byte fallback. It misses real artworks:

- **A Windows Director RIFX/XFIR projector work** (Director) — a renamed/odd-extension `.dir`/projector, or a `.dcr` whose runtime the flat map saw only by extension; it never read the **RIFX/XFIR + offset-8 codec** that *proves* Director, and never recognised the **projector `.exe`** (an `XFIR…LPPA`/`RIFX…APPL` embedded movie inside a PE).
- **A Java/QuickTime-for-Java (MRJ) work** (Java + QuickTime) — a `.jar` AND a `.mov`. The flat map can emit one runtime per file but has **no notion that one artwork needs SEVERAL runtimes at once**, no codec-level read of whether the `.mov` actually pins QuickTime, and no `0xCAFEBABE`/Mach-O disambiguation.

The fix is a **data-driven, layered, multi-runtime detector** that consumes the catalog and emits the same `Finding` objects, but correctly and composably. Detection becomes the front-half of a **runtime-module dispatcher** (see companion doc).

---

## 1. Design principles (anchored to the existing model)

1. **Deterministic owns ground truth** (playbook `deterministic_owns_ground_truth`, `model.Authority`). Bytes (magic / container / imports) beat extension; extension beats nothing; the LLM fallback is lowest. A catalog hit on `magic_bytes`/`container` is `Confidence.HIGH`; an extension-only hit is `Confidence.MEDIUM`; the AI-fallback module is `Confidence.LOW` / `Authority.LLM_FALLBACK`.
2. **Pure Python, never degrades** (the current tool's contract, `parse_never_execute`). Detection reads bytes and parses headers; it never executes the artwork and never `ldd`s it.
3. **Multi-runtime is normal, not an error.** A single member can match multiple signals; a single artwork routinely needs multiple runtimes (a Java/QuickTime-for-Java work). The tool returns findings for **every** module that matches.
4. **Declared runtime is a first-class input.** If a conservator (`JobContext.runtime`) or the KB already names the runtime, that *routes* dispatch — detection then only confirms/refines.
5. **Catalog is data** (charter). `detect_runtime.py` is a thin, generic engine over `runtime-catalog.yaml`; conservators grow the catalog, not the code.

---

## 2. The layered detection ladder (deterministic, ordered)

For each member (and once per job for the declared-runtime check), resolve in this strict order. **Stop conditions are per-layer, but a member may legitimately match more than one module** — collect all, don't short-circuit across modules.

```
LAYER 0  DECLARED      JobContext.runtime / KB description  →  match against module.aliases
                       (case-insensitive substring). If hit → load that module DIRECTLY,
                       authority = HUMAN. Detection (layers 1-4) then runs to CONFIRM/REFINE,
                       never to override the human unless a DETERMINISTIC byte signal contradicts.

LAYER 1  EXTENSION     Path(member).suffix.lower() ∈ module.extensions   → candidate, conf=MEDIUM
                       (weak alone; a candidate to be confirmed by 2-4)

LAYER 2  MAGIC BYTES   read first N bytes (+ tail for projector trailers); match module.magic_bytes
                       by {offset, hex}.  → conf=HIGH.  Disambiguators run here:
                         · 0xCAFEBABE: read BE uint32 @4 — ≥43 = Java class, ≤~18 = Mach-O fat (skip).
                         · PE: MZ@0 → u32 @0x3C → PE/NE/LE at that offset.
                         · QuickTime: atom 4cc @4 (moov/mdat/…/ftyp 'qt  ').

LAYER 3  CONTAINER     structural parse for modules whose magic matched a generic container:
                         · Director RIFX/XFIR → read offset-8 codec 4cc (MV93/FGDM/APPL/…).
                         · ZIP (PK..) → is it a .jar? look for META-INF/MANIFEST.MF; read Main-Class.
                         · PE → read Subsystem (GUI/console) + walk import dir → dll_runtime_map;
                                read data-dir 14 / BSJB → .NET.
                         · QuickTime → read stsd codec 4cc → runtime-vs-transcode decision.
                         · HTML → enumerate <applet>/<embed>/<object> plugin embeds + external URLs.
                       → conf=HIGH; this is where Director, QuickTime-codec, PE-imports, and the
                       web-plugin composition are actually PROVEN.

LAYER 4  EMBEDDED-STR  string/heuristic signatures inside binaries that have no clean container:
                         · projector EXEs (Director APPL scan; Flash 0xFA123456 EOF-8 trailer;
                           Authorware 'Authorware'+runa?w32+trailing blob).
                         · HTML applet/plugin embeds (also a layer-3 signal for web_html).
                       → conf=MEDIUM-HIGH depending on signal strength.

FALLBACK              no module fired on any layer → load `_fallback` (AI-assisted), conf=LOW,
                       authority=LLM_FALLBACK → emit a flagged GUEST finding + runbook FLAG
                       (needs-human). NEVER force a wrong guess (open-world zoo tail).
```

**Confidence rule (single source):** a module's emitted confidence = the strongest layer that fired for it (container/magic = HIGH, extension-only = MEDIUM, fallback = LOW). When extension says X but a container parse says Y, **Y wins and X is dropped** (deterministic override) — this is exactly the Windows Director projector case (`.dir`-by-ext confirmed, or contradicted-and-corrected, by the offset-8 codec).

---

## 3. What `detect_runtime` emits (unchanged Finding shape, richer payload)

The tool keeps its current signature `detect_runtime(target, context) -> list[Finding]` and its two finding kinds, so nothing downstream breaks. Per matched module it emits:

- a **`runtime`** finding (`Layer.GUEST`): `summary="required runtime: {module.name}"`, `detail={runtime, basis (which layer fired), status:"open", module_id, declared:bool}`, `confidence` per §2, `target_path`.
- a **`runtime-suggestion`** finding (`Layer.GUEST`): `summary="supply the engine: {re_runner.modern[0] or original[0]}"`, `detail={runtime, suggested_engine, analysis_plan, env_recipe, fidelity_notes, known_endpoints}` — i.e. the **whole module payload** rides along so the graph projection can build the runbook without re-reading the catalog.

New (additive, optional) finding kinds the richer module shape enables — all `Layer.GUEST`/`HOST`/`NETWORK` as appropriate, so they slot straight into existing projection:

- **`fidelity_risk`** seeds (from `module.fidelity_notes`) → `IntakeReport.fidelity_risks`.
- **`dead-link`/`network`** seeds (from `module.known_endpoints`) → `network` nodes.
- a **`base_vm_hint`** carried in the `runtime` finding's `detail.era_os_hint` → feeds `_project_base_vm`.

Because findings carry `target_path`, the existing **graph accretion** (STRUCTURAL_LOOP.md — findings attach to a node id; no per-round re-emission) handles dedup for free.

---

## 4. How it feeds `guest.runtime` + `suggestions.base_vm` + the run graph

This wires into the *existing* projection in `domain/graph.py` (`project` + `_project_base_vm` + `build_suggestions`) — no new pipeline plumbing, just richer inputs:

1. **`build_run_graph`** already turns `binary_parse` import findings into `imports` edges + `runtime`/`dll` nodes. **Extend it** so each `detect_runtime` `runtime` finding upserts a `NodeRole.RUNTIME` node (id = `runtime:{module_id}`, `detail.runtime = module.name`, `detail.era_os_hint`), and (for `web_html`/composition) links the entry node `imports`→each composed runtime node.
2. **`project`** already does `kb.layers.guest.runtime = sorted({runtime nodes})`. With multiple runtime nodes this **naturally yields the multi-runtime list** (`["Java (JVM)", "Apple QuickTime"]` for a Java/QuickTime-for-Java work) — no change needed.
3. **`_project_base_vm`** already maps Windows+OpenGL/Director/Flash/QuickTime → `windows-xp`. **Extend** its keyword set to read the catalog's `era_os_hint.base_vm` directly (so `classic_mac` → `mac-os-9`, `dos` → `dosbox`, `dotnet` → `windows-7`), and to take the **most-specific** of the composed modules (native_pe XP + dotnet Win7 → Win7). This produces `suggestions.suggested_base_vm` via the existing `BaseVMSuggestion`.
4. **`build_suggestions`** already emits a `ToolSuggestion` per runtime node — now each carries the module's `re_runner` as the `why`/engine (Ruffle, DirPlayer, CheerpJ, X_ITE…), giving the conservator the modern engine directly.
5. **Fidelity + network** seeds flow into the existing deterministic `fidelity_risks` seeding and the `network` node path (the playbook's `dead_backend_network_dependency` + `fidelity_defining_properties` moves), now sourced from the matched modules rather than hand-coded.

The result is the synthesis the flat loop never did, but now **multi-runtime-correct and module-driven**: `layers.guest.runtime` = the union of detected runtimes; `suggestions.base_vm` = the merged era→OS pick; the run graph carries a runtime node per engine with its re-runner; and the runbook (companion doc §3) is the merged env_recipe.

---

## 5. Paper validation — the three test artworks

### 5.1 A Windows Director RIFX/XFIR projector work (expect: **Director**)
- A `.dcr` member: **Layer 1** ext `.dcr` → `director` candidate (MEDIUM). **Layer 2** magic `RIFX`/`XFIR` @0 → container hit. **Layer 3** offset-8 codec `FGDM` (`46 47 44 4D`) → **proven** Director Afterburner/Shockwave, PRONOM `fmt/486`, **HIGH**. ✓
- The projector `.exe`: **Layer 2** `MZ` → PE; **Layer 4** whole-file scan finds `XFIR…LPPA` (codec `APPL`) + strings `Macromedia`/`Director Player`/`IML32.DLL` → **proven projector**, even with no `.dir` extension. ✓ (This is exactly what the old map missed.)
- Projection: `guest.runtime = ["Macromedia/Adobe Director & Shockwave"]`; `base_vm = windows-xp`; re_runner = DirPlayer / ScummVM Director engine; analysis_plan = ProjectorRays decompile. **Correctly classified.**

### 5.2 A Java/QuickTime-for-Java (MRJ) work (expect: **Java + QuickTime**, two runtimes at once)
- `.jar` member: **Layer 2** magic `50 4B 03 04` (ZIP). **Layer 3** container → `META-INF/MANIFEST.MF` present, `Main-Class:` read → **proven** `java`, PRONOM `x-fmt/412`, **HIGH**. (Any `.class` inside: `CA FE BA BE` + @4 uint32 ≥43 disambiguates from Mach-O.) ✓
- `.mov` member: **Layer 2** atom 4cc `moov`/`mdat` @4 (or `ftyp 'qt  '`) → **proven** `quicktime`, PRONOM `x-fmt/384`, **HIGH**. **Layer 3** stsd codec read: if `SVQ3`/`QDM2` → "needs QuickTime 7"; if `cvid`/`jpeg` → "ffmpeg suffices" (correctly distinguishes runtime-vs-transcode). ✓
- **Dispatcher loads BOTH modules.** Projection: `guest.runtime = ["Java (JVM)", "Apple QuickTime"]` (the multi-runtime list); env_recipe MERGES (install JRE/CheerpJ **and** QuickTime/transcode); fidelity unions (AWT drift + codec/gamma); known_endpoints union (java.com + apple SW-update). **Correctly classified as the two-runtime work the flat map missed.**

### 5.3 native-GL-exe (expect: **Win-PE / OpenGL / MFC**)
- Entry `.exe`: **Layer 2** `MZ`@0 → u32@0x3C → `PE\0\0`. **Layer 3** Optional-Header Magic `0x10B` (32-bit) + **Subsystem 2 (GUI)**; walk import dir → `OPENGL32.DLL` → OpenGL, `MFC42.DLL` → MFC C++; data-dir 14 = 0 (not .NET). → **proven** `native_pe` with OpenGL+MFC runtime, **HIGH**. ✓
- The graph's `reads` edge (STRUCTURAL_LOOP.md) still links exe→`params208.txt`→`192.168.122.1` (orthogonal to runtime detection; handled by the deep-read text/URL extractor).
- Projection: `guest.runtime = ["OpenGL", "MFC C++"]`; `base_vm = windows-xp`; **fidelity = CRT-vs-LCD** (fullscreen OpenGL) + refresh-rate coupling; re_runner = period Win VM + dgVoodoo2/dxwrapper. **Correctly classified**, matching the existing `_project_base_vm` Windows+OpenGL→XP and CRT-risk seeding.

All three resolve on **deterministic byte/container/import signals** (HIGH), with the catalog supplying the analysis plan, env recipe, re-runner, fidelity, and endpoints per module.

---

## 6. Sources (cited; full set with byte-level detail in `runtime-catalog.yaml`)

**Registries / format wikis**
- PRONOM (signatures): https://www.nationalarchives.gov.uk/pronom/ — Director `fmt/486`, Flash `fmt/104…fmt/775`, JAR `x-fmt/412`, Java class `fmt/415`, QuickTime `x-fmt/384`, VRML `fmt/93`/`fmt/94`, X3D `fmt/579-582`.
- Archive Team file-formats wiki: http://fileformats.archiveteam.org/wiki/Shockwave_(Director) · /wiki/AppleDouble · /wiki/HFS+ · /wiki/RealMedia
- Just Solve (JustSolve) wiki: http://justsolve.archiveteam.org/wiki/StuffIt · /wiki/HyperCard_stack · /wiki/RIFX · /wiki/SWF
- Library of Congress FDD: fdd000052 (QTFF), fdd000598 (Java class), fdd000602/fdd000490 (VRML/X3D), fdd000537 (HyperCard), fdd000625 (AppleDouble).

**Byte-level / structural references**
- Director format tour: https://nosamu.medium.com/a-tour-of-the-adobe-director-file-format-e375d1e063c0 · ProjectorRays: https://github.com/ProjectorRays/ProjectorRays · projector carving: https://github.com/n0samu/director-files-extract · .dcr Afterburner: https://computers.huntertur.net/index.php/Shockwave_.DCR_file_format
- SWF header: https://open-flash.github.io/documentation/swf/swf/ · https://www.m2osw.com/swf_tag_file_header · Flash projector trailer: https://github.com/laenion/dump_projector
- Java class: JVMS §4 https://docs.oracle.com/javase/specs/jvms/se7/html/jvms-4.html · version table https://javaalmanac.io/bytecode/versions/ · CAFEBABE/Mach-O split (file(1)): https://github.com/file/file/blob/master/magic/Magdir/cafebabe
- QuickTime atoms: https://wiki.multimedia.cx/index.php/QuickTime_container · https://formats.kaitai.io/quicktime_mov/ · ftyp brands: https://www.ftyps.com/ · Sorenson codec dependency: https://wiki.videolan.org/Sorenson_Video/
- VRML/X3D headers: https://en.wikipedia.org/wiki/VRML · X3D MIME https://wiki.web3d.org/wiki/index.php/X3D_MIME-Type
- PE format (subsystem, import dir, CLR dir-14): https://learn.microsoft.com/en-us/windows/win32/debug/pe-format · .NET BSJB/CLR: https://intezer.com/blog/intro-to-malware-net-executable-file/
- Mac: HFS/HFS+ signatures https://github.com/libyal/libfshfs · MacBinary https://en.wikipedia.org/wiki/MacBinary

**Re-runners / EaaS / fidelity practice**
- Ruffle https://ruffle.rs/compatibility · DirPlayer https://github.com/igorlira/dirplayer-rs · CheerpJ https://cheerpj.com/ · X_ITE https://create3000.github.io/x_ite/ · FreeWRL / Castle Model Viewer https://castle-engine.io/castle-model-viewer · ScummVM Director https://www.scummvm.org/news/20231214/ · DOSBox-X https://dosbox-x.com/
- bwFLA / EaaS http://eaas.uni-freiburg.de/eaas.html · EaaSI https://www.softwarepreservationnetwork.org/eaasi/ · oldweb.today https://oldweb.today/ · Webrecorder/Conifer sunset https://blog.conifer.rhizome.org/2025/12/15/twilight-announcement.html
- Variable Media Network https://www.variablemedia.net/ · Rhizome "emulation as access" / Flash preservation https://rhizome.org/editorial/2020/dec/21/flash-preservation/ · JODI *Untitled Game* (CRT significance) https://rhizome.org/editorial/2013/oct/16/required-reading-closer-look-jodis-untitled-game/ · dgVoodoo2 https://dgvoodoo2.com/ · dxwrapper https://github.com/elishacloud/dxwrapper
