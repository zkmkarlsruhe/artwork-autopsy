# The Analysis Arsenal — beyond Ghidra, routed by runtime

**For:** `artwork-autopsy` (born-digital-art autopsy service) · **Date:** 2026-06-24 · **Status:** design / research catalog
**Premise (marc):** AI passes are CHEAP and abundant — design for **multi-tool, multi-AI-pass, ensemble** analysis, not a single decompile.
**Central correction:** Ghidra is for **native PE/ELF/Mach-O only**. Our real artworks are **Director (`.dir`)** and **Java (`.jar`)** — for those the right "decompile" is runtime-SPECIFIC: **ProjectorRays** (Director/Lingo), **JADX/CFR/Vineflower** (Java), **JPEXS ffdec** (Flash). "More than Ghidra" *is* the main event: **route by runtime to the right tool.**

> Companion docs (do not duplicate): `docs/MODELS.md` (model/tier + MCP catalog), `docs/STRUCTURAL_LOOP.md` (the run-graph loop + `_deep_read_phase` seam), `reason/prompts/playbook.yaml` (black-box strategies). This doc is the **tool arsenal + AI-orchestration** layer that plugs into those seams.

The three artworks anchor the whole design:

| Artwork | Runtime | Right deep-reader (NOT Ghidra) | Ghidra's role |
|---|---|---|---|
| **native-GL-exe** | native Windows PE + OpenGL | radare2 / DIE / capa / FLOSS / LIEF **+ Ghidra** | yes — native, Ghidra is correct here |
| **A bundled Director projector** | Macromedia **Director** | **ProjectorRays** (Lingo) + LibreShockwave (assets) | **no** — Director is a RIFX container, not a PE |
| **A Java/QuickTime-for-Java (MRJ) work** | **Java** (.jar) + QuickTime | **JADX** + `jdeps`/MANIFEST.MF + ffprobe (the QT .mov) | **no** — JVM bytecode, decompile with JADX |

---

## 1. The routing principle (the architectural change)

Today `domain/pipeline.py::_deep_read_phase` routes a node by `NodeRole`: TEXT -> `deep_text`, **OWN BINARY -> the single `DeepReader` (always Ghidra)**. `reason/ghidra.py::GhidraDeepReader` is hardwired to one side-car. **That is the gap.** The fix is a *runtime-routed* deep-read tier:

```
node (with its detected runtime) --> RUNTIME ROUTER --> the right deep-reader
   PE/ELF/Mach-O (native)   ->  GhidraDeepReader   (+ radare2 / capa / FLOSS / DIE / LIEF)
   Director  .dir/.dcr/.dxr  ->  DirectorDeepReader (ProjectorRays + LibreShockwave)
   Java      .jar/.class     ->  JavaDeepReader     (jdeps + MANIFEST + JADX)
   Flash     .swf            ->  FlashDeepReader    (ffdec)
   .NET      .dll/.exe(CLR)  ->  DotNetDeepReader   (ilspycmd)
   media     .mov/.mp4/img   ->  MediaDeepReader    (ffprobe + mp4dump + vision-pass)
```

The runtime dispatch (`runtime/dispatch.py`, catalog-driven; formerly the `detect_runtime` static tool) maps `.dir`->Director, `.jar`->JVM, `.swf`->Flash, `.mov`->QuickTime via the catalog's ext + magic ladder, and **already produces the routing key** — it just isn't consumed for deep-read routing yet. The `RunGraph` node should carry that runtime label, and the router dispatches on it. This generalizes `DeepReader` from "the Ghidra port" into "the *binary/bundle* deep-read port, dispatched by runtime."

**Implementation note (charter-fit):** keep one `DeepReader` *port* (`domain/ports.py` unchanged), add a `RoutingDeepReader` adapter in `reason/` that owns a `{runtime -> sub-reader}` table and delegates. Each sub-reader degrades to a flagged note exactly like `GhidraDeepReader` does today (the graceful-degradation contract is preserved). System-lib refusal logic stays.

---

## 2. The runtime -> decompiler routing table (most important deliverable)

For each runtime: the right "decompile" tool, what it recovers, and how it surfaces the conservation-model facts (entry point / dependency closure / network endpoints / assets).

| Runtime (trigger) | Primary deep-reader | Recovers | Also run | What it feeds the graph |
|---|---|---|---|---|
| **Director / Shockwave** `.dir .dcr .dxr .cst .cxt`, magic `XFIR`/`RIFX` | **ProjectorRays** — decompiles **Lingo bytecode -> Lingo source**, rebuilds editable DIR/CST, inflates Afterburner DEFLATE | **LibreShockwave** (richest asset/score/font/sound extractor); **dream-sparer** (raw RIFX/XFIR chunk-map) | Lingo source -> URLs/`gotoNetPage`/external-cast refs (network + reads edges); cast members -> asset nodes; chunk map -> structure |
| **Java / JVM** `.jar .class`, magic `CAFEBABE` | **JADX** (`jadx -d out app.jar`) — cleanest auto-deobfuscated Java | **`unzip`+MANIFEST.MF** (`Main-Class:` = deterministic entry point), **`jdeps`** (dependency closure -> e.g. QuickTime-for-Java `quicktime.*`), **`javap`** (structure); **CFR/Vineflower** as 2nd opinion; **Krakatau** for obfuscated bytecode | MANIFEST -> `entry-of`; jdeps -> `imports` edges (closure); decompiled strings -> network/reads |
| **Flash** `.swf`, magic `FWS/CWS/ZWS` | **JPEXS ffdec** (headless CLI / Docker) — **ActionScript AS1/2/3 -> source** + assets + metadata | **swftools** `swfdump` (quick structure); **Ruffle exporter** (headless render -> PNG for vision pass) | AS source -> `getURL`/`loadMovie` endpoints (network); sprites/sounds -> assets |
| **.NET / CLR** `.dll .exe` (CLR header) | **`ilspycmd`** (cross-platform `dotnet tool`) — assembly -> C# | **dnSpyEx** (human-in-loop GUI) | C# refs -> imports/network |
| **Native** `.exe .dll .so .dylib` (PE/ELF/Mach-O) | **Ghidra** via pyghidra-mcp (current) | + **radare2/rizin** (fast 2nd-opinion disasm + ESIL), **capa** (capability inventory), **FLOSS** (hidden strings), **DIE** (compiler/era/packer), **LIEF/pefile** (import closure) | imports (DLLs/OpenGL) -> `imports`; strings/FLOSS -> network/reads |
| **QuickTime / media** `.mov .mp4 .m4a` (`moov/ftyp`), images, audio | **ffprobe** (JSON codec/container) + **mp4dump** (atom tree) | **MediaInfo**, **exiftool** (creating-app), **vision pass** on a rendered frame | legacy-codec flag (Sorenson/Cinepak/Indeo = fidelity risk); creating-app -> provenance |
| **VRML/X3D** `.wrl .x3d` | (text deep-read — these ARE text) `deep_text` + scene parse | FreeWRL/view3dscene for render | inline URLs -> network |
| **HyperCard / Mac fork carriers** `.hc .sit .hqx`, `._*`, HFS images | disk-image walk (playbook `fork_aware_disk_image_first`); PRONOM is blind here | unar/StuffIt; stack readers | flag fork carriers; Classic env note |
| **Authorware** `.a7r .a7p .aam` | flag (no open decompiler) -> runbook "requires Authorware runtime" | — | runtime node |

**Key conservation-model wins from runtime-specific routing:**
- **The Java/QuickTime work's entry point + deps become DETERMINISTIC, no LLM, no execution:** MANIFEST.MF `Main-Class` (entry-of) + `jdeps` (the QuickTime-for-Java dependency surfaces as a hard obsolescence fact). This is the cheapest highest-value layer for any `.jar`.
- **The bundled Director projector's behavior is readable:** ProjectorRays recovers Lingo handlers — the actual logic and any `gotoNetPage`/external endpoints — which Ghidra could *never* produce from a RIFX file.

---

## 3. Full tool inventory

Columns: tool -> what it does -> runtime/type -> **tier** (CLI = run in `_deep_read_phase` / static registry · MCP = side-car native toolset · AI = LLM-pass) -> maturity (stars/last release, mid-2026) -> URL.

### 3.1 Runtime-specific decompilers / extractors (route by engine — section 2)

| Tool | What it does | Runtime/type | Tier | Maturity | URL |
|---|---|---|---|---|---|
| **ProjectorRays** (star) | Lingo bytecode -> Lingo source; rebuilds editable DIR/CST; inflates Afterburner | Director `.dcr/.dxr/.cct/.cxt` | **CLI** (`projectorrays decompile <path|dir>`) | C++, ~282 stars, v0.2.0, active; MPL-2.0 | https://github.com/ProjectorRays/ProjectorRays |
| **LibreShockwave** (star) | Richest Director asset extractor: bitmaps/scripts/sounds(->mp3/wav)/fonts(->ttf)/score/external casts; re-save DCR unprotected | Director v4-12, RIFX/RIFF, Afterburner | **CLI** (`libreshockwave_probe`, `_render_probe`) | C++, ~64 stars, AGPL-3.0, active | https://github.com/Quackster/LibreShockwave |
| **dream-sparer** | List/extract RIFX (XFIR) chunks by FourCC — container forensics | Director RIFX | **CLI** | small util | https://github.com/hikari-no-yume/dream-sparer |
| **DirPlayer (dirplayer-rs)** | Director *player*/emulator + Lingo debugger (supply-the-engine / render) | Director | render-only (not extraction) | Rust/WASM, active | https://github.com/igorlira/dirplayer-rs |
| **JADX** (star) | dex/jar/class -> clean auto-deobfuscated Java | Java/Android | **CLI** (`jadx -d out`, `--output-format json`) | Java, ~49k stars, v1.5.5 (2026-02), very active | https://github.com/skylot/jadx |
| **CFR** | Single-jar Java decompiler, strong control-flow | `.class .jar` | **CLI** | Java, v0.152; master newer | https://github.com/leibnitz27/cfr |
| **Vineflower** | Maintained Fernflower fork, best formatting (Java 21+) | jar/zip/class | **CLI** (2nd opinion) | Java, ~2.2k stars, v1.12.0 (2026-04) | https://github.com/Vineflower/vineflower |
| **Procyon** | Java decompiler (records/patterns/text-blocks) | `.class .jar` | **CLI** | Java, ~1.2k stars, v0.6.0 | https://github.com/mstrobel/procyon |
| **Krakatau** | Bytecode asm/disasm/decompile for **obfuscated/malformed** JVM | `.class .jar` | **CLI** (escalation only) | Rust v2, niche | https://github.com/Storyyeller/Krakatau |
| **jdeps** (star) | Static dependency closure (module/class), `-dotoutput` graph | Java | **CLI / static tool** (no LLM) | JDK builtin | (JDK) |
| **MANIFEST.MF parse** (star) | `Main-Class:` = deterministic entry point; `Class-Path:` deps | Java jar | **static tool** (no LLM) | trivial | — |
| **javap** | Bytecode/structure disassembler | `.class` | **CLI** | JDK builtin | — |
| **JPEXS ffdec** (star) | SWF -> ActionScript AS1/2/3 source + assets + metadata; deobfuscation | Flash `.swf` | **CLI/Docker headless** + **MCP** | Java, ~5.7k stars, v26.2.1 (2026-05), very active | https://github.com/jindrapetrik/jpexs-decompiler |
| **ffdecmcp** | MCP wrapper over ffdec (decompile/extract/list_symbols/deobfuscate) | Flash | **MCP** (immature) | Python, ~0 stars/4 commits | https://github.com/sublimnl/ffdecmcp |
| **swftools** (swfdump/swfextract) | SWF structure dump + asset extract by id | Flash | **CLI** | C, mature/low-activity | https://github.com/swftools/swftools |
| **swfmill** | SWF <-> XML (structural diff/inspect) | Flash | **CLI** | C++, GPL-2 | https://github.com/djcsdy/swfmill |
| **Ruffle (exporter/scanner)** | Headless SWF render -> PNG; batch validity triage | Flash | **CLI** (feeds vision pass) | Rust, large/active | https://github.com/ruffle-rs/ruffle |
| **ilspycmd** | .NET assembly -> C# (cross-platform dotnet tool) | .NET `.dll/.exe` | **CLI** | C#, v10.x, active | https://github.com/icsharpcode/ILSpy |
| **dnSpyEx** | .NET decompile+debug+edit (GUI, human-in-loop) | .NET | human GUI | C#, active fork | https://github.com/dnSpyEx/dnSpy |
| **ILSpy-Mcp / ilspymcp** | MCP over ICSharpCode.Decompiler | .NET | **MCP** (young) | C#, ~39 stars | https://github.com/bivex/ILSpy-Mcp |

### 3.2 Native RE beyond Ghidra (the native-GL-exe tier)

| Tool | What it adds over Ghidra | Type | Tier | Maturity | URL |
|---|---|---|---|---|---|
| **Detect-It-Easy (`diec`)** (star) | **Compiler / linker / packer / era + entropy** — the single best provenance answer Ghidra doesn't summarize | PE/ELF/Mach-O/JAR/... | **CLI** (`diec -j` JSON) | ~11k stars, v3.21 (2026-04), very active | https://github.com/horsicq/Detect-It-Easy |
| **capa** (star) | Automated **capability/intent inventory** (networking, graphics/OpenGL, registry, crypto) -> ATT&CK/MBC, borrowed for characterization | PE/ELF/.NET/shellcode | **CLI** (JSON) + MCP (in hub) | ~6.1k stars, v9.4.0 (2026-04) | https://github.com/mandiant/capa |
| **FLOSS** (star) | **Hidden strings** — stack/tight/decoded (URLs, shader/resource names) that `strings` & Ghidra miss | PE/ELF/shellcode | **CLI** (JSON) | ~4.1k stars, v3.1.1 | https://github.com/mandiant/flare-floss |
| **radare2 / rizin** | Fast headless **2nd-opinion** disasm + **ESIL** micro-emulation of isolated routines | PE/ELF/Mach-O/.NET/... | **CLI** + **MCP** (radare2-mcp) | r2 ~24k stars v6.1.8 (2026-06); rizin ~3.7k stars | https://github.com/radareorg/radare2 · https://github.com/radareorg/radare2-mcp |
| **angr** | **Reachability + path-constraint solving** — prove/disprove guarded hidden behavior statically (unique; highest effort) | PE/ELF/Mach-O/raw | **CLI/Python** (selective) | ~8.9k stars, `pip install angr` | https://github.com/angr/angr |
| **LIEF / pefile** | Clean programmatic **import/export/section/resource** parse -> dependency closure, no Ghidra project | PE/ELF/Mach-O | **static tool / CLI** | LIEF ~5.5k stars 0.17.6; pefile ~2k stars | https://github.com/lief-project/LIEF · https://github.com/erocarrera/pefile |
| **RetDec** | Independent LLVM->C decompiler (corroboration where Ghidra mis-recovers) | PE/ELF/Mach-O | **CLI** | ~8.6k stars, v5.0 (frozen) | https://github.com/avast/retdec |
| **YARA / YARA-X** | Reusable corpus-level fingerprints (engine/era/runtime signatures) across a collection | any | **CLI** | yara-x ~1.2k stars v1.18.0 (2026-06) | https://github.com/VirusTotal/yara-x |
| **binwalk v3** | Carve **embedded archives/media/PEs** + entropy (art often appends textures/media into the EXE) | any bytes | **CLI** + static | ~14k stars, Rust v3.1.0 | https://github.com/ReFirmLabs/binwalk |
| **objdump/readelf/nm** | Basic disasm/headers/symbols | ELF/PE/COFF/Mach-O | **CLI** | binutils | — |

**LLM-RE wrappers (native):** **pyghidra-mcp** (clearbluejar, ~364 stars v0.2.2 2026-05 — *current, headless, ChromaDB semantic code search; what we already run*) · **GhidraMCP** (LaurieWired ~9.3k stars, GUI-bound) · **ReVa** (cyberkaida ~758 stars v7.3.0 2026-06, Ghidra agent, very active) · **LLM4Decompile** (a *model*, binary->C ~50-65% re-executable, ~6.7k stars) · **r2ai/decai** (~452 stars) · meta-bundles: **FuzzingLabs/mcp-security-hub** (capa+yara+radare2+pyghidra, hardened, ~586 stars), **mrphrazer/agentic-malware-analysis** (~266 stars, orchestrates die/capa/floss/yara/r2/binwalk — closest to a real pipeline; bootstrap shortcut).

### 3.3 Asset & media analysis

| Tool | What it does | Type | Tier | URL |
|---|---|---|---|---|
| **ffprobe** (star) | JSON codec/container/stream dump; **`codec_tag_string`** flags legacy QT codecs (`cvid`=Cinepak, `SVQ1/3`=Sorenson, `IV31/41`=Indeo, `rpza`/`rle`=Apple) | media (mov/mp4/wav/...) | **CLI** (no LLM) | https://ffmpeg.org/ffprobe.html |
| **MediaInfo** | Deep container/track metadata (`--Output=JSON`); MXF/GXF coverage | media | **CLI** | https://mediaarea.net/en/MediaInfo |
| **exiftool** | Embedded metadata + **creating application** (provenance: "made in Director/Flash/FCP") | images/video/pdf | **CLI** (`-j`) | https://exiftool.org/ |
| **Bento4 mp4dump** | ISO-BMFF/QuickTime **atom tree** (`--format json`), parse-never-play | mov/mp4 | **CLI** | https://www.bento4.com/documentation/mp4dump/ |
| **GPAC mp4box** | Deeper per-box semantics / XML dump | mov/mp4 | **CLI** | https://github.com/gpac/gpac |
| **fpcalc (Chromaprint)** | Acoustic fingerprint (dedup/identity across collection) | audio | **CLI** (`-json`) | https://acoustid.org/chromaprint |
| **SoX `soxi`/`stat`** | Header + RMS/peak/silence/DC stats ("silent/clipped?") | audio | **CLI** | http://sox.sourceforge.net/ |
| **ffmpeg blackdetect/freezedetect/silencedetect** (star) | Deterministic **render-QC**: black / frozen / silent intervals | media | **CLI** (no LLM) | (ffmpeg filters) |
| **ImageMagick identify/convert** | Validate + normalize odd/legacy images (PICT/PSD) -> model-ready PNG | images | **CLI** | https://imagemagick.org/ |
| **Tesseract** | Cheap local OCR first-pass (clean text) | rendered PNG | **CLI** | https://github.com/tesseract-ocr/tesseract |

### 3.4 Cross-cutting (already in MODELS.md, listed for completeness)
Siegfried/PRONOM (format ID), magika (text/binary route key — already the quick-pass router), Tika/JHOVE (metadata/validation side-cars in `SidecarSettings`), filesystem MCP, Desktop Commander (sandboxed shell), Memory + Chroma MCP (KB across rounds).

---

## 4. Cheap-and-abundant AI orchestration (the core of the ask)

Premise: passes are cheap -> **the failure mode is noise, not cost.** The whole problem is *converting redundant cheap passes into confidence instead of mush.* Design around **three orthogonal diversity axes** + **two control structures**, then **gate ruthlessly**.

### 4.1 The three diversity axes (where redundancy ADDS signal)

1. **Path diversity** — same question, many samples -> **vote**. *Self-Consistency* (Wang et al., arXiv:2203.11171); *More Agents Is All You Need* (arXiv:2402.05120, gain scales with difficulty). Reduces *variance*. **Only for canonical answers** (a label/number/boolean) — never vote free-text. The **vote margin is a free confidence signal**.
2. **Perspective diversity** — same artifact, many **conservation lenses** -> **merge**. *Solo Performance Prompting* (arXiv:2307.05300), *Meta-Prompting* (arXiv:2401.12954): fine-grained distinct personas beat one generic. Increases *coverage* (catches different *classes* of finding). **Lens disagreement is itself an escalation signal.**
3. **Role diversity** — generator vs **independent** verifier/judge/debater -> **gate**. *LLM-as-judge* (arXiv:2306.05685; beware position/verbosity/**self-enhancement** bias -> judge with a *different model / clean context*); *Chain-of-Verification* (arXiv:2309.11495 — verify each claim *in isolation, without seeing the draft*); *Multiagent Debate* (arXiv:2305.14325). Catches errors the author can't see.

> The load-bearing insight: **these are not interchangeable.** Voting one prompt 50x gives a *precise* answer that can be *precisely wrong* (reduces variance, not bias; 50 correlated samples ~= noise). Confidence comes from **combining independent axes**: 5 lenses x 5 votes x 1 independent judge **beats** 50 raw samples of one prompt. **The dominant noise source is correlation** — passes that can't disagree can't inform. Engineer independence (vary seed, persona, model; isolate verification — the CoVe trick).

### 4.2 The five conservation lenses (perspective axis — maps to host/guest/network)

Each lens is one cheap independent pass over a node, emitting **small typed JSON** (booleans + short strings + confidence + **evidence/file:line**):

| Lens | Question | Conservation layer |
|---|---|---|
| **technical** | What is it built with / compiler / runtime / format / era? | host/guest |
| **behavioral** | What does it *do* — interactive? loops? reads files? renders? | guest |
| **network** | Any endpoints / sockets / backends (dead-soon)? | network |
| **fidelity** | Frame-rate / CRT-look / latency / timing-critical defining properties? | any (DESIGN section 6) |
| **intent** | What is the *work* — what experience is the artist after? | curatorial |

These mirror `playbook.yaml`'s strategy layers and the existing `Finding.layer` model — the lenses ARE the conservation model, run as parallel personas.

### 4.3 The escalation ladder (control structure — keeps "abundant" bounded)

*FrugalGPT* (arXiv:2305.05176): cheap-first, escalate on a confidence signal -> frontier quality at ~2% cost. **Spend uniformly cheaply, escalate selectively where uncertainty is.**

```
Tier 0  (every node)            1 cheap FAST-tier pass -> claims WITH file:line provenance + self-confidence  [map]
Tier 1  (important OR uncertain) run the 5 lenses; self-consistency vote (K) on any discrete verdict          [lenses + votes]
Tier 2  (split vote / low conf)  CoVe (isolated re-check each claim vs its cited file) + LLM-judge (diff model,
                                 drops unsupported claims)                                                     [verify]
Tier 3  (still contested)        multi-agent debate / escalate to the big THINK model                         [escalate]
Reduce                           MoA-style synthesis: dedup, resolve cross-file contradictions, rank by
                                 evidence strength, PRESERVE provenance end-to-end                            [reduce]
Reflect (Reflexion 2303.11366)   carry node-level reflections forward ("this manifest misreports its runtime")[memory]
```

**Trigger = the confidence number from the cheaper tier** (vote margin, judge score, cross-lens disagreement). Most nodes settle at Tier 0-1; the expensive machinery fires only on the handful of genuinely contested nodes. This is the *same* number that drives the run-graph's `important` flag — escalation and structural ranking share one signal.

### 4.4 Map-reduce + ReAct fit the existing loop
- **ReAct** (arXiv:2210.03629) IS the deep-read loop: think -> open/grep a node -> observe -> think. Abundance means it can afford to re-read rather than guess (bounded by a step budget).
- **Map** = the per-member quick pass (`_quick_pass_phase` already does a FAST-tier `classify` per TEXT member — extend it to emit lens-tagged claims with provenance). **Reduce** = `project()` / synthesis, upgraded to MoA-style dedup+contradiction-resolution rather than concatenation.
- **Self-Refine** (arXiv:2303.17651) for the reflect round — but **only for form/coverage** ("did I cover all 5 lenses?"), NOT facts (self-judging facts fails — push factual checking to the *independent* CoVe/judge pass).

### 4.5 Budget knobs (cost/time discipline, per-node not global)
`Total cost per node ~= K x L x (1 + V)` — `K` samples per question, `L` lenses (fixed <=5, returns flatten past 5), `V` verification depth (none->judge->judge+CoVe->debate). Scale `K` and `V` with the run-graph `important` rank + measured ambiguity. Wire as `BudgetSettings` fields (already exists: `max_rounds`, `rounds_used`) -> add `lens_set`, `vote_k`, `verify_depth`, all per-tier caps logged in `phase_trace` (same discipline as the static-1 cap+sample).

**One-line rule:** *Diversify independently (path x perspective x role), vote where there's a canonical answer, verify facts in isolation with an independent judge, and escalate only on disagreement.*

---

## 5. Integration — MCP vs CLI vs AI-pass, wired into the existing seams

The codebase already has the three right seams. Map each tool to one:

**A. CLI / in-process static tool** (`@register_tool`, runs in `_run_static_tools` phase 1/2/3 — charter plugin model, one file each, no shared edits):
-> `jdeps`, MANIFEST.MF parse, `javap`, `ffprobe`, MediaInfo, exiftool, mp4dump, fpcalc, soxi, DIE (`diec -j`), capa (JSON), FLOSS (JSON), LIEF/pefile, YARA, binwalk, ffmpeg-QC, ImageMagick, Tesseract. **These are deterministic, JSON-emitting, parse-never-execute — exactly the cheap broad layer.** Most valuable additions here: **MANIFEST+jdeps** (Java entry/deps, no LLM), **ffprobe codec_tag** (media fidelity flags), **DIE/capa/FLOSS** (native provenance/intent/hidden-strings).

**B. Runtime-routed DeepReader sub-readers** (the `_deep_read_phase` OWN-binary seam, generalized — section 1):
-> `DirectorDeepReader` (ProjectorRays + LibreShockwave), `JavaDeepReader` (JADX), `FlashDeepReader` (ffdec), `DotNetDeepReader` (ilspycmd), `GhidraDeepReader` (current, native). Run as **CLI sub-processes** behind the port (no MCP needed; deterministic, reproducible, museum-grade). Each degrades to a flagged note (existing contract).

**C. MCP side-cars** (PydanticAI native toolsets via `mcp.configured_servers` + `SidecarSettings` — for the *interactive THINK agent*, charter rule #3):
-> **pyghidra-mcp** (current), **radare2-mcp** (add `radare2_mcp_url` — already in `SidecarSettings`!), optionally **ffdecmcp** / FuzzingLabs hub. MCP is for *agent-driven exploration on the hard contested nodes* (Tier 3), not the deterministic bulk. Director/Java have **no mature MCP** -> keep them CLI-only (a strength: reproducible).

**D. AI-pass prompts** (`reason/prompts/` + the lens/ensemble layer in `pydanticai.py`):
-> the 5 conservation lenses, self-consistency vote, CoVe verifier, LLM-judge, vision lenses (`identify-asset`, `render-integrity`, `read-screen-text`, `crt-era-look`). New prompt templates (data, not code — charter) + a thin ensemble runner around the existing `Reasoner` capability methods. Vision passes consume the PNGs that the CLI render tools (ffmpeg frame / Ruffle exporter / ImageMagick) produce.

**Config additions** (`SidecarSettings` / `BudgetSettings`): tool binary paths or "available?" probes for the CLI deep-readers; `radare2_mcp_url` (exists); lens/vote/verify budget knobs.

---

## 6. Prioritized — what to add first

Lead with the two that ARE our artworks; everything else is depth.

**P0 — the artworks themselves (do these first): ✅ SHIPPED (P1 build).**
1. **`JavaDeepReader`** = **MANIFEST.MF parse + `jdeps` + JADX.** This is the *Java/QuickTime-for-Java (MRJ) work*. **DONE** (`reason/java.py`): MANIFEST `Main-Class` + `.class`-major JRE era are pure-Python (always run); `jdeps` + JADX run in the `java-deep-read` side-car (`docker/java-deep-read.Dockerfile`, Temurin 17 + JADX 1.5.0) the reader drives via `docker exec`. Live on `launcher.jar`: JDK 1.0/1.1 era + the **QuickTime-for-Java** `jdeps` closure + the real dead URLs (`example.com/app/noise`, `example.org.uk`). Degrades to a flagged note when the side-car is absent.
2. **`DirectorDeepReader`** = **ProjectorRays.** This is the *bundled Director projector*. **DONE** (`reason/director.py`): ProjectorRays **built from source** into the `director-deep-read` side-car (`docker/director-deep-read.Dockerfile`); the reader runs `projectorrays decompile --dump-scripts` via `docker exec` and scans the recovered Lingo. A pure-Python RIFX chunk-map always runs. Live on the projector's `.dir` casts: real endpoints recovered from Lingo (`images.google.com`, `sounddogs.com`). (LibreShockwave asset export = follow-up.)
3. **The runtime router** (`RoutingDeepReader`, section 1) — **DONE**: native→Ghidra, `java`→JavaDeepReader, `director`→DirectorDeepReader, every other runtime→its flagged-note seam. Projector `.exe` + `.dir`/`.jar` container nodes route to their decompiler (not Ghidra). `build_routing_deep_reader_from_settings` wires all three from `SidecarSettings`.

**P1 — cheap deterministic static tools (no LLM, broad coverage, charter one-file-each):**
4. **ffprobe + mp4dump + exiftool** static tools (media characterization + legacy-codec fidelity flags — *the Java/QuickTime work's QuickTime*, and assets everywhere).
5. **DIE (`diec`) + capa + FLOSS** static tools (native provenance/intent/hidden-strings — *native-GL-exe*; the highest value-add over Ghidra alone).
6. **LIEF/pefile import-closure** static tool (native dependency closure without a Ghidra project).

**P2 — the AI ensemble layer (spend the abundant passes well):**
7. **The 5 conservation lenses** as parallel FAST-tier passes emitting provenance-tagged typed claims (extends `_quick_pass_phase`).
8. **Self-consistency voting + LLM-judge + CoVe** verifier passes, wired as the section-4.3 escalation ladder with per-node budget knobs.
9. **Vision passes** (`render-integrity`, `read-screen-text`, `identify-asset`, `crt-era-look`) consuming ffmpeg/Ruffle/ImageMagick-rendered PNGs.

**P3 — native depth + Flash/.NET + MCP convenience:**
10. **radare2-mcp** (`radare2_mcp_url` already in config) as the THINK agent's fast 2nd-opinion; **FlashDeepReader** (ffdec) + **DotNetDeepReader** (ilspycmd); **angr** selectively for reachability on contested native nodes.

**Bootstrap shortcut for the native MCP tier:** fork **mrphrazer/agentic-malware-analysis** (already orchestrates DIE/capa/FLOSS/YARA/radare2/binwalk) and swap in pyghidra — fastest way to stand up the native characterization side-car.

---

## 7. Sources

Director/Flash: ProjectorRays https://github.com/ProjectorRays/ProjectorRays · LibreShockwave https://github.com/Quackster/LibreShockwave · dream-sparer https://github.com/hikari-no-yume/dream-sparer · dirplayer-rs https://github.com/igorlira/dirplayer-rs · Director format https://nosamu.medium.com/a-tour-of-the-adobe-director-file-format-e375d1e063c0 · JPEXS ffdec https://github.com/jindrapetrik/jpexs-decompiler · ffdecmcp https://github.com/sublimnl/ffdecmcp · swftools https://github.com/swftools/swftools · swfmill https://github.com/djcsdy/swfmill · Ruffle https://github.com/ruffle-rs/ruffle
Java/.NET: JADX https://github.com/skylot/jadx · CFR https://github.com/leibnitz27/cfr · Vineflower https://github.com/Vineflower/vineflower · Procyon https://github.com/mstrobel/procyon · Krakatau https://github.com/Storyyeller/Krakatau · jdeps https://docs.oracle.com/en/java/javase/17/docs/specs/man/jdeps.html · jadx-mcp https://github.com/zinja-coder/jadx-mcp-server · ILSpy https://github.com/icsharpcode/ILSpy · ilspycmd https://www.nuget.org/packages/ilspycmd/ · dnSpyEx https://github.com/dnSpyEx/dnSpy · ILSpy-Mcp https://github.com/bivex/ILSpy-Mcp
Native RE: radare2 https://github.com/radareorg/radare2 · radare2-mcp https://github.com/radareorg/radare2-mcp · r2ai https://github.com/radareorg/r2ai · rizin https://github.com/rizinorg/rizin · angr https://github.com/angr/angr · capa https://github.com/mandiant/capa · FLOSS https://github.com/mandiant/flare-floss · DIE https://github.com/horsicq/Detect-It-Easy · RetDec https://github.com/avast/retdec · LIEF https://github.com/lief-project/LIEF · pefile https://github.com/erocarrera/pefile · YARA-X https://github.com/VirusTotal/yara-x · binwalk https://github.com/ReFirmLabs/binwalk · pyghidra-mcp https://github.com/clearbluejar/pyghidra-mcp · GhidraMCP https://github.com/LaurieWired/GhidraMCP · ReVa https://github.com/cyberkaida/reverse-engineering-assistant · LLM4Decompile https://github.com/albertan017/LLM4Decompile · FuzzingLabs/mcp-security-hub https://github.com/FuzzingLabs/mcp-security-hub · agentic-malware-analysis https://github.com/mrphrazer/agentic-malware-analysis
Media/vision: ffprobe https://ffmpeg.org/ffprobe.html · MediaInfo https://mediaarea.net/en/MediaInfo · exiftool https://exiftool.org/ · Bento4 mp4dump https://www.bento4.com/documentation/mp4dump/ · GPAC https://github.com/gpac/gpac · Chromaprint https://acoustid.org/chromaprint · SoX http://sox.sourceforge.net/ · ImageMagick https://imagemagick.org/ · Tesseract https://github.com/tesseract-ocr/tesseract · Qwen3-VL https://arxiv.org/abs/2511.21631
AI orchestration: Self-Consistency https://arxiv.org/abs/2203.11171 · More Agents https://arxiv.org/abs/2402.05120 · Mixture-of-Agents https://arxiv.org/abs/2406.04692 · ReAct https://arxiv.org/abs/2210.03629 · Self-Refine https://arxiv.org/abs/2303.17651 · Reflexion https://arxiv.org/abs/2303.11366 · LLM-as-judge https://arxiv.org/abs/2306.05685 · Multiagent Debate https://arxiv.org/abs/2305.14325 · CoVe https://arxiv.org/abs/2309.11495 · FrugalGPT https://arxiv.org/abs/2305.05176 · Solo Performance Prompting https://arxiv.org/abs/2307.05300 · Meta-Prompting https://arxiv.org/abs/2401.12954
