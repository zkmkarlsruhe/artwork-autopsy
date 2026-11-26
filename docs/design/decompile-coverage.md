# Decompile coverage — can we recover source, and do we?

Status: audit, 2026-09-06. Read-only survey of `main` at `7624353`. No code was changed.

Scope: every runtime module in `src/autopsy/runtime/runtime-catalog.yaml` (23), every reader in
`src/autopsy/readers/`, and the tools in `src/autopsy/static/tools/` that could plausibly carry
source. The question asked of each: **can we recover SOURCE for it, and do we?**

## 1. Why the distinction matters, and what the contract is

autopsy handles works in two classes.

A work **with source** is decompiled into the job workspace. The reader persists the tree under
`analysis/<runtime>/<artifact>/` (`readers/_analysis_root.py:28`), emits a `decompile` Finding whose
`detail['outdir']` points at that tree, and registers it on the typed channel `kb.decompile_results`
via `record_decompile_results` (`domain/phases/causal.py:69`). The causal phase then collects every
file in every registered outdir into a SOURCE INVENTORY (`causal.py:172-199`) and runs it through the
codesem engine — invocation causality, authored text, the artist's hand, quotable evidence.

A work **without source** only ever produces Findings: structured fragments *about* the work.

Two suffix filters gate the whole thing:

```
domain/phases/causal.py:28   _CAUSAL_EXTS = _SOURCE_EXTS | frozenset({".java", ".cs", ".ls"})
domain/phases/causal.py:158  original members  — dropped unless suffix in _CAUSAL_EXTS
domain/phases/causal.py:184  decompiled files  — dropped unless suffix in _CAUSAL_EXTS
```

Measured contents of the set (`poetry run python`, this checkout):

```
.as .bash .cjs .command .cs .htm .html .inc .java .js .ls .lua .mjs
.php .php3 .php4 .php5 .phtml .pl .pm .py .rb .sh .xhtml
```

A recovered file whose extension is not in that set is written, reported, counted in the Finding
summary — and then silently dropped. `causal.py:24-27` acknowledges this for HyperTalk `.txt` and
Krakatau `.j`; the phase does log a coverage line (`causal.py:203-207`), so the drop is instrumented,
not invisible. It is still a hole.

The reference pattern for closing such a hole is the unmerged branch `feat/max-patch-decompile`
(`6c76cbe`): `_pmax_to_text()` rebuilds the patcher text, `_write_pmax_source()` persists it under
`analysis/max/<artifact>/<name>.mxt`, `_decompile_finding()` reports it, `record_decompile_results`
registers it, and `.mxt` is added to `_CAUSAL_EXTS` in the same commit. All four steps are required;
any three of them produce a file nobody reads.

## 2. Counts

| Category | Modules | Ids |
|---|---|---|
| 1. Already recovers source | 9 | director, flash, java, dotnet, unity, hypercard, web_html, script_interpreter, firefox_extension |
| 2. Could recover source, does not today | 11 | native_pe, dos, max_msp, dvd_video, classic_mac, amiga, modern_web, vrml_x3d, safari_extension, console_rom, scummvm_engine |
| 3. Cannot recover source | 3 | authorware, quicktime, pulse3d |

Three of the nine in category 1 have a defect on the path between "recovered" and "read" (§4).

## 3. Category 1 — already recovers source

Deep-readers are wired in `readers/routing.py:603-613`; everything not in that dict falls to
`FlaggedNoteReader` or the generic content scan.

| Module | Reader | Tool | Output | Persisted under | Ext in `_CAUSAL_EXTS`? |
|---|---|---|---|---|---|
| director | `readers/director.py` (`:278`) | ProjectorRays side-car | `*.ls` Lingo | `analysis/director/<key>/` | yes (`.ls`) |
| flash | `readers/flash.py` (`:165`) | JPEXS FFDec | `*.as` | `analysis/flash/<key>/export/` | yes (`.as`) |
| java | `readers/java.py` (`:776`) | CFR (primary), Vineflower, Procyon, JADX | `*.java` | `analysis/java/<key>/src{,-vineflower,-procyon,-jadx}/` | yes (`.java`) |
| java (last resort) | `readers/java.py:805-810` | Krakatau | `*.j` bytecode | `analysis/java/<key>/disasm/` | **no** — see §4.3 |
| dotnet | `readers/dotnet.py:273` | ilspycmd | `*.cs` | `analysis/dotnet/<key>/src/` | yes (`.cs`) |
| unity | `readers/unity.py:416` | AssetRipper (+ ilspycmd on `Assembly-CSharp.dll` via the dotnet reroute, `routing.py:311-320`) | `*.cs` plus `*.unity`/`*.asset`/`*.json`/`*.txt` | `analysis/unity/<key>/export/` | `.cs` yes; the scene/asset/JSON files no |
| hypercard | `readers/hypercard.py:361` | pure-Python STAK parse (no side-car) | `<NNN>-<handler>.txt` + `index.json` | `analysis/hypercard/<key>/scripts/` | **no** — see §4.2 |
| web_html | — | source is native | `.html`/`.js` members | workspace | yes |
| script_interpreter | `readers/source_code.py` | source is native | `.php`/`.sh`/`.py`/`.pl`/`.rb`/`.lua` members | workspace | partly — see §4.4 |
| firefox_extension | `static/tools/unpack.py` + `firefox_ext.py` | zip expand | `.js`/`.json` members | `<archive>.unpacked/` | yes |

Typed-channel registration is present for all six decompiling readers: `java.py:401`,
`flash.py:152`, `director.py:261`, `dotnet.py:260`, `unity.py:401`, `hypercard.py:657`.

## 4. Live bugs — source that is recovered but never reaches the inventory

### 4.1 The artist's-hand harvest cannot see `analysis/` on the drive backend (highest impact)

`domain/artist_hand.py:168` documents itself as scanning "the workspace's source (decompiled
`analysis/` output + the unpacked tree)". `domain/pipeline.py:692` calls it with `workspace`. On the
production storage backend those are siblings, not nested:

```
storage/drive.py:9-11    <drives_root>/<artwork_id>/{artwork,unpacked,analysis}
storage/drive.py:92      workspace_path() -> <drive>/unpacked
storage/drive.py:97      reports_path()   -> <drive>/analysis
```

`harvest_artist_hand` does `workspace.rglob("*")` (`artist_hand.py:176-178`), so on a drive it never
descends into `analysis/`. Measured, this checkout:

```
drive layout  (unpacked/ + sibling analysis/java/x/Art.java with "// the artist wrote this"): 0 notes
local layout  (analysis/ nested inside the workspace, storage/local.py:43-50):                1 note
```

On `storage/local.py` the reports dir nests inside the workspace (`jobs/<id>/analysis`), so the
harvest works — which is why the tests and local runs do not show it. Every real job runs on the
drive backend.

Impact is bounded but real: the codesem authored-text analyzers
(`readers/codesem/authored_common.py`, one `authored.scm` per language, 14 languages) do run over
the decompiled trees through the causal source inventory, so grammar-backed languages still yield
`artist-note` findings. What is lost on a drive is everything `artist_hand.py:85-88` covers and
codesem does not: `.txt`, `.xml`, `.md`, `.ini`, `.json`, `.css` inside a decompiled tree — which is
exactly the HyperCard script dump and the Unity export — plus the provenance scan (author /
copyright / email / URL strings) over all of them. Chapter `65-artist-hand`
(`domain/kb.py:295-301`) then prints "No comments or author strings harvested yet (source not
decompiled, or none present)" for a work that *was* decompiled.

Fix: pass both roots. `pipeline.py` already assembles them for the analyst
(`_evidence_workspace`, `pipeline.py:155-177`, labels `unpacked` + `analysis`); the harvest should
take the same pair rather than the single workspace path.

### 4.2 HyperTalk is written as `.txt` and dropped

`readers/hypercard.py:355-388` persists every extracted HyperTalk script untruncated, emits a
`decompile` Finding with the outdir, and registers it on the typed channel (`hypercard.py:657`). The
files are named `<NNN>-<handler>.txt` (`hypercard.py:368`). `.txt` is not in `_CAUSAL_EXTS`, so
`causal.py:184` drops all of them. Combined with 4.1, the full HyperTalk source of a stack is
recovered to disk and then read by nothing in the pipeline; only the truncated previews inside the
Findings and the `hypercard_behavior` tool's `evidence` lines survive.

Two ways out, in increasing cost: rename the dump to a suffix that is admitted, or add a HyperTalk
grammar. There is no maintained tree-sitter HyperTalk grammar (searched; none found), so the honest
short fix is the first one plus a line-comment lead (`--`) registration in `artist_hand.py:24-73` —
which already has `.ls`/`.lingo` for the same `--` convention. Renaming alone gets the file into the
inventory but codesem has no parser for it, so it would land in the same "grammar-less" bucket
`causal.py:203-207` reports. The value is in the artist-hand and quotable-evidence paths, not in
causality.

### 4.3 Krakatau disassembly is registered as a decompile result and then dropped

`readers/java.py:805-812` writes `*.j` and emits `kind="disasm"`, which is in `_DECOMPILE_KINDS`
(`causal.py:30`) so the tree is registered — and every file in it is then dropped by the suffix
filter. This one is defensible: Krakatau only runs when source decompilation failed or the jar is
obfuscated (`java.py:851-853`), and JVM assembly carries no comments. It costs a coverage-log line,
not evidence. Listed for completeness.

### 4.4 Three ext sets that should agree do not

- `readers/codesem/parse.py:35-79` has grammars for `.tcl`, `.awk`, `.ps1`, `.jsx`, `.ts`, `.tsx`,
  `.css`, `.c`, `.cpp`, `.go`, `.rs` (and there are passing tests: `tests/test_codesem_tcl.py`,
  `test_codesem_awk.py`, `test_codesem_powershell.py`).
- `readers/routing.py:75-105` force-routes `.tcl`, `.awk`, `.ps1`, `.jsx` to the code-semantics
  sub-reader.
- `domain/phases/codesem.py:28-59` `_SOURCE_EXTS` — the set that decides which members are *handed*
  to that router (`codesem.py:93`) and which original members enter the causal inventory
  (`causal.py:158`) — contains none of them.

So a work that ships a `.tcl` or `.ps1` launcher is parsed by nothing, although the grammar, the
analyzer, the query file and the route all exist. The catalog's `script_interpreter` module lists
`.tcl`, `.pyw`, `.zsh`, `.ksh`, `.awk` among its extensions; none of those five are in
`_SOURCE_EXTS`. This is a one-line change with tests already in place.

### 4.5 Carved Director casts are written next to the artwork, not under `analysis/`

`static/tools/director_cast.py:265` writes carved `<name>.dircast<i>.dir`/`.dcr` beside the
projector inside the unpacked tree, not under `analysis/director/`. They are intermediate binaries
rather than source, and the later static round picks them up as members (which is presumably the
intent), so this is a layout note, not a data-loss bug. It is the one place a tool writes derived
output into the artwork copy; `_analysis_root.py:34-38` explains why every other writer does not.

## 5. Category 2 — could recover source, does not today

Ranked by how much of the artwork's meaning is currently invisible. For each: the maintained tool
that exists, its weight, and what was actually observed.

### 5.1 native_pe and dos — the Ghidra decompiler is wired up and never called

The single largest class of works in the corpus. `readers/ghidra.py` drives pyghidra-mcp and calls
exactly two tools: `list_imports` (`ghidra.py:214`) and `search_strings` (`ghidra.py:285-300`). It
never asks for decompiled code, emits no `decompile` Finding, persists no tree, and registers
nothing on the typed channel. Every native artwork therefore produces imports plus URL/filename
strings and nothing an analyst can read.

Tool: **pyghidra-mcp**, already pinned as a side-car (`docker-compose.yml:159`,
`clearbluejar/pyghidra-mcp:0.2.3`). Verified by downloading the 0.2.3 sdist from PyPI into a scratch
venv and reading `src/pyghidra_mcp/tools.py`: `decompile_function` (`:288`),
`decompile_function_by_name_or_addr` (`:280`), `get_all_functions` (`:309`), `disassemble` (`:836`),
`gen_callgraph` (`:900`), `list_xrefs` (`:514`), `get_referenced_strings` (`:551`). The capability is
present in the exact image the project already runs. No new dependency.

Cost: moderate. A `.c` pseudocode tree under `analysis/native/<key>/`, one file per function or one
per binary, plus `.c` in `_CAUSAL_EXTS` (the C grammar is already registered at `parse.py:64`, and
there is no `queries/c/` analyzer yet, so the first cut buys artist-hand and quotable evidence, not
behaviour facts). The real cost is bounding it: Ghidra will happily emit tens of thousands of
functions for a statically linked binary, and the commodity-vs-authored scoping question ("which of
these functions are the artist's?") is unsolved for native code. Suggest starting at the entry
point's call closure rather than the whole program.

Value: highest of category 2 by volume of works, lowest confidence per work — decompiled C from a
stripped 1998 PE is not the artist's hand in the way Lingo or HyperTalk is. It is still the
difference between "an opaque executable" and "code an analyst can read".

### 5.2 max_msp — implemented, unmerged

`feat/max-patch-decompile` (`6c76cbe`) recovers Max 2.x/3.x binary patchers to `.mxt` text and wires
all four steps. Measured on the branch's own commit message: a 16 KB binary recovers to 1186
statements / 32 KB, including 46 comment boxes that `main` collects into `state["texts"]`
(`static/tools/max_patch.py:217`) and then never emits. On `main`, `.mxt` is not in `_CAUSAL_EXTS`
(measured above), so merging the branch without its `causal.py` hunk would reproduce the write-and-drop
failure. No library needed; the format is the text format tokenised.

### 5.3 dvd_video — the navigation program is already decoded in memory and never written out

The catalog states the case itself: "the navigation PROGRAM is the work — GPRM randomness, self-loops,
still timeouts; ANY flattening to a linear video destroys it."

`static/tools/dvd_ifo.py:86-133` (`_decode_cmd`) already decodes every 8-byte DVD-VM command to a
mnemonic (`SetGPRM g3=random(1..7)`, `if(cmp) LinkPGCN pgc=12`, `JumpVTS_PTT tt=1 ptt=4`), and
`_Pgc.commands` (`dvd_ifo.py:154`) holds the pre/post/cell command lists for every PGC. Only two
slivers reach a Finding: `detail["random_ops"]` (`dvd_ifo.py:425`) and `detail["first_play"]`
(`dvd_ifo.py:473`). The rest is decoded, held, and discarded when the function returns.

The cheapest recovery in this whole audit: write the per-PGC listing to
`analysis/dvd/<artifact>/nav.txt` and follow the max_patch pattern. No new dependency, no new parser,
roughly the 40 lines of `_write_pmax_source` + `_decompile_finding`.

Cross-check tool: **dvdunauthor**, from the `dvdauthor` suite. Verified: `apt-get download dvdauthor`
(Ubuntu noble universe, 0.7.2-2build4, 183 KB), `dpkg -x`, ran `./usr/bin/dvdunauthor` — it starts
and prints its usage banner on this machine, so the binary and its `libdvdread8t64` dependency
resolve. I had **no** DVD-Video sample to point it at, so its output was not observed. Upstream
(`ldo/dvdauthor`) documents that dvdunauthor emits constructs dvdauthor itself cannot re-read, so it
is a reading aid, not a round-trip. Given that the in-repo decoder already exists, dvdunauthor is
worth having only as a second opinion; it is not the route in.

### 5.4 classic_mac — 68k `CODE` resources are detected and never decompiled

`static/tools/mac_resource.py:38,248` already detects the `CODE` resource type (68k application
code) and `CCOD` (Max externals). Nothing decompiles them. Ghidra has a 68000 processor module, so
the route is the same as 5.1 with a different loader. Value depends on the work: a classic-Mac piece
whose logic is HyperTalk or Director is already covered; one whose logic is a compiled 68k
application is currently opaque. Also currently unread: `TEXT`/`STR#`/`styl` resources, which on a
Mac work frequently hold the displayed words of the piece. Those need no decompiler at all —
`rsrcfork`-style extraction into `analysis/mac/<key>/` would do, and `mac_resource.py` already walks
the resource map.

### 5.5 amiga — HUNK executables are parsed, not decompiled

`static/tools/amiga.py:398-404` parses HUNK containers with **amitools** (`HunkReader`), already a
project dependency (`pyproject.toml`, `amitools = "^0.8.1"`) — this is the case the repo already
learned: the hand-written HUNK walker was replaced by the maintained library. Parsing gives hunk
inventory, sizes and resident-library dependencies. The m68k code itself is not decompiled.

Tool if that changes: **BartmanAbyss/ghidra-amiga** (a Ghidra extension: HUNK executables, Kickstart
ROMs, WinUAE state files, NDK 3.9 symbols), which absorbs the older `lab313ru/ghidra_amiga_ldr` and
`apparentlymart/ghidra-amiga-whdload`. Weight: a Ghidra extension `.zip` dropped into the existing
pyghidra side-car image, no Python dependency. Not installed or run here — the side-car is not up in
this worktree and I had no Amiga binary to test against.

### 5.6 modern_web — bundles are read as bundles

Minified/webpack output reaches codesem as `.js` and is parsed, so this is not a blackout. What is
missing is the *original* source, which is often sitting right there: `web_probe.py:189` already
detects `//# sourceMappingURL=` and does nothing with it. A `.map` file next to a bundle contains
`sourcesContent` — the artist's pre-build TypeScript/JS, verbatim, comments included. Extracting it
is JSON parsing plus a write; no dependency, and it is strictly better source than the bundle.

For bundles without maps: **webcrack** (npm, actively maintained, requires Node 22/24) unpacks
webpack/browserify and unminifies; **wakaru** covers webpack/esbuild/Metro/Browserify. Both are
Node, so they mean another side-car, not a Python dependency. Neither was installed or run here
(`node`/`npm` are behind an nvm lazy-loader shim on this machine and I did not want to trigger a
toolchain install for an audit). Recommendation: do the source-map path first — it is free, exact,
and needs nothing new. Treat an unbundler as a later, separate decision.

### 5.7 vrml_x3d — the source is plain text and is never read

A `.wrl`/`.x3dv` file *is* the source: a declarative scene graph with `Script` nodes carrying inline
VRMLscript/JavaScript, and `ROUTE` statements that are literally the work's event wiring. None of
`.wrl`, `.wrz`, `.vrml`, `.x3d`, `.x3dv` is in `_SOURCE_EXTS` or `_CAUSAL_EXTS` (measured for
`.wrl`: not present), and no reader claims the module — `routing.py:46-56` does not list it, so a
`.wrl` member falls to the generic content scan. Everything the piece says about its own navigation,
interaction and behaviour is in a text file the pipeline treats as an opaque asset.

No library needed for the first cut: admit the extensions and let the text harvest run. The
`Script { url "javascript: ... " }` payload could be split out to `.js` and fed to the existing
JavaScript analyzer — that is a small extraction, not a parser. `aopt` (InstantReality) from the
catalog's analysis_plan is a converter, not a decompiler, and InstantReality is discontinued; do not
reach for it.

### 5.8 safari_extension — the container is not opened

`.safariextz` is a signed `xar` archive; inside it the extension is Info.plist plus plain JS, which
codesem already handles. `xar` is not installed on this machine (`which xar` → not found) and
`unpack.py:680-710` does not list `.safariextz`. Python's stdlib has no xar reader. Options: the
`xar` CLI as a side-car binary, or a ~100-line xar header/TOC reader (the TOC is gzipped XML —
genuinely small). Low volume, but the fix is cheap and the payoff is full source, since nothing
inside is compiled.

### 5.9 console_rom — disassembly is possible, source is not

`static/tools/nes_rom.py` parses the iNES header and scans printable strings. Ghidra has 6502, Z80,
68000 and MIPS processors, and third-party loaders exist for several console formats, so a
disassembly is technically obtainable. It would not be *source* in the sense this document uses:
there are no comments, no symbol names, and no author-written identifiers to recover. Ranked last in
category 2 for that reason — the honest position is that a ROM's meaning is recovered by running it,
not by reading it, and the catalog's fidelity notes (CRT look, PAL/NTSC timing) agree.

### 5.10 scummvm_engine — unverified

mTropolis, MediaStation and Groovie all carry scripting in proprietary containers, and ScummVM's
engine code necessarily parses those scripts to run them. Whether any of that is exposed as a dump
path rather than being internal to the engine, I did not verify — no sample, no ScummVM build here.
Recorded as an open question rather than a recommendation. The current plan (`scummvm --detect`) is
a fingerprint, not a recovery.

## 6. Category 3 — cannot recover source

### 6.1 authorware

Packaged Authorware pieces (`.a7r`/`.a5p`/`.a4p`/`.aas`) are compiled, closed-format, and the product
has been discontinued since 2007. Two web searches for an open decompiler or format parser returned
nothing — only vendor-forum threads from 2008 asking the same question and getting no answer. There
is no published format specification to write one against, and unlike the Max case the binary is not
a tokenised text form. What *is* recoverable is already recovered: the `.aam` segment map is plain
text and is parsed as such, and the PE/appended-blob scan finds the packaged-piece offset. Verdict:
cannot, absent someone reverse-engineering the chunk format from scratch. Not proven impossible —
proven un-tooled.

### 6.2 quicktime

A `.mov` is lossy media in a container. There is no source: the codec payload (SVQ1/SVQ3/rpza/QDM2)
is compressed sample data, and the atom tree is metadata, which `static/tools/quicktime.py` and
`qt_behavior.py` already walk. One narrow exception is worth recording rather than promoting: an
interactive QuickTime movie can carry a wired-sprite track whose action atoms *are* a small program.
`qt_behavior.py` reads track labels and codec 4ccs but does not decode action atoms. If a work in
the collection turns out to be a wired movie, this moves to category 2; on the general case it does
not.

### 6.3 pulse3d

`.pwc`/`.pws` for the Pulse Player web plugin: no decompiler, no format documentation, no surviving
player outside a period IE VM. The catalog already flags it "HARD VM-only" and the routing table
says the same (`routing.py:55`). The only recoverable text is the embedding HTML, which the web
module already reads. Verdict: cannot, and unlike Authorware there is not even a community that
would plausibly build the tool.

## 7. Tools that hold source text and do not persist it

From a full pass over `static/tools/`: no tool in that directory emits a `decompile`/`disasm`
Finding, and only two write files at all (`director_cast.py:265`, `unpack.py:207/214/245/556`).
Several hold real source text and let it go:

| Tool | Source text it holds | Where it dies |
|---|---|---|
| `dvd_ifo.py` | decoded DVD-VM instructions for every PGC | `_Cmd` list, `:154`; only `random_ops` `:425` and `first_play` `:473` escape |
| `max_patch.py` | Max box/message/comment text | `state["texts"]`, `:217` — URL-mined only (fixed on `feat/max-patch-decompile`) |
| `hypercard_behavior.py` | verbatim HyperTalk lines | `evidence` strings, `:304-390`, 200 chars each |
| `web_probe.py` | JS blocks around each net call | `detail["net_call_blocks"]`, `:356` |
| `script_behavior.py` | literal shell/exec command text | `detail["command"]`, `:204`, `:228` |
| `extract_meta.py` | Tika `X-TIKA:content` (a source member's full text) | `detail["metadata"]`, `:143`, truncated to 2000 chars |

`web_probe` and `script_behavior` are reading members that also reach codesem directly, so nothing is
lost there. `dvd_ifo` and `max_patch` are the two where the tool is the only thing that ever saw the
source.

## 8. What I could not verify

- **No side-cars were run.** ProjectorRays, FFDec, CFR/JADX, ilspycmd, AssetRipper and pyghidra-mcp
  were not started; §3 is read from the readers' persistence and Finding code, not from observed
  output trees. The `.ls`/`.as`/`.java`/`.cs` claims rest on the readers' own glob patterns
  (`director.py:771`, `flash.py:169`, `java.py:787`, `dotnet.py:277`, `unity.py:421`).
- **No corpus.** `/x/coding/01-zkm/vmctl/test-corpus/` is absent from this machine, so nothing in
  category 2 was tried against a real artwork. Specifically: `dvdunauthor` was proven to *run* but
  its output on a real disc was not seen; `ghidra-amiga` was not installed; `webcrack`/`wakaru` were
  not installed.
- **pyghidra-mcp 0.2.3** tool names are read from the PyPI sdist, not from a live server. The
  running side-car exposes these through an MCP wrapper whose external tool names may differ from
  the internal method names quoted in §5.1.
- **Authorware and Pulse3D "cannot"** rests on web search returning no tool. Absence of evidence;
  I did not exhaustively search code-hosting sites.
- **scummvm_engine** — not investigated beyond reading the catalog entry (§5.10).
- **HyperTalk grammar** — searched, none found. I did not check whether one could be generated from
  an existing HyperTalk parser.

## 9. Recommended order

Status as of 2026-09-08. Items 1-4 were done in the days after this audit was written; the entries
are kept rather than deleted so the reasoning stays with the result.

1. ~~`artist_hand.py` scans `analysis/` as well as the workspace (§4.1)~~ — **done**
   (`fix/artist-hand-sees-decompiled`). Verified in the drive layout: a decompiled `.ls` carrying
   `-- written by the artist, 1994` went from 0 harvested notes to 2. On the bench this turned the
   permanently empty chapter 65 into 10 notes (DK) / 38 (NY, korea7p).
2. `_SOURCE_EXTS` picks up `.tcl`/`.awk`/`.ps1`/`.jsx` (§4.4) — **open**. Grammar, analyzer, query
   and route all already exist; only the gate set disagrees.
3. ~~Merge `feat/max-patch-decompile` with its `_CAUSAL_EXTS` hunk (§5.2)~~ — **done**. The recovered
   `.mxt` carries the artist's comment boxes; 46 of them in the NY patch.
4. ~~Write the DVD navigation program out (§5.3)~~ — **done**. `analysis/dvd/<artifact>/<name>.dvdvm.txt`
   lists every decoded VM command per program chain, marking `; R` where the VM rolls a die and
   `; C` where it branches. On the real disc: 41 commands across 25 chains.
5. Admit `.wrl`/`.x3d` as source (§5.7) — **open**. The file is already text.
6. Extract `sourcesContent` from source maps (§5.6) — **open**. Free, exact.
7. Call Ghidra's decompiler and persist a tree (§5.1) — **open**, and still the biggest win. Note
   what the Amiga attempt taught: for COMPILED machine code the authored names and comments were
   destroyed by the compiler, so a decompile returns `FUN_00021000`, not the artist's vocabulary.
   Worth doing for control flow and reachability, not for the artist's hand. Bound it by the
   entry-point call closure.

## 10. Found after this audit, from running it

- **A deep reader that accepts a node and returns nothing is now recorded** (phase trace + flagged
  note). The distinction between "we looked and found nothing" and "nobody looked" is the job.
- **The deep read followed empty data forks.** A classic-Mac program keeps its code in the RESOURCE
  fork, so an HFS extraction writes the data fork as a zero-byte file. Every routing decision was
  correct and the decompiler still got an empty file — on a 1994 Max installation that file is the ENTRY POINT
  (`MAXplay 3.0` = 0 bytes, `MAXplay 3.0.rsrc` = 589 KB). This affected EVERY classic-Mac work for
  as long as the tool has existed and only became visible through the coverage guard above. Fixed in
  `deep_read_carrier()`; the run afterwards read 15040 strings and 9 net-operation sites out of the
  entry point that had produced nothing at all before.
