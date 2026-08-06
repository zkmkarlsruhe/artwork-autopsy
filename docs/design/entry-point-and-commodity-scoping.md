# Entry-point identification & commodity scoping — design note

Status: DESIGN (2026-08-04). Supersedes the auto-collapse behaviour in `domain/scoping.py`
(`detect_opaque_subtrees`) for the ambiguous-bundle case. Motivated by a live failure on a Unity
Windows build (`roaming.zip`).

## 1. The problem — "blind entry-point pick"

A researcher uploads a bundle (zip / disk image / folder) holding many files: often several
executables plus a bundled runtime, helpers, installers, and the authored work — interleaved. The
system must, **without executing anything**, decide two coupled things:

1. **Entry point** — which file is "the thing that runs" (the work's launcher).
2. **Work vs commodity** — which members are the authored artwork vs a subtractable commodity
   execution environment (a bundled JRE, `node_modules`, a game engine, an installer stub).

These are coupled: the entry point *anchors* the work, and everything the work does not reach or
author is a candidate for the commodity layer.

### The failure that motivated this (roaming.zip, Unity)

The bundle's payload dir `Build_2_9_2025/` held:

- `JODI_COM_BROWSER_VISUALIZATION.exe` (666 KB) — **the artwork** (top-level launcher).
- `JODI_..._Data/Managed/Assembly-CSharp.dll` — **the artist's compiled C#** (authored code).
- `UnityPlayer.dll` (30 MB), `MonoBleedingEdge/`, ~200 stock `UnityEngine.*` / `Unity.*` DLLs —
  genuine commodity runtime.
- `UnityCrashHandler64.exe` — a Unity helper (commodity).

`detect_opaque_subtrees` saw a dense dir dominated by runtime markers, flagged the **whole**
`Build_2_9_2025` as `vendored-runtime, auto=True`, and **subtracted it before dispatch or
entry-election ran** (`domain/phases/static.py:273`). Result: `entry point = unresolved`,
`0 members scanned`, dispatch → `_fallback`, 228 members ungraphed, `done-partial`. The commodity
collapse **ate the artwork**, because in a game-engine build the authored work and the runtime share
one directory, and the authored code is a compiled DLL indistinguishable-by-density from the engine
DLLs.

This is not a Unity bug. It is the general case of **artwork interleaved with commodity, entry
inside the runtime-dense tree** — any engine build (Unreal, Godot), any launcher living beside its
runtime.

## 2. Prior art — what the field actually does

Deep research across digital-preservation/emulation, game/ROM preservation, RE/malware triage, and
the significant-properties literature (2026-08-04). The uniform finding:

> **No established system solves the blind entry-point pick from a delivered multi-file bundle by
> static automation.** The state of the art is: deterministic file/type identification bounds and
> subtracts the commodity layer; a **human curator declares** which object is the work and how to
> run it, especially when signals are ambiguous.

- **Emulation-as-a-Service (bwFLA / EaaSI)** is explicitly manual: staff import the object, load it
  into a pre-built environment, and *configure which software opens it*. The EaaSI leads openly admit
  automated identification of the rendering ("interaction") application **does not yet exist** — no
  DROID/Siegfried application signatures, no software registry — and defer it to future work.[^eaasi]
- **Net-art practice (Rhizome)** keeps a curator/artist-declared inventory of file roles (source
  `.fla` vs published `.swf` vs embedding web files) plus documentation/screencast as the reference
  an emulated rendering is verified against.[^rhizome]
- **RE / malware triage** — Detect-It-Easy does exactly our static triage (coarse type → packer /
  installer / compiler / protector signatures, no execution).[^die] But **capa cannot resolve
  installer-vs-payload — it only *warns* the user**; NSIS/Inno unpack statically (7-Zip,
  innoextract) but "which is the object of interest" is left to the human.[^capa]
- **Game preservation** separates work from engine by **deterministic folder-structure convention**
  (Unreal: engine libs in `/Engine`, game exe + `.pak` + `.ini` in a `ProjectName` folder, top-level
  launcher `.exe` = entry) and identifies files by **content hash, not filename** (No-Intro / Redump
  / MAME DATs).[^game]
- **Theory** — Significant Properties + Gero's Function–Behaviour–Structure + the Tate/PERICLES
  **layered model**: the software/hardware *environment* layers are **not work-specific**
  (standardizable commodity) while the *artwork* layer needs a bespoke, curator-declared plan. The
  literature **uniformly admits automated significance determination fails and defers to human
  curatorial judgment** — no single rule set applies; significance depends on the designated
  community.[^sigprops][^tate]

### What this tells us

1. Autopsy is at the frontier — there is **no automated blind-pick to copy**. The field's answer is
   "bound commodity deterministically, human declares the work/entry."
2. **Auto-subtracting in ambiguity is *more aggressive than the state of the art*** — capa *warns*,
   we *delete*. The lesson: flag, never destroy, when the bytes are ambiguous.
3. A **per-engine folder-layout module** (Unity `_Data` sibling, Unreal `/Engine`) is a legitimate,
   prior-art-backed technique — not overfitting — and belongs in the runtime catalog, not the
   generic path.
4. The Tate/PERICLES layered model **is autopsy's thesis** (bound + subtract the commodity
   environment layer; surface the authored work layer for judgment) and is now citable.

## 3. Current behaviour and where it violates the doctrine

Doctrine (autopsy): the deterministic layer **EXTRACTS generic signals**; the agent / human
**JUDGES**. Authority precedence: `DETERMINISTIC (from bytes) > HUMAN (conservator) > LLM_FALLBACK`
— but that precedence assumes deterministic can *read the answer from the bytes*.

`detect_opaque_subtrees(..., auto=True)` **makes a judgment** ("this is commodity") and
**destructively subtracts** it before any judge sees it. When that guess is wrong (Unity,
installer-that-is-the-work), the work is already gone. This is a doctrine violation: an irreversible
judgment made in exactly the spot where deterministic extraction should defer to available judgment.

There is a legitimate reason collapse exists — **scale**: you cannot deep-read 228 Unity DLLs or
2513 JRE files without exploding the node budget / finding cap. So "never collapse" is also wrong.
The reconciliation must **bound scale without losing the anchor**.

Note: the entry-point tool (`static/tools/entry_point.py`) is *not* the bug. Its exclude-opaque rule
(don't elect an exe inside an installer tree) is load-bearing — it stops a commodity
`Shockwave_Installer_Full.exe` winning over the real projector. It failed here only because the
collapse ran first and starved it of candidates.

Also: a researcher **brief already exists** at submit (`context`, `runtime`, `host_os`, `year`,
`artist`, `title`, `peripherals`) but **the static entry-point and scoping layers ignore it** — only
`runtime` is consumed, and only by dispatch. There is **no `entry` hint field at all**. The finger is
there; the static part ignores it.

## 4. Design principles

1. **Deterministic when unambiguous.** A lone root exe, an `autorun.inf`, a projector marker → the
   byte signal wins, no brief needed. Keep the fast path.
2. **Extract, never destroy, in ambiguity.** The deterministic layer proposes commodity candidates
   and extracts rich metadata; it does not auto-subtract an ambiguous or entry-bearing subtree.
3. **Judgment resolves ambiguity** — by the human brief (up front) or the agent (the "max thinker"),
   never by a density heuristic that overfits.
4. **Scale is bounded by summarisation, not deletion.** A collapsed runtime tree is *summarised*
   (kept anchor + counted commodity), so the agent still sees it exists and can override.
5. **Per-engine layout knowledge lives in catalog modules**, not the generic scoper.

## 5. Proposed approach

### 5a. Deterministic extraction — the "executable jist" (Windows/PE first)

For every executable in the bundle, extract cheaply (parse-never-execute) a per-exe metadata record:

- **PE header**: subsystem (GUI/console), `AddressOfEntryPoint` presence, machine (x86/x64), EXE vs
  DLL, `.NET`/native.
- **VERSIONINFO resource**: `CompanyName`, `ProductName`, `FileDescription`, `OriginalFilename`,
  `LegalCopyright` — human-readable identity (`UnityCrashHandler64.exe` → "Unity Crash Handler"; the
  artwork exe → the work/artist name). This is the "jist" a human reads at a glance.
- **Imports**: the tell-tale runtime DLLs (`UnityPlayer.dll` → Unity, `QTMLClient.dll` → QuickTime,
  `SDL.dll` → SDL).
- **Packer / installer**: DIE-style signature + `installer_kind()` (NSIS/Inno/py2exe/PyInstaller).
- **Sibling context**: matching `<name>_Data/` dir (Unity), `/Engine` sibling (Unreal), size,
  content hash.
- **Signature / publisher** if signed.

These are generic signals (every Windows build has them), not set-fit to one artwork.

### 5b. The "AI tree looksy" — max-thinker judgment (recommended)

The untapped source: **present the full tree structure + the per-exe metadata table to the AGENT
tier (the max thinker) and let it judge** — which is the entry point, which are commodity
runtime/helpers/installers, and whether an installer *is* the work.

This is the automated stand-in for the curator declaration the whole field defers to (§2). A strong
model reading a directory tree + version resources + imports reasons the way a human conservator does
("`artA.exe` is a GUI app importing SDL — the work; `otherC.exe` is UnityCrashHandler — a helper"),
where a density heuristic cannot. It is doctrine-pure: deterministic **extracts** the tree +
metadata, the LLM **judges**.

**Placement (critical):** this runs as an **early orientation judgment, after static-1 extraction and
BEFORE any destructive collapse**. Its verdict anchors entry + commodity scope for the rest of the
pipeline.

**Relation to the existing scope specialist.** Today an LLM scope judge already exists —
`reason.scope_subtrees` driven by the prompt `src/autopsy/ai/prompts/scope-subtrees.md`, run as
`_scope_phase` (`domain/phases/scope.py`). But it (a) only judges the *opaque-subtree candidates the
deterministic layer already flagged*, (b) sees paths, not the per-executable jist, and (c) runs
**after** `detect_opaque_subtrees` has already `auto=True`-collapsed inside static-1
(`domain/phases/static.py:273`) — so a wrongly auto-collapsed artwork is gone before it looks. This
proposal **extends that specialist** with the tree + per-exe metadata (§5a), gives it the
entry-point question, and **moves it before the destructive collapse** — shifting the *authority to
subtract* from the density heuristic to the judge. It is an evolution of the existing seam, not a new
one.

Prototype: `scripts/proto_entry_judge.py` (validated 3/3 on roaming/babel/reconnoitre — the Unity
interleaved case, a cross-platform Mac+Win dual entry, and a native multi-variant dual entry).

**Inputs to the agent:**
- the file tree (dirs, notable files, sizes, counts),
- the per-exe "jist" table (§5a),
- the deterministic commodity *candidates* (proposed, not applied),
- the researcher brief (§5c).

**Outputs:** declared entry point(s), work-vs-commodity partition, and — for scale — which subtrees
to *summarise* (kept anchor + commodity count) vs keep whole.

**Fallbacks (determinism stays the floor):** headless / `--no-llm` → the deterministic heuristic
runs as today, but in **flag-not-destroy** mode for ambiguous trees; a byte-unambiguous bundle skips
the agent entirely.

### 5c. The human hint channel (HUMAN authority)

Wire the existing brief into entry/scope resolution, and add an `entry` (and light scope: keep /
exclude) field:

- `entry_point.py` consumes a declared entry as **HUMAN authority** — resolves the tie the bytes
  can't (three bare exes `artA`/`someB`/`otherC`).
- `scoping.py` consumes "keep X / X is the work" — never auto-collapse a hinted-artwork subtree.
- Thread it through the **same proven path** `runtime` already uses: submit form → `JobContext` →
  the analysis layers.

Authority order, revised for the ambiguous case: **deterministic-when-unambiguous > human brief >
agent judgment > flag**. Nothing art-bearing is subtracted before judgment.

## 6. Division of labour (summary)

| Concern | Deterministic (extract) | Agent / human (judge) |
| --- | --- | --- |
| Unambiguous entry (lone root exe, autorun) | decides | — |
| Ambiguous entry (multi bare exe) | extracts per-exe jist | declares entry |
| Commodity subtree (JRE, node_modules) | proposes candidate | confirms / overrides |
| Artwork-interleaved-with-runtime (Unity) | extracts tree + metadata, summarises for scale | partitions work vs commodity |
| Installer-that-is-the-work | flags candidate, WARNS (never deletes) | declares it the work |

## 7. Open questions

- Cost/latency of one max-thinker orientation call per job (cheap vs full investigation, but real).
- Exact summarisation contract for a collapsed-but-anchored runtime tree (what the agent still sees).
- Whether the Unity/Unreal layout signals live as one "game-engine" catalog module or per-engine.
- Multi-entry works (two independent exes installed together) — allow, but out of scope for v1.

---

[^eaasi]: "Useable Software Forever: The Emulation-as-a-Service Infrastructure (EaaSI) Program",
iPRES 2022; Rechert & Valizada et al., "bwFLA — A Functional Approach to Digital Preservation".
EaaSI staff import an object, load an emulated environment, and configure which software opens the
file; the paper states application signatures for DROID/Siegfried "do not exist" and there is "no
central registry for software applications … a gap we will aim to fill in the future."
[^rhizome]: Rhizome, "How to Preserve Your Flash Artwork Before It's Too Late" (2020) — back up
source `.fla` + published `.swf`/`.flv` + embedding web files; compare the emulated version to
documentation; record a guided screencast (optionally the Dullaart-Sakrowski Method).
[^die]: Detect-It-Easy (DIE) — determines coarse file type (MSDOS/PE/ELF/MACH/…) then loads that
type's signature scripts to detect packers/cryptors/compilers/protectors; used as first-triage to
tell py2exe/PyInstaller/other before extraction.
[^capa]: Mandiant capa documentation/issues — capa cannot handle installers/runtime/packaged apps
(e.g. AutoIt) well and warns the user rather than resolving installer-vs-payload. NSIS = self-
extracting archive extractable via 7-Zip without execution; innoextract parses Inno Setup's binary
format directly without running the setup `.exe`.
[^game]: Unreal Engine project/packaging layout (engine libraries under `/Engine`; game exe + packed
`.pak` + `.ini` under a `ProjectName` folder; top-level launcher `.exe`); No-Intro / Redump / MAME
DAT verification by internal content SHA1/CRC, not container filename (MAME CHD verifies decompressed
internal hash).
[^sigprops]: InSPECT / STFC "Significant Properties of Software"; Hedstrom & Lee on significant
properties — models software as component types (binaries/source/install scripts/docs) with a
separate "Software Environment" category (hardware/OS/compilers/libraries/peripherals); adapts Gero's
Function–Behaviour–Structure to identify required functions; frames preservation as subtracting
non-essential elements. Uniformly frames significance as a curatorial/designated-community judgment.
[^tate]: Tate / PERICLES layered work-vs-environment model for software-based art — software &
hardware environment layers are not work-specific (standardizable, commodity); the digital-artefact
layer needs a bespoke, work-specific preservation plan verifying significant properties; requirements
assessed per layer with interdependency risks.
