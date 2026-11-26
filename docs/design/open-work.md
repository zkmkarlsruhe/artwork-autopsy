# Open work

Written 2026-09-08 at the end of a session that took a 1994 Max/MSP surveillance installation from
**0 findings — the work was unreadable to this tool** to three per-version reports of ~2500 findings
each. Updated as items close; the closed ones keep their reasoning rather than being deleted, because
several turned out to be wrong in an instructive way.

Ordered by weight, not by effort. Each item says what is wrong, where, and why it matters — so the
next person (or agent) can judge it instead of trusting this list.

## Status

| # | item | state |
|---|---|---|
| 1 | native binaries never decompiled | **done** — verified live |
| 2 | done-gate passes a run that dropped half the work | **done** |
| 3 | path spellings split one edge | **not a bug** — my error |
| 4 | three extension sets disagree | **done** |
| 5 | recovered source that never reaches the inventory | **done** |
| 6 | audit parsers against existing libraries | **done** — one open comparison |
| 7 | Amiga ELF hand-off unproven | **done** — it works; the claim was wrong |
| 8 | Max externals with undecidable architecture | **done** — read from the opcode |
| 9 | LiteLLM model group with no fallback | open (ZKM proxy config) |
| 10 | disclosure missing in `vmctl-deploy` | open (waits on a foreign branch) |
| 11 | publish the `pmax` format description | open |
| 12 | The 1994 installation's picture material is missing | open (collection work) |
| 13 | `quicktime` vs `pymp4` never compared | **done** — keep ours; found a false alarm |
| 14 | a full bench run with everything merged | open |
| 15 | `file:` / `lib:` namespaces on one path | **confirmed deliberate** — rendering, not model |
| 16 | oversized diagrams vanish when the report is printed | open (report rendering) |
| 17 | `analysis/finalize` points at the weakest tested model | open (one line in vmctl-deploy) |
| 18 | one-work testing hid a contradiction artefact on four others | **done** — measured over 6 works |

Two lessons from the closed items, worth carrying: **three of them were only wrong at runtime** —
the code read fine and the summary lines looked plausible. And **two were my own false claims**
(items 3 and 7), found by measuring rather than by re-reading. Distrust a plausible number until the
artefact behind it has been opened.

Decompile-specific items live in [`decompile-coverage.md`](decompile-coverage.md) §9-10 and are only
cross-referenced here.

---

## 1. ~~Native binaries never get decompiled~~ — DONE (2026-09-08)

Built, then corrected twice against the live side-car. `_recover_pseudo_c` persists a tree and registers it on the typed channel; the shared helpers moved from the Amiga subclass into `GhidraDeepReader`. Two mistakes only the side-car showed: the selection ranked an already-truncated slice (200 of 2506 functions listed, then sorted), and it ranked NAMED functions first — measured, the named ones are the C runtime and MFC, so a name is evidence of commodity, not authorship. Then Ghidra's address labels (`Catch_`, `Unwind_`) turned out to look named and not be. Live: 156 functions, 113 KB of readable C, and the two genuine work symbols this binary still has.

Original text:

`readers/ghidra.py` calls exactly two side-car tools: `list_imports` and `search_strings`. It never
asks for decompiled code, writes no tree, emits no `decompile` finding. So every `native_pe` / `dos`
artwork yields imports and URL strings and nothing readable, while `decompile_function` sits
available in the pinned `pyghidra-mcp` image.

**Caveat learned the hard way this session:** for COMPILED machine code the authored names and
comments were destroyed by the compiler. Expect `FUN_00021000` and `iVar1`, not the artist's
vocabulary — worth doing for control flow and reachability, *not* for the artist's hand (that is why
the Amiga m68k attempt returned nothing of value). Bound it by the entry-point call closure, not the
whole program, and keep the compose watchdog in place.

See `decompile-coverage.md` §5.1.

## 2. ~~The done-gate passes a run that threw away half the work~~ — DONE (2026-09-08)

Fifth criterion added: entry point inside an opaque subtree ⇒ not PASS.

Original text:

`deterministic_done_gate` (`domain/phases/gates.py:33`) checks four things: entry resolved, graph
closed, important nodes read, network flagged. It does NOT check whether the entry point sits inside
a subtree that scoping collapsed as opaque.

Observed 2026-09-06 on korea7p: the scoping specialist collapsed the whole `lc475` tree — 274 files,
the entire Mac half of a two-machine installation — as "likely a bundled demo/sample", logged its own
contradiction (`domain/phases/scope.py:144`, "entry point … is inside an opaque dependency"), and the
gate still returned PASS. A report that silently drops half the work and calls itself complete is
worse than one that fails.

**Fix:** entry point inside an opaque root ⇒ not PASS. The contradiction already exists as a phase
trace line; it needs to reach the gate.

## 3. ~~Path spellings split one edge into two~~ — NOT A BUG (checked 2026-09-08)

`strip_to_relative` (`domain/member_id.py`) already normalises the leading slash, and the basename
fallback resolves both spellings onto the same member:

    /oc/proj2  ->  oc/proj2  ->  amiga/Orpheus/oc/proj2
    oc/proj2   ->  oc/proj2  ->  amiga/Orpheus/oc/proj2

The graph holds ONE node. What looked like two edges was the raw `default_tool` strings in a manual
reading of the manifest, not graph state. Kept here rather than deleted: the claim was made in a
report, so the correction belongs next to it.

Open question noticed while checking, not yet investigated: the same path appears under three
prefixes — `amiga/Orpheus/oc/proj2`, `file:…`, `lib:…`. Presumably deliberate namespaces (member,
file-reference, library dependency); worth confirming they read as one thing in the report and not
as three.

## 4. ~~Three extension sets disagree about what "source" is~~ — DONE (2026-09-08)

`.tcl/.awk/.ps1/.jsx/.ts/.tsx` admitted; the remaining difference to `LANG_BY_EXT` is now stated at the definition instead of being drift.

Original text:

- `artist_hand._SOURCE_EXTS` — what the artist's-hand harvest reads
- `codesem._SOURCE_EXTS` — the gate for the code-semantics phase
- `causal._CAUSAL_EXTS` — the gate for the causal pass

`.tcl` / `.awk` / `.ps1` / `.jsx` have grammars, analyzers, queries and routes, and passing tests —
but are missing from the codesem gate, so none of that runs. One line, but it needs someone to
confirm the three sets should converge rather than differ on purpose.

See `decompile-coverage.md` §4.4.

## 5. ~~Recovered source that never reaches the inventory~~ — DONE (2026-09-08)

Source maps recovered via `sourcesContent` (the authored code itself, not a reconstruction), VRML/X3D admitted to the artist's-hand harvest, and the Krakatau `.j` exclusion explained at the line rather than left looking accidental.

Original text:

- **Krakatau `.j` bytecode disassembly** is registered as a decompile result and then dropped by the
  suffix filter (`java.py:805-812` + `causal.py`). Defensible — `.j` has no grammar — but it should
  be a stated decision, not an accident.
- **VRML `.wrl` / `.x3d`** is already text and could be admitted as source directly.
- **Source maps** carry `sourcesContent`: the original, exact sources of a minified bundle, free of
  charge, currently unused.

See `decompile-coverage.md` §5.6, §5.7, §7.

## 6. ~~Audit every parser against what already exists~~ — DONE (2026-09-08)

Result in [`parser-library-audit.md`](parser-library-audit.md). Seven of eight tools measured against
a candidate library on real corpus files: `mac_resource` is type-for-type equal to `rsrcfork`,
`hachoir` cannot parse IFF at all, `jawa` and `java_fingerprint` agree on the class version and
answer different questions. No dependency worth adding, and one comparison left open (`quicktime` vs
`pymp4`, no `.mov` on this machine — run it on the bench).

The rule holds and is now stated with evidence: the library owns the container, we own the
judgement. `amitools` won because we had re-implemented a container format badly; that is the shape
to watch for.

## 7. ~~Amiga m68k: the ELF hand-off is unproven~~ — WRONG CLAIM, it works (2026-09-08)

Measured against the live side-car: `midi_mod` yields 101 functions of m68k pseudo-C in 11 seconds, with the A4-relative addressing a 68k program uses. The earlier silence was the deep reader never being CALLED, not the wrapper failing. The run did expose a real defect in the context annotation (C keywords matched as calls), now fixed.

Original text:

`readers/amiga.py` wraps a HUNK image in a synthetic ELF32-BE `EM_68K` container because Ghidra ships
no AmigaDOS loader. That reasoning comes from reading the `pyghidra-mcp` 0.2.3 source, not from a
live run — and the first bench run after merging produced no decompiled output at all.

Alternatives, in order: use a real HUNK loader (`ghidra_amiga_ldr`, `ghidra-amiga`) instead of faking
ELF; or accept that item 1's caveat applies doubly here and drop the path. Do NOT invest further
before deciding whether m68k pseudo-C is worth anything for this corpus.

## 8. ~~Max externals whose architecture cannot be settled~~ — DONE (2026-09-08)

Derivable, and the answer was in the resource body the parser never opened: `mAxL` starts `60 xx` (BRA.S over its own signature), `CCOD` carries `4E 56` (LINK A6). Read off the opcode, not inferred from the era; a body without 68k instructions still reports `unknown`.

Original text:

78 of 80 `.rsrc` carriers report `arch=unknown` because they hold only an `mAxL` marker and no `CCOD`
code resource. One of the work's own externals (with `CCOD`) resolves to 68k. Open question: is the architecture derivable
at all for the others, or is `unknown` the honest answer? Max 2.x/3.x ran only on 68k, but that is an
inference about the era, not a fact in the bytes — and this tool's rule is that inference belongs to
the analyst, not the parser.

## 9. LiteLLM has a model group with no fallback

`zkm/ovh-max` is defined only as a fallback TARGET of `zkm/gwdg-max`, not as a group with its own
fallback. When it fails, the call 400s instead of being passed on — it killed an investigate session
on 2026-09-05. ZKM LLM proxy configuration, not this codebase, but it costs runs here.

## 10. The AI-authorship disclosure is not in `vmctl-deploy`

Every other repository in the family carries it. `vmctl-deploy` sits on someone else's feature
branch, so the change waits as a named stash rather than being pushed onto work in progress. It
belongs on `main` once that branch lands.

## 11. Publish the `pmax` format description

`docs/formats/max-pmax-binary-patcher.md` documents the Max 2.x/3.x binary patcher format, which as
far as this project could determine is undocumented anywhere else — Max 4+ cannot open these files
and only Max 3 converts them, one at a time, on period hardware. Other collections with 1990s Max
holdings have the same problem. Worth contributing outward (ArchiveTeam file-format wiki, or a small
standalone parser).

## 12. The 1994 installation: the picture material is missing

Not a code item, a collection one, recorded here so it is not lost. `Orpheus/PICS/` is **empty**: the
targeting overlays survive (62 frames, all referenced by the final Max patch, none missing), but
the imagery underneath them — what a visitor actually saw on the monitors — is not in the 2019 disk
images. Candidates to search: the other disk images, the backup depot at
`diskstation2413:/volume1/backup/art`, and the 2019/2021 restoration paperwork in the works wiki.

Without it, an emulation is a machine that can neither see (no VNS hardware), move (no pan/tilt rig)
nor show anything (no `PICS/`). The software layer is recoverable; the work is not, yet.

## 13. ~~`quicktime` vs `pymp4`~~ — DONE (2026-09-08)

Both parse the same real file. `pymp4` returns the atom tree (`ftyp`, `moov`) via construct; our tool
walks the atoms itself and answers the conservation question. Verdict as for the rest of the audit:
keep ours, no dependency worth adding — see [`parser-library-audit.md`](parser-library-audit.md).

The comparison paid for itself differently than expected: running our tool on a modern MP4 exposed a
FALSE ALARM. `_FFMPEG_CODECS` listed only the 1990s codecs the tool was written to worry about, so
H.264/AAC — the most common codecs there are — produced "unrecognized codec 4cc(s); re-deep-read or
human triage needed" at LOW confidence. Fixed: the table now carries the MPEG-4 era too, and the
same file reports `ffmpeg_suffices` at HIGH. The legacy verdict is unchanged and pinned by a test:
SVQ1/SVQ3/QDM2/rpza still demand a period QuickTime.

## 14. A full bench run with everything merged

Everything since 2026-09-07 has been verified by calling readers DIRECTLY against the side-car —
two minutes per probe instead of an hour per job, which is the right tool for a reader change. What
has not run is the whole pipeline with all of it together: decompiled sources on both the Mac and
the Amiga side, the sharpened function selection, the context annotations, the artist's-hand harvest
reading the analysis tree. Routing, graph, gate and report have not seen that combination.

## 15. Three namespaces on one path — DELIBERATE in the model, misleading in the drawing

Measured. The run graph holds ONE node (`amiga/Orpheus/oc/proj2`, role=binary). The BEHAVIOUR MAP
holds two, and both are meant:

- `lib:amiga/Orpheus/oc/proj2` — kind `runtime-dependency`, the thing `Orpheus6` **depends on**;
- `file:amiga/Orpheus/oc/proj2` — kind `state-store`, the file other members **read**.

The `lib:` node is also where commodity analysis attaches (vendored-library subtraction keys on it),
so collapsing the two in the model breaks that — tried, and it fails
`test_commodity_nodes_tagged_authored_exempt`. The model is right.

The DRAWING is not. `kb/75-behavior-map.md` renders both as separate boxes, one labelled `proj2` and
one `amiga/Orpheus/oc/proj2`, so the diagram shows a work depending on two programs where there is
one. A reader who spots that stops trusting the rest of the picture.

The fix belongs in the rendering, not the model: draw one box per member and let the edge kinds
(`depends-on` vs `reads`) carry the two roles, which they already do. Left open deliberately — it is
a diagram change, and this entry now says exactly what to change and what NOT to.

## 16. Oversized diagrams vanish when the report is printed

Measured on `job-2e988548acfc` (the 1994 installation, one variant). `report.html` embeds both diagrams as single
inline SVGs:

| diagram | viewBox | natural size | aspect |
|---|---|---|---|
| structural run graph (427 nodes) | 576 x 8188 | 219 x 2913 mm | 1:13 |
| behaviour map | 745.72 x 22900 | 269 x 8104 mm | 1:30 |

Each carries `style="max-width:100%;height:auto"`, so in a browser the reader scrolls a strip
two to eight metres long. Printed, they are worse than long: WeasyPrint drops both **without a
warning** — an SVG is one unbreakable box, and a box taller than the page cannot be placed. The
resulting PDF simply has no diagram where the reader expects one, and nothing says so. The two
SVGs are 840 KB of the file's 1107 KB, so the bulk of the artefact is the part that does not
survive.

A second, smaller trap sits next to it: the `<details class="graph-src">` blocks hold 208 KB of
Graphviz DOT. Expanding the collapsed sections for print — the obvious thing to do — dumps all of
it into the document. Whatever expands sections must skip these two.

There is also a hard format ceiling worth recording: PDF caps a page at 14400 units (5080 mm)
unless `UserUnit` is set, and Graphviz does not set it. The behaviour map at 8104 mm is over that
ceiling, so "just make the page big enough" is not a general answer — anything past ~5 m has to be
scaled or tiled.

**What to change.** In `report/report_html.py`, decide per diagram against a threshold (aspect
ratio, or natural height in mm): below it, inline as now; above it, write the diagram beside the
report as its own file and put a link plus the measured size in its place. Graphviz renders the
DOT the tool already holds, so this costs one `dot -Tpdf`/`-Tsvg` call and a link, not a layout
engine. Emit the `.dot` source alongside — it is already in the HTML, just buried in a collapsed
block, and a conservator re-drawing the graph at another size needs exactly that.

**What NOT to do.** Do not re-layout the graph to fit (`sfdp`, `unflatten -l`) for the report's own
output. Tried on this job: `sfdp -Goverlap=prism` gives usable proportions (544 x 425 mm and
880 x 824 mm), but it is a different drawing from the one the tool ships, and a report that shows a
prettier graph than the one it generated is no longer evidence of what the tool did. Re-layout is a
fine thing to offer a reader as an extra; it is not the report.

Related: item 15 — both are the drawing, not the model.

## 17. `analysis/finalize` points at the model that cannot do the job

Measured on the 1994 installation's report, one unchanged fact table, identical prompt and schema:

| alias | s | contradictions found | facts invented |
|---|---|---|---|
| `zkm/ovh-reason` | 102 | **0** | 4 |
| `zkm/openai-gpt` | 23 | 3 | 0 |
| `zkm/anthropic-opus` | 32 | 3 | 0 |
| `zkm/gemini-pro` | 30 | 2 | 0 |
| `zkm/gwdg-max` | 92 | 2 | 0 |

`ovh-reason` missed both real conflicts (a Jitter-era claim on a 1994 work; a network claim
against a conservator's "no IP network") and promoted catalog EXAMPLE externals — `sadam`,
`CNMAT-OSC`, `cv.jit` — into required dependencies, plus an invented "Deluxe Video Board" and the
wrong AmigaOS major. Every current-generation model found the real conflicts and invented nothing.

`vmctl-deploy/litellm/config.yaml` maps `analysis/finalize` → `zkm/ovh-reason`, so the synthesis
phase would ship on exactly this model. The fix is one line there, not code. Note the cost of the
all-OVH-sovereign choice is real and was made deliberately (same file, 2026-07-23) — this entry
records what it buys and what it costs, not a decision to abandon it.

Two dead forwards in the same file, unrelated to the above: `zkm/groq-llama` and
`zkm/openai-codex` no longer exist upstream.

## 18. ~~Testing a report check on ONE artwork~~ — LESSON (measured 2026-09-29)

Recorded because it nearly shipped. The synthesis contradiction check looked correct on the
1994 installation: it found the network conflict, which was real there because a conservator statement stood
against it. Run over six works, four of them reported exactly one "contradiction" — the endpoint
count in the verdict sentence versus the count in the behavior map. One quantity, counted twice at
different points in the run. Technically unequal, worthless, and it crowded out real findings.

Invisible on the one work it was built against, obvious on the sixth. The fix was to label the
authoritative count and teach the prompt that a numeric difference is only a contradiction when it
changes what is true; afterwards three works correctly report ZERO and a real `entry-point`
conflict surfaced on another that the noise had been hiding.

The generalisable part: a check validated on a single artwork is validated on nothing. The corpus
exists (a local artworks folder, 51 works, 21 runtime families) — but it is a TEST BENCH, not the target
set. The tool is a black box for works that are not in it, so a check must be generic enough to
stay silent on a work it was not designed against. Silence is the hard part to test for, and the
only way to see it is to run the check where there is nothing to find.

