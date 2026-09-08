# Open work

Written 2026-09-08 at the end of a session that took Paul Garrin's *Border Patrol* (1994) from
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
| 12 | Border Patrol's picture material is missing | open (collection work) |
| 13 | `quicktime` vs `pymp4` never compared | open (needs the corpus) |
| 14 | a full bench run with everything merged | open |
| 15 | `file:` / `lib:` namespaces on one path | open (unconfirmed) |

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
code resource. `VNSII` (with `CCOD`) resolves to 68k. Open question: is the architecture derivable
at all for the others, or is `unknown` the honest answer? Max 2.x/3.x ran only on 68k, but that is an
inference about the era, not a fact in the bytes — and this tool's rule is that inference belongs to
the analyst, not the parser.

## 9. LiteLLM has a model group with no fallback

`zkm/ovh-max` is defined only as a fallback TARGET of `zkm/gwdg-max`, not as a group with its own
fallback. When it fails, the call 400s instead of being passed on — it killed an investigate session
on 2026-09-05. ZKM proxy configuration (`api.ai.zkm.de`), not this codebase, but it costs runs here.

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

## 12. Border Patrol: the picture material is missing

Not a code item, a collection one, recorded here so it is not lost. `Orpheus/PICS/` is **empty**: the
targeting overlays survive (62 frames, all referenced by `BORDERPATROL-FINAL.F`, none missing), but
the imagery underneath them — what a visitor actually saw on the monitors — is not in the 2019 disk
images. Candidates to search: the other disk images, the backup depot at
`diskstation2413:/volume1/backup/art`, and the 2019/2021 restoration paperwork in the works wiki.

Without it, an emulation is a machine that can neither see (no VNS hardware), move (no pan/tilt rig)
nor show anything (no `PICS/`). The software layer is recoverable; the work is not, yet.

## 13. `quicktime` has never been compared with `pymp4`

The one comparison the parser audit could not run: no `.mov`/`.mp4` from the corpus was on the
machine doing the audit. `pymp4` is construct-based and parses the atom tree; our tool walks atoms
itself and answers behaviour questions (self-loop, still frames, referenced files). Run it on the
bench, where the corpus lives, before trusting either over the other. See
[`parser-library-audit.md`](parser-library-audit.md).

## 14. A full bench run with everything merged

Everything since 2026-09-07 has been verified by calling readers DIRECTLY against the side-car —
two minutes per probe instead of an hour per job, which is the right tool for a reader change. What
has not run is the whole pipeline with all of it together: decompiled sources on both the Mac and
the Amiga side, the sharpened function selection, the context annotations, the artist's-hand harvest
reading the analysis tree. Routing, graph, gate and report have not seen that combination.

## 15. Three namespaces on one path

`amiga/Orpheus/oc/proj2`, `file:amiga/Orpheus/oc/proj2` and `lib:amiga/Orpheus/oc/proj2` all appear
as node ids. Presumably deliberate namespaces (member, file-reference, library dependency), noticed
while disproving item 3. Worth confirming they read as one thing in the report rather than three.
