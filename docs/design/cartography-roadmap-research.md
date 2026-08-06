# Cartographer roadmap — research-backed: new artifact domains, new techniques, the dynamic side

**Status:** research · **Date:** 2026-07-23 · **Companions:** `cartography-all-tracks.md`,
`../whitepaper/cartographer-prior-art.md`

Three research passes (all citations web-verified) on: which OTHER artifact classes benefit from the
cartographer, which TECHNIQUES from the mapping lineages we haven't applied, and the DYNAMIC (runtime)
cartography that would complete the static graph. This is the forward roadmap after the shipped work
(page graph → reachability/orphans → file-reference/.NET fold → shared engine → VRML).

---

## Part 1 — New artifact domains (candidate tracks)

The extraction splits in two shapes: **Type A — file-to-file** (a member names another; drops straight
into the shipped `resolve_and_link` engine) and **Type B — intra-file node graph** (the graph lives
*inside one document*: boxes+patchcords, passages+links — needs one engine extension: **sub-member
node ids**, e.g. `member#nodeid`, since a node id is currently a member path).

1. **Patcher / dataflow environments — HIGHEST VALUE (Type B).** Max/MSP `.maxpat` (JSON: `boxes` +
   `patchlines` with `{source:[box,outlet], destination:[box,inlet]}` — a literal directed graph;
   parser py2max), **Pure Data `.pd`** (text: `#X obj` nodes, `#X connect` edges — trivial parse;
   pd-fileutils), **vvvv `.v4p`** (XML NODE/LINK), TouchDesigner (`toeexpand` → ASCII). These *are*
   serialized node graphs — the truest realization of "the run diagram." **Best fit for a ZKM corpus**
   (sound-art, generative, interactive installation). Quartz Composer `.qtz` is proprietary-binary →
   lower/uncertain.
2. **Disk / optical-media / ROM images — HIGHEST LEVERAGE (Type A, intake front door).** The structure
   is the filesystem tree + boot/autorun chain → `contains` + `entry-of` edges. Mature preservation
   tooling: The Sleuth Kit + **fiwalk → DFXML** (Garfinkel), packaged by BitCurator. CD-ROM art
   arrives as ISO/BIN/CUE; this is the layer that unpacks it into members the other tracks analyze —
   it *feeds* the pipeline rather than competing. Core ZKM/emulation territory.
3. **Interactive fiction / Twine — HIGH (Type B).** Twine passages `:: Name` + `[[target]]` links = a
   story graph with native orphan/broken-link detection (parser extwee; visualizer twine-graph). Ink
   (`-> divert`), Ren'Py (`jump`/`call`, prior art renpy-graphviz). Relevant to net.art/narrative.
4. **Complex documents — MEDIUM-HIGH (Type A, cheapest clones).** PDF `/Root` object graph +
   `/EmbeddedFiles`/`/AF` (a PDF can *carry* the artwork; pikepdf). EPUB OPF `manifest`+`spine`
   (EPUBCheck already cross-validates — a spine item with no file = missing-ref, a manifest item no
   spine references = orphan).
5. **Game engines — MEDIUM.** Godot `.tscn` (`[ext_resource]`/`[sub_resource]` — clean Type A;
   godot-parser), RPG Maker (`data/*.json`), Bitsy room-exit graph. Rising with itch.io-era game-art.
6. **Creative-coding (Processing/openFrameworks/p5) — MEDIUM-LOW.** Thin dependency/asset graph; the
   valuable output is *runtime identification* (already the dispatcher's job) — fold into existing
   tracks, not a headline cartography track.
7. **Physical-computing / installation — OUT OF SCOPE for static cartography.** The structure is
   wiring/serial/physical, not files — belongs in the LLM behavior/environment layer.

**Rank:** (1) patchers, (2) disk images, (3) Twine/IF, (4) PDF/EPUB. Patchers + IF need the one engine
extension (sub-member node ids); disk images + PDF/EPUB are pure Type-A clones of the shipped engine.

## Part 2 — New techniques from the mapping lineages

1. **Reflexion reconciliation as an explicit output — BUILD FIRST (low effort, high value).**
   Murphy/Notkin/Sullivan (FSE 1995) *is* our pattern, but the reconciliation is currently implicit
   (the LLM just narrates). After the cartographer overlays flow, diff its hypothesized edges against
   the deterministic graph → three explicit lists: **convergences** (LLM flow backed by a real edge),
   **divergences** (LLM edge with no deterministic support — hallucination/deep-inference to flag),
   **absences** (deterministic edges the narrative never explains). Cheap post-hoc set comparison;
   turns the overlay from unfalsifiable prose into an auditable artifact — directly hardens the
   recurring "analyst asserts unsupported structure" reliability problem.
2. **Leiden clustering into subsystems — BUILD EARLY (low effort, multiplier).** Partition the graph
   into the work's de-facto modules (video subsystem / network layer / UI shell). Use **Leiden**
   (Traag et al., Sci. Reports 2019 — fixes Louvain's disconnected-community defect), not Bunch. One
   `igraph`/`networkx` pass over the graph PageRank already consumes; the cartographer names each
   cluster. Unlocks community summaries (GraphRAG) + subsystem shapes (corpus diffing).
3. **Static↔dynamic fusion with rvmc — NORTH STAR (high effort, uniquely ours).** See Part 3.
4. **GraphRAG / graph-native retrieval (medium).** A read-only graph-query tool (CodexGraph-style,
   NAACL 2025) so the analyst retrieves multi-hop neighborhoods on demand instead of a flattened dump;
   community summaries (Microsoft GraphRAG 2024) after clustering lands. Composes with the MCP seam.
5. **RO-Crate / PROV serialization (medium, paper/interop value).** Serialize the run-graph as
   Workflow-Run RO-Crate (JSON-LD/schema.org; PLOS One 2024) with PROV-DM edges — speak the
   preservation field's language, strengthen OAIS interop. Do it at archival hand-off, not to advance
   analysis.
6. **Graph diffing / corpus fingerprints (high value, wrong timing).** BinDiff-style structural
   similarity to find same-template/same-artist works across the corpus. Needs a frozen fingerprint
   schema + corpus scale — premature while single-artwork extraction is still hardening.

**Rank:** (1) reflexion reconciliation, (2) Leiden clustering, (3) static↔dynamic fusion.

## Part 3 — The dynamic side: a runtime cartographer for rvmc

The static pass flags orphans; many are not dead — they are loaded **dynamically** (a JS-built
`frame.src`, a Director `go to the frame of member(...)`, a config-driven asset path). A Flash net-art work's
93 orphans are the live proof. A **runtime cartographer** records what the running work actually
touches during an rvmc period-VM run and merges it back — turning orphans into "referenced-at-runtime".

Prior art (verified): sandbox behavioral graphs (Cuckoo; Kolbitsch USENIX 2009 — nodes=syscalls,
edges=data-flow), whole-system provenance (SPADE, CamFlow, SLEUTH), tracing (ProcMon, strace, Frida),
record/replay (rr, PANDA whole-system on QEMU), and pywb for the network layer. The general result:
reflection/dynamic-load edges are **unrecoverable statically** and are recovered by augmenting the
static graph with observed-execution edges (DroidRA/DLCDroid; Li, TOSEM 2019).

**Minimal proposal (tiered, because one collector can't span DOS→Win11):**
- **Schema:** one event record `{ts, actor, op(open|read|write|connect|dns|dlopen), target, result}` +
  an `edge.source="runtime"` tag alongside the existing static edges (Kolbitsch's data-flow edge).
- **Collectors per tier:** modern Linux → strace/rr; **WinXP–11 → ProcMon** (PML→CSV) + Frida for
  targeted asset-resolution hooks; **Win9x/DOS → instrument the EMULATOR** (PANDA/QEMU at the
  hypervisor boundary — no in-guest agent possible); **network (all tiers) → pywb record → WARC**.
- **Fusion pass:** a runtime `open(path)` matching an autopsy **orphan** → add a runtime in-edge
  (orphan resolved); a runtime access autopsy never saw → new "runtime-discovered asset" node; each
  endpoint → attach the captured WARC as revival ground-truth. Diff report: static-only (candidate
  dead code) / runtime-only (dynamic loads) / confirmed intersection (validated skeleton).
- **Cheapest v0:** ProcMon (WinXP tier) + pywb + a fusion script joining autopsy's orphan list to the
  ProcMon CSV on path. Proves the loop before tackling PANDA-on-Win98.

**Honest constraints:** no eBPF/LSM inside period guests (kernel too old → emulator layer or ETW/audit
XP+); Win9x has no ProcMon (FileMon/RegMon or emulator instrumentation); GPU/peripheral graphing is
weak (coarse node only); dynamic coverage is input-dependent — "observed", never "absence = dead".

---

## The consolidated call

**Immediate, cheap, high-value (do next, in autopsy):** reflexion reconciliation → Leiden clustering.
Both harden/legibilize the graph we already build; low risk, days each.
**The near-free new tracks:** disk-image intake (front door, feeds everything) and PDF/EPUB (Type-A
clones) drop into the shipped engine; patchers + Twine are the highest-value but need the sub-member
node-id engine extension first.
**The north star:** the runtime cartographer (autopsy-static ↔ rvmc-dynamic fusion) — it realizes the
static+behavioral+preservation join the whitepaper claims and closes the orphans static never can. Big
build; schedule after the cheap wins land.

(Full citations for every claim in the three research agents' outputs; key ones already in
`../whitepaper/cartographer-prior-art.md` and to be added to `references.bib` when these ship.)
