# Cartography of the unknown, on every track — design & plan

**Status:** design · **Date:** 2026-07-23 · **Companion:** `runtime-modules-design.md`,
`../whitepaper/cartographer-prior-art.md`
*(Paths updated after the `reason/` split: deep-readers now live in `readers/`, the LLM harness in `ai/`.)*

The run-graph cartographer builds a grounded, typed directed graph of an unknown artwork and lets the
LLM overlay runtime flow. The **web page-graph** (shipped: `frame/script/link → INCLUDES/LINKS`,
path-resolved, missing-ref flagged) + **reachability/orphans** (`_mark_reachability`) are the first
instance. This plan generalizes it to every runtime track.

## The core finding — it already exists and dead-ends

The per-track reference extraction is **mostly already done and thrown away.** Six deep-readers emit
`kind="file-reference"` findings with a uniform shape `detail={from, references, via}` —
`readers/director.py` (external casts + Lingo literal refs), `readers/java.py` (classpath),
`readers/ghidra.py`, `readers/content_scan.py`, `static/tools/deep_text.py`, `static/tools/java_fingerprint.py`
— but **`build_run_graph` has no consumer for `file-reference`** (it folds only `dependency`→imports
and `tree`→contains). Every recovered reference is currently either lost or left for the LLM to
re-derive non-deterministically. Independently confirmed by three of four track reviews.

Second, related gap: `.NET` findings carry `format="managed-pe"`, which is **not** in
`_BINARY_FORMATS` (`domain/graph.py`), so the entire .NET assembly-reference graph never enters the
graph.

## The architecture — one engine, two ref sources

`_add_page_ref_edges` is **~70% a reusable engine, ~30% web-specific data.** Refactor the engine out
(framework-free `domain/cartography.py`) — a `RefEdge{src, ref, relation, tier, evidence}` contract +
one generic `resolve_and_link(graph, src, refs, member_set, *, target_role)` that does what the web
extractor already does: `_resolve_local_ref` against the referrer's dir → link a typed tier-1 edge to
the matching member (mark it important) or record the miss on `detail.missing_local_refs` +
`incomplete`. Reachability/orphans then work for every track unchanged.

References reach that engine from **two sources**:

- **In-bundle TEXT** — parse the member's bytes in place (like web). Near-free clones: VRML/X3D
  (`Inline`/`Anchor`/`EXTERNPROTO`/texture url), browser-extension + `modern_web` manifests
  (`manifest.json`/`install.rdf`/`Info.plist`) + CSS `@import`/`url()`, Authorware `.aam` seg map,
  Java `.jnlp` + HTML `<applet archive/codebase>`. All are "declared relative in-bundle path
  references in text" — the same shape, a new pattern/key table.
- **Deep-reader FINDINGS** — the `analysis/` decompile tree is excluded from the member byte scan, so
  authoring/binary tracks contribute via the `file-reference` fold (post-deep-read re-graph): Director
  external-cast + `go to movie`, Flash `loadMovie`/media, Java Class-Path/jdeps, native/Ghidra string
  refs, .NET AssemblyRef.

## Vocabulary — nearly frozen

No new node roles or edge relations for the JVM/3D/extension/binary tracks — `INCLUDES / LINKS /
READS / IMPORTS / CONNECTS / CONTAINS / ENTRY_OF` cover them; the **edge carries the semantics, roles
stay coarse.** Only additions:

- **`EdgeRelation.NAVIGATES`** (one new) — control transfer between scenes/movies/cards/stacks
  (`go to movie/card/stack`, `loadMovie`, `gotoAndPlay`). Reachability walks all forward edges, so it
  participates in orphan/closure for free. Generalizes what `LINKS` does for `<a href>`.
- **`NodeRole.SCENE`** (optional) — the authoring analogue of `PAGE`; else `ASSET` still carries
  reachability. Broaden `PAGE`'s docstring to "HTML **or scene** document" so VRML scene roots reuse it.
- Wire `INCLUDES/LINKS/NAVIGATES` into the cartographer's `map_flow` `_REL_BY_NAME`
  (`ai/graph_refine.py`) — today it accepts only the original five — so the analyst can *overlay*
  (refine) authoring/scene navigation it traces in decompiled `.ls`/`.as`, not re-derive it.

## Scope discipline — file granularity only

The RunGraph node id is a real workspace file path (grounding + the orphan definition depend on it).
**Sub-file objects — cast members, cards, frames, AS3/Java classes, function call graphs — stay in
`node.detail` + the LLM/BehaviorMap overlay, never as graph nodes.** File-level import+reads+navigates
fully answers the conservation question ("what does it need to run"); a function/card/frame **call
graph is overkill** for a runbook and explodes node count. Reserve decompilation for targeted
reference harvest + the analyst to read on demand.

## The opaque unknown (`_fallback`) — deepen the zoo-tail skeleton

When no module fires, today's skeleton is basename cross-ref + string endpoints + containment +
reachability — a provenance graph, not a flow graph. Deterministic, doctrine-fair deepeners:
path-qualified string refs (tier-2, stronger than the basename scan), magic-typed member roles (sniff
the 64 KB head, not extension-only), nested-archive `contains`, and co-location/directory weak edges
(tier-3) when references don't resolve. Then steer the LLM: a **sparsity branch** in `graph_refine`'s
`_leads` that injects the **orphan set** ("hypothesize what pulls each in, verify via read_slice
before map_flow"), the co-location clusters, and the recorded `missing_local_refs`. The grounding jail
keeps it honest — widening the prompted candidate set can only surface real members, never fabricate.

## Ranked plan (corpus is web-heavy; also Director/Flash/Java/native)

1. **`file-reference` → typed-edge consumer + `.NET managed-pe` into `_BINARY_FORMATS`** (+ a BCL/GAC
   system-prefix set so the base class library isn't reported as dead deps). One generic fix, ~zero
   new extraction, lights up six readers × four tracks and the whole .NET dependency graph at once.
   **Lead item — highest structure-per-line.**
2. **Refactor `_add_page_ref_edges` → the shared `resolve_and_link` engine** (`cartography.py`); web
   becomes its first client. Unblocks every text-based track.
3. **VRML/X3D scene graph** — purest text clone (`Inline`→INCLUDES, `Anchor`→LINKS/CONNECTS,
   `EXTERNPROTO`/texture→INCLUDES); zero deps, no side-car; add MFString-list + `.wrz` gunzip +
   header-authoritative dispatch. First non-HTML client.
4. **Browser-extension + `modern_web` manifests + CSS** — `static/tools/firefox_ext.py` already parses
   the refs; resolve+link them (`content_scripts`/`background`/`web_accessible_resources`→INCLUDES,
   `host_permissions`→CONNECTS). Near-free. Safari = the same resolver behind a new xar+plist tool.
5. **Director `go to`/external-cast + Flash `loadMovie`/media** — via the item-1 findings-fold, typed
   READS (cast/asset) / NAVIGATES (movie boot chain). Director external casts = definitive "won't run"
   if missing.
6. **`NAVIGATES` edge + `map_flow` relation wiring.**
7. **Fallback deepening** (path-strings, magic roles, nested contains, co-location, orphan→LLM).
8. **Later / deferred:** Java class-level call graph (LLM overlay only), QuickTime QTVR/sprite node
   graph (new atom parser), Authorware `.aam` text parser, DOS extender/DPMI mini-reader.

## Regression case

A Flash-fronted net.art test work (internal): its entry resolves to the front `.swf`; with no Flash
cartography the SWF is an island and static reachability collapses (93/110 nodes orphan) — the
concrete proof that reachability is only as good as the entry-track's extractor. It becomes the
Flash-extractor regression fixture: once item 5 lands, the `getURL`/`loadMovie` edges connect the SWF
to its HTML/asset pages and the orphan count drops to the genuinely-unreferenced tail.

## Common shape across all tracks

Every runtime is a **scene-graph runtime**: a root (page/movie/stack/scene/binary) that **composes**
sub-resources and **navigates**/**imports**/**reads** other files, reaching now-dead endpoints. The
deterministic job is identical — extract the **file-granular typed reference graph** and fold it into
the member-node RunGraph so orphans, missing-refs and the launch closure fall out for free — sourced
from in-bundle text where the structure is plaintext (web, VRML, manifests, `.aam`) and from
deep-reader findings where it is decompiled (`analysis/` is excluded from the byte scan). Everything
sub-file and every question of *meaning* stays with the LLM cartographer. One engine, two ref sources,
one new edge.
