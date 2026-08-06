---
title: "Authored-layer sidecar contract — expose the artist's hand where the format is parsed"
status: design (for review)
date: 2026-08-04
---

# Authored-layer sidecar contract

## 0. The problem

"The artist's hand" — the human, art-historical layer of a work (the author's own comments,
descriptions, member names, authorship/contact strings) — is currently harvested by
`domain/artist_hand.py`, in autopsy's generic core, by **scanning decompiled source text with
per-format assumptions**:

- `.ls` line comments led by `--`, C-family `//`, block `/* */`, HTML `<!--`;
- email / copyright regexes over the raw text.

Two things are wrong with that, both surfaced by a real Japanese-Director work (netarium):

1. **Format knowledge in the wrong layer (overfit).** netarium's Lingo carries *no* `--` comments;
   its authored layer is the artist's Japanese **`getBehaviorDescription` / `getBehaviorTooltip`
   return strings** and the **descriptive cast-member names**. Capturing those would mean teaching
   `artist_hand.py` the Director behavior-description convention — and then the next runtime's
   convention (Java `@author`/javadoc, Flash symbol names + `metadata` tag, .NET XML-doc), each a
   hardcode in the generic core. That is exactly the set-fitting the charter forbids
   ([[autopsy-generic-not-setfitting]]).

2. **Encoding corruption.** The decompiled `.ls` names *and* content are raw Shift-JIS. Reading them
   in the core with the wrong decode turned the artist's Japanese into `U+FFFD` mojibake, read back
   independently by ~5 subsystems. We patched this with an ingestion transcode + `decode_source`,
   but the decode still lives in the core, downstream of the tool that actually knows the encoding.

**The tool that decompiles the work already parses its format.** ProjectorRays walks the Director
cast; JADX/CFR build a Java AST; FFDec parses the SWF symbol table. The authored layer should be
extracted *there*, by the parser that already understands the format, and handed to autopsy as
**structured, UTF-8, format-agnostic data**. autopsy renders it; it does not re-parse.

## 1. Principle

> Format-specific extraction lives in the format-specific side-car. autopsy consumes a uniform
> authored-layer contract and renders it. No per-runtime convention in the generic core.

This mirrors how detection already works (the runtime catalog is data; the engine is generic) and
how the deep-read side-cars already own tool invocation (`_ARGV` per tool in `sidecar_server.py`,
everything else generic).

## 2. Current state (grounding)

- `docker/sidecar_server.py` — ONE stateless FastAPI app fronts every decompiler. Per-tool config is
  an `_ARGV` builder (`_director_argv`, `_flash_argv`, `_java_decompile`, `_dotnet_argv`,
  `_unity_argv`); the request→tempdir→run→**tar + `_meta.json`** flow is generic. `_meta.json`
  already carries a per-tool `extra` dict (e.g. java's `{"jdeps": …}`).
- `src/autopsy/reason/_sidecar_client.py` — `SidecarResult(outdir, version, log, meta)`; `meta` IS
  the full `_meta.json`. So a new structured field costs nothing on the transport.
- `src/autopsy/domain/artist_hand.py` — the generic harvest. `harvest_artist_hand(workspace, …)`
  walks BOTH the unpacked tree AND the decompiled `analysis/` output; `decode_source` was bolted on
  to survive Shift-JIS.
- `src/autopsy/report_html.py` — `_artist_hand_html` (the report section) + `_scripts_html` (the
  Cast & scripts section) already render `artist-note` findings + the inventory. They stay; only
  their *data source* changes.

## 3. The contract

Add one field to the side-car response (`_meta.json`, surfaced on `SidecarResult.meta`):

```jsonc
"authored": [
  {
    "kind": "name" | "description" | "comment" | "author" | "contact" | "on-screen-text",
    "text": "ネットからテキストを読みこむ",   // ALWAYS valid UTF-8 — the side-car decodes at source
    "member": "casts/内蔵/BehaviorScript 4",  // where it lives (already-UTF-8), for citation
    "lang": "ja"                              // BCP-47 if the tool knows it; else omitted
  }
]
```

Rules:

- **UTF-8 at source.** The side-car decodes the format's native encoding (Shift-JIS, MacRoman, …)
  because *it* knows what the format uses. `text`/`member` are always valid UTF-8. `decode_source`
  and the ingestion transcode move OUT of autopsy and INTO the side-car (or are dropped once every
  tool emits UTF-8).
- **Structured, not scraped.** `kind` is the semantic role; autopsy never regexes `text` to guess it.
- **Bounded.** Each side-car caps its list (mirror the existing `_INVENTORY_CAP`/`_MAX_NOTES`) and
  says so if it truncates (no silent caps — charter).
- **Optional.** A tool with no authored layer emits `[]`. autopsy degrades to the plain-source
  harvest (below).

## 4. Per-side-car responsibilities

| side-car | tool | authored layer it emits |
|---|---|---|
| director | ProjectorRays | cast/member **name**s; `getBehaviorDescription`/`getBehaviorTooltip` **description**s; on-screen **text**; author/copyright strings |
| java | JADX/CFR/Vineflower | javadoc **comment**s, `@author`/`@version` → **author**; retained class/method **name**s |
| flash | JPEXS FFDec | symbol **name**s, `metadata` tag → **author**, AS doc-**comment**s |
| dotnet | ilspycmd | XML-doc **comment**s, assembly `AssemblyCompany`/`Copyright` → **author** |
| unity | AssetRipper | scene/asset **name**s, script author metadata where present |

Each extraction is a small post-decompile pass in the side-car, next to that tool's `_ARGV` — the
one place that already has the parsed output. It is NOT shared code; a new runtime adds its pass in
its own side-car, zero edits to autopsy.

## 5. autopsy consumption (generic)

- The deep-read readers (`reason/director.py`, `reason/java.py`, …) already receive `SidecarResult`.
  Each folds `result.meta["authored"]` into `artist-note` findings **verbatim** (kind→note_kind,
  text, member as `target_path`) — a 3-line generic map, no per-format logic.
- `harvest_artist_hand` is **narrowed to ORIGINAL (never-decompiled) source only** — a plain PHP /
  Processing / JS net.art backend the side-cars never touch. The decompiled-`analysis/`-tree walk
  (and its `decode_source` hack) is DELETED; that layer now comes from the side-car authored field.
- `report_html._artist_hand_html` and `_scripts_html` render the same `artist-note` findings /
  inventory — no change; they just get richer, correct data.

Net: format conventions leave the core entirely; the core has ONE generic path (consume `authored`)
plus the ORIGINAL-source text harvest for sidecar-less works.

## 6. Migration (phased, behind the contract)

1. **Contract + Director slice.** Add the `authored` field to the OpenAPI model + `_meta.json`;
   implement the ProjectorRays pass (names + descriptions + on-screen text, UTF-8). Wire
   `director.py` to fold it in. Prove on netarium: the Japanese descriptions + names populate the
   artist's-hand + Cast & scripts sections, 0 mojibake, no in-core Director knowledge.
2. **Narrow the core harvest** to original source; delete the decompiled-tree walk + `decode_source`
   from `artist_hand.py` once Director proves the path.
3. **Fan out**: java, flash, dotnet, unity authored passes, one side-car at a time; each is
   independent (its own image, its own `_ARGV` neighbourhood).
4. **CI**: the OpenAPI drift gate (`test_sidecar_openapi.py`) already guards the contract; add a
   round-trip test that a fixture with a known authored string surfaces as an `artist-note`.

## 7. Risks / open questions

- **Where does encoding-recovery live during migration?** Until every side-car emits UTF-8, autopsy
  must still tolerate surrogate/legacy bytes from the non-migrated ones — keep `textutil` +
  `decode_source` until the last tool is migrated, then remove. (Do NOT delete them in phase 1.)
- **`getBehaviorDescription` is Lingo-runtime text, not a comment** — is it "the artist's hand" or a
  distinct "behavior documentation" layer? Proposal: `kind: "description"` keeps it separable in the
  report (a sub-section) without a new finding kind.
- **On-screen text** (a Director field's default text) blurs authored-vs-content. Emit it as
  `kind: "on-screen-text"` so the report can show or suppress it independently.
- **Citation-matching** must key on the already-UTF-8 `member` path (the ingestion transcode already
  makes on-disk names UTF-8), so a recovered note still resolves to a real file.
- **Does the sidecar need the original artifact's encoding hint?** ProjectorRays exposes the cast's
  codepage; if a tool cannot tell, fall back to the same `utf-8 → cp932 → euc-jp → mac_roman →
  latin-1` ladder `decode_source` uses — but inside the side-car, once.

## 8. Non-goals

- Not building a shared cross-side-car extraction library — each tool's pass is small and local;
  sharing would re-introduce the "generic code that knows N formats" this design removes.
- Not changing the report layout — the artist's-hand + Cast & scripts sections already exist and
  consume the finding/inventory shape.

---

## 9. Implementation plan — Phase 1 (contract + Director slice)

No OpenAPI-model change: `/decompile` streams a tar; `_meta.json` lives INSIDE the tar, so `authored`
is just extra keys there (already surfaced on `SidecarResult.meta`). The drift-gate stays green.

1. **`docker/sidecar_server.py`** — the sidecar (self-contained; no autopsy import):
   - `_decode_legacy(b: bytes) -> str`: `utf-8 → cp932 → euc-jp → mac_roman → latin-1` (the ladder,
     inside the sidecar, once — replaces autopsy's downstream `decode_source` for decompiled data).
   - `_director_authored(out: Path) -> list[dict]`: walk the ProjectorRays tree; per `.ls`:
     (a) member **name** from the `<ScriptType> N - <name>.ls` stem (Shift-JIS-decoded);
     (b) `getBehaviorDescription` / `getBehaviorTooltip` **description** = the handler's `return`
     string(s), Shift-JIS-decoded, boilerplate-trimmed. Bounded; UTF-8 out.
   - `_AUTHORED: dict[str, Callable[[Path], list[dict]]] = {"director": _director_authored}` — the
     per-runtime hook, generic dispatch (mirrors `_ARGV`). In `_run_decompile`, after `produced`:
     `if runtime in _AUTHORED: extra["authored"] = _AUTHORED[runtime](out)`.
   - Regenerate `docker/sidecar-openapi.json` (no change expected) via `scripts/dump_sidecar_openapi.py`.
2. **`src/autopsy/reason/director.py`** — after `decompile(...)`, fold `res.meta.get("authored") or []`
   into `artist-note` findings: `kind→note_kind`, `text`, `member→target_path`,
   `source_tool="director-deep-read (ProjectorRays)"`. A generic 3-line map — no Director-string logic
   left in autopsy.
3. **Tests** — `tests/test_sidecar_*`: `_director_authored` on a synthetic prays tree (a Shift-JIS
   name + a `getBehaviorDescription` return) yields UTF-8 `name`+`description` entries; a director
   deep-read test asserts the authored meta becomes `artist-note` findings.
4. **Deploy + prove** — CI rebuilds the director side-car image; bench auto-updates; rerun netarium:
   the Japanese descriptions + names populate the artist's-hand + Cast & scripts sections, 0 mojibake,
   zero Director convention in autopsy's core.

Phases 2 (narrow `harvest_artist_hand` to original source, delete the decompiled-tree walk) and 3
(java/flash/dotnet/unity passes) follow once Phase 1 proves the seam.

---

## 10. Revision — CODE-EMBEDDED authored text is a codesem query, NOT a side-car regex

Refinement after review (no-regex rule): the authored layer splits by SOURCE, and each half goes to
the layer that already parses it structurally — no regex anywhere:

- **Code-embedded authored text** (Lingo `getBehaviorDescription`/`getBehaviorTooltip`, javadoc,
  `@author`, AS/XML doc-comments) is lifted by the **query-first codesem engine** — a tree-sitter
  `.scm` query per language + a Python resolution step (case-fold + string lift), emitted as
  `artist-note` `CodeFact`s that flow through the existing facade to `artist-note` Findings. This is
  where the parsed AST already lives; a regex in the side-car OR the core is the wrong tool.
  *Phase-1 delivered:* `queries/lingo/authored.scm` + `lingo.authored` analyzer.
- **Format metadata** (member/cast/symbol NAMES, assembly metadata) comes from the decompiler's
  STRUCTURED output (`--dump-json` etc.) via the existing inventory — already surfaced (Cast &
  scripts section). No scraping.
- **Encoding** is normalised to UTF-8 ONCE at the director ingestion seam (`_normalize_decompiled_utf8`
  now transcodes NAMES *and* `.ls`/`.lasm` CONTENT), so codesem's tree-sitter parse sees valid UTF-8
  and the string literals survive. (Ideal end-state per §3: the side-car emits UTF-8 so autopsy drops
  even this — a later phase.)

So the side-car's role narrows to "emit clean, UTF-8, structured output"; the per-language authored
EXTRACTION lives in codesem (query-first), and autopsy's core stays free of format conventions.
