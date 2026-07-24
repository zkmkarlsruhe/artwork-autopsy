# Classifier + Fingerprinting Layer — Design

**For:** `artwork-autopsy` (born-digital-art analysis service) · `/x/coding/01-zkm/vmctl/artwork-autopsy`
**Status:** design / research · **Date:** 2026-06-24
**Scope:** redesign the file-type **classification** + **fingerprinting** layer (DESIGN §4 tool set,
STRUCTURAL_LOOP, `domain/graph.py`). READ-ONLY pass over the repo; this is a plan, not an edit.

> **What's wrong today (the problem to fix).** The current format-ID is two flat, content-agnostic
> tools — `magika` (ML) and `siegfried` (PRONOM) — each run over *every* member and each emitting a
> finding regardless of the other. magika is fast but coarse on legacy-art formats; PRONOM
> misses/under-distinguishes Director-era multimedia; nothing fingerprints **known** artwork/tool
> binaries by hash; and magika's `content-type` findings (kind=`content-type`, `Layer.GUEST`) ride
> into the guest layer and *route the dependency-graph build* (`_member_is_text`,
> `is_text`) — a content-ID signal leaking into the dependency/runtime story (§4 below).

---

## 0. TL;DR

1. **Layered classifier, not two flat tools.** Run a **fast ML pre-filter (magika)** → an
   **archival, version-aware identifier (Siegfried/PRONOM + extra identifiers)** → **custom
   legacy-art signatures** for the formats PRONOM lacks → **binary build-provenance (Detect-It-Easy
   / Rich-header / imphash)** for executables → **container introspection (Tika `/rmeta`)** for
   nested members. A single **reconciler** merges these into ONE `format` finding per member with an
   explicit `authority` ladder and a `conflicts[]` list (the FITS lesson: surface conflicts, don't
   silently resolve — https://github.com/harvard-lts/fits).
2. **Fill the legacy-art gap with custom signatures.** PRONOM covers SWF, VRML, HyperCard (since
   Oct 2021), and *partially* Director/Shockwave; it **misses Authorware entirely** and
   **under-distinguishes** `.dxr`/cast files. Ship a small curated **magic-byte signature pack**
   (`RIFX`/`XFIR`+`MV93`, DCR `FGDM`/`MDGF`, `STAK`@0x04, `FWS`/`CWS`/`ZWS`, `#VRML`, Authorware) as
   a deterministic tool that fires *before* magika's coarse fallback.
3. **Add a fingerprint layer (ScummVM model).** Exact `{filename, partial-MD5/SHA-256, filesize} →
   known title/engine/tool` detection tables for **known artworks** AND **known runtime/tool
   binaries** (QuickTime, Flash projector, JRE, Director player) — plus **fuzzy hashing (TLSH)** for
   "looks like QuickTime 7.x but not a catalogued build." This is the same engine for BOTH consumers:
   intake-analysis (identify the work) and fleet tools-box **enrichment** (identify the runtime).
4. **Fix the magika-leak.** Decide TEXT/BINARY routing and dependency-graph membership from
   **format class** (the reconciled `format` finding's normalized class), never from a raw
   `content-type` ML guess; and quarantine `content-type` findings to a `STRUCTURE` layer (or keep
   them GUEST but tagged `routing_only`) so they never seed `dependency_graph` / `runtime`.

---

## 1. The layered classifier — which tool for which job

### 1.1 The layers (precedence low→high authority)

The classifier is a **pipeline of deterministic layers**, each cheaper-and-coarser before
finer-and-slower, mirroring the FrugalGPT/cascade economics already in DESIGN §3.1. Each layer emits
a *typed opinion*; the **reconciler** (§1.3) picks a winner and records the rest as conflicts.

| # | Layer | Tool | Job | Why it's at this rung |
|---|---|---|---|---|
| L0 | **Magic pre-sniff** | `binary_parse._classify` + a small magic table | cheapest gate: PE/ELF/Mach-O? RIFX/SWF/STAK? text? | already exists; sub-millisecond; decides *which* deeper layers to even run |
| L1 | **ML pre-filter** | **magika** | fast coarse content class over every member; `is_text`, `group`, broad label | 1 ms/file, 200+ labels, great on scripts/macros; but coarse on legacy + not version-aware ([a],[b]) |
| L2 | **Archival ID** | **Siegfried** (`sf`, PRONOM + freedesktop MIME + LOC-FDD + Wikidata) | version-aware PUID, extension-mismatch, match basis | the preservation canon; archivist-grade, version-specific; the authority when it has a PUID ([c],[d]) |
| L3 | **Legacy-art sigs** | **NEW `legacy_sigs` tool** (custom magic) | the formats PRONOM lacks/under-distinguishes (Director `.dxr`/cast, Authorware) | fills the §2 gaps deterministically, *before* magika's coarse fallback wins by default |
| L4 | **Binary provenance** | **NEW `binary_id`** wrapping **Detect-It-Easy** (`diec -j`) + Rich-header/imphash | compiler/linker/packer/era + build fingerprint for PE/ELF/Mach-O | DIE surfaces toolchain/packer/era PRONOM+magika can't ([e]); imphash/Rich cluster builds ([f],[g]) |
| L5 | **Container introspect** | **Tika** `/rmeta` (already planned, DESIGN §4) | recursive ID of *nested* members + true type inside OLE2/ZIP | one tool that walks the tree; resolves container→true-type ([h]) |
| L6 | **Fingerprint** | **NEW `fingerprint` tool** (exact hash table + TLSH) | KNOWN artwork/tool identity, not just format-class | ScummVM/NSRL model — identity beats format when a build is catalogued (§3) |

`detect_runtime` (already present) stays as the **format→runtime mapping** consumer downstream of
L1–L3 (it reads the reconciled class, not raw magika). It is policy, not identification.

### 1.2 Precedence — the authority ladder

When several layers describe the *same member*, authority is (highest wins):

```
FINGERPRINT (exact hash → known build)        # "this IS QuickTime 7.7.9 build N" — identity
  > LEGACY_SIG (custom magic byte-match)       # Director/Authorware that PRONOM lacks
  > PRONOM byte-match (Siegfried basis=byte)   # archival, version-aware, byte-anchored
  > LEGACY_SIG (extension-only)                # weak: ext alone
  > PRONOM extension-match (basis=extension)   # ext-only PUID
  > MAGIKA (ML class)                           # coarse ML — the fallback / second opinion
  > MAGIC pre-sniff (libmagic-class)            # weakest
```

Rationale, grounded in the canon:
- **Byte-anchored beats extension-anchored** — Siegfried/DROID rank exactly this way (binary &
  container signatures > extension; extension-mismatch is a first-class warning) ([c],[d]). The
  reconciler reads `basis`/`warning` from `sf -json` (already parsed in `siegfried.py`) to know
  whether PRONOM matched on bytes or just the extension.
- **A custom byte signature outranks magika's ML guess** for the legacy formats magika is coarse on
  — this is the whole point of §2. magika never *overrides* a deterministic byte-match; it only wins
  where nothing deterministic fired (DESIGN §4: "ML second opinion where PRONOM is blind").
- **Exact fingerprint outranks everything** — if SHA-256 says "this is the catalogued Flash 11.9
  projector," that's identity, not inference (§3).

### 1.3 Conflict reconciliation (the FITS pattern, made explicit)

Today each tool emits an independent finding; nothing reconciles them. Add a **pure-domain
reconciler** (new `domain/classify.py`, sibling to `domain/graph.py`) that runs after the static
round and collapses all per-member identification findings into ONE canonical record:

```jsonc
// reconciled per member (feeds structure.formats + routes the graph)
{
  "path": "PLAY.exe",
  "format": "Macromedia Director projector (Windows)",
  "format_class": "executable",          // NORMALIZED class: executable|director|flash|image|audio|
                                          //   video|text|archive|font|vrml|hypercard|data|unknown
  "version": "8.5",                       // from PRONOM/DIE/fingerprint when available
  "puid": "x-fmt/341",                    // PRONOM if matched
  "authority": "legacy_sig|pronom_byte|pronom_ext|magika|fingerprint",
  "is_text": false,                       // DERIVED from format_class, NOT raw magika (see §4)
  "identity": null,                       // set when fingerprint matched: {title|tool, build, sha256}
  "conflicts": [                          // every losing opinion kept (FITS: surface, don't bury)
    {"tool":"magika","label":"pebin","score":0.62},
    {"tool":"siegfried","puid":"UNKNOWN"}
  ],
  "evidence": "RIFX...MV93 (legacy_sig); PE subsystem GUI (binary_id)",
  "source_tools": ["legacy_sigs","siegfried 1.11","magika 8.x"]
}
```

Reconciler rules:
1. Group all identification findings (`content-type`, `format`, the new `legacy-format`,
   `binary-id`, `fingerprint`) by `target_path`.
2. Pick the winner by the §1.2 ladder; set `format_class` from a **single canonical mapping table**
   (PUID→class, magika-label→class, legacy-sig→class). `format_class` is the ONLY thing downstream
   (graph build, routing, runbook) is allowed to read.
3. Keep all non-winning opinions in `conflicts[]`. A genuine disagreement (e.g. PRONOM says
   `x-fmt/263` but DIE says UPX-packed PE) becomes a **runbook flag**, not a silent pick — exactly
   the FITS "surface conflicts" design the DESIGN doc already cites
   (https://github.com/harvard-lts/fits).
4. Emit one `format` finding per member carrying the reconciled record in `detail`. Drop nothing —
   the raw per-tool findings still exist in `kb.findings` for provenance (DESIGN §6.1).

This keeps the charter's plugin model (each layer is still a self-registering `@register_tool`
callable) but adds the **one missing piece**: a deterministic merge step. It belongs in
`domain/` (framework-free, pure) right next to `graph.py`, run by the pipeline after static-1.

---

## 2. Legacy-art coverage gaps + how to fill them

### 2.1 What PRONOM covers vs misses (verified 2025/2026)

| Format | PRONOM status | PUIDs | Magic bytes |
|---|---|---|---|
| **Flash / SWF** | covered, version-aware | fmt/106 (v3) … fmt/775 (Flash 29) ([i],[j]) | `FWS`/`CWS`/`ZWS` at offset 0 ([k]) |
| **VRML** | covered, version-aware | fmt/93 (1.0), fmt/94 (97/2.0) ([l]) | `#VRML V2.0 utf8` header ([m]) |
| **HyperCard** | covered **since Oct 2021** | fmt/1490 ([n]) | `STAK` at offset 0x04 ([o]) |
| **Director / Shockwave** | **PARTIAL** | fmt/486 (DCR), fmt/317 (Mac), x-fmt/341 (PC) ([p],[q]) | `RIFX`/`XFIR` + `MV93`; DCR `RIFX…FGDM` / `XFIR…MDGF` ([r],[s]) |
| **Director `.dxr` (protected) + cast `.cst/.cxt/.cct`** | **under-distinguished** (no clean per-variant PUID) | — | RIFX/XFIR container, codec FourCC differs |
| **Authorware `.a7r/.a7p/.aam`** | **MISSING** (no PUID, no signature) ([t]) | — | proprietary; ext-only today |

So the real gaps for ZKM's test-corpus era are: **Director protected/cast variants** and
**Authorware entirely**. Everything else PRONOM already version-IDs — Siegfried (L2) handles it.

### 2.2 The fix — a `legacy_sigs` deterministic tool

Add `static/tools/legacy_sigs.py` (a normal `@register_tool` plugin, `phases=(1,3)`,
`handles_ext` = the legacy extensions). It carries a **data-driven signature table** (extend it like
TrIDScan grows TrID's DB ([u]) — a flat list a conservator can append to without touching code):

```python
# (offset, magic, optional FourCC at +8, format, format_class, version_hint, engine)
LEGACY_SIGS = [
  (0, b"RIFX", b"MV93", "Macromedia Director movie (big-endian/PC)", "director", None, "DirPlayer"),
  (0, b"XFIR", b"39VM", "Macromedia Director movie (little-endian/Mac)", "director", None, "DirPlayer"),
  (0, b"RIFX", b"FGDM", "Shockwave DCR (compressed, PC)", "director", None, "Shockwave plugin"),
  (0, b"XFIR", b"MDGF", "Shockwave DCR (compressed, Mac)", "director", None, "Shockwave plugin"),
  (0, b"RIFX", b"FGDC", "Director protected cast (.cxt, PC)", "director", None, "DirPlayer"),
  (0, b"FWS",  None,    "Adobe/Macromedia Flash (uncompressed SWF)", "flash", None, "Ruffle"),
  (0, b"CWS",  None,    "Adobe/Macromedia Flash (zlib SWF)", "flash", None, "Ruffle"),
  (0, b"ZWS",  None,    "Adobe/Macromedia Flash (LZMA SWF)", "flash", None, "Ruffle"),
  (4, b"STAK", None,    "HyperCard stack", "hypercard", None, "HyperCard/Stacksmith"),
  (0, b"#VRML",None,    "VRML world", "vrml", None, "FreeWRL/view3dscene"),
  # Authorware — PRONOM-missing; ext-anchored + weak interior heuristics
  # (.a7r/.a7p are proprietary; emit format_class=authorware, low confidence, ext basis)
]
```

Design notes:
- **It fires before magika's coarse fallback can win** (the §1.2 ladder puts a byte-match above ML).
  Director files that magika labels `data`/`unknown` now get a real class + engine suggestion.
- **It distinguishes the variants PRONOM blurs** via the codec FourCC at offset +8 (`MV93` movie vs
  `FGDM` Shockwave-compressed vs `FGDC` protected cast) — the thing PRONOM's single
  `application/x-director` PUID can't express ([r]).
- **Authorware** gets at least an ext-anchored `authorware` class (low confidence, `basis=extension`)
  so it stops being `unknown`; the runbook can then flag "needs Authorware runtime / RunA7R" via the
  existing `detect_runtime` table (which already lists `.a7r/.a7p/.aam`).
- **Feed these upstream too.** Where ZKM has clean samples, a conservator can later *submit* the
  Director cast / Authorware signatures to **PRONOM Research Week** and add a freedesktop MIME-info
  entry, so the gap closes in the canon — but the local `legacy_sigs` pack is the immediate fix and
  needs no upstream dependency.
- **Optional second opinion: TrID** (~21k trained sigs, content-only, ignores extension —
  http://mark0.net/soft-trid-e.html ([u])). Useful as an *advisory* L1.5 layer for the
  wrong/missing-extension long tail, but it's closed-source freeware (engine) and probabilistic;
  keep it OFF by default and only as an opt-in advisory finding (never an authority). The TrIDScan
  scanner is AGPLv3, so ZKM *could* self-grow a definition set from its corpus if desired.

### 2.3 Director/Mac resource-fork + disk-image carriers

DESIGN §3A already flags the **fork-aware / disk-image-first** strategy. PRONOM is blind to
resource-fork-only HyperCard/Director-Mac carriers. `legacy_sigs` should check **both** the data
fork and (when the unpack tool preserved it) the resource fork's type/creator (`STAK`/`MV93`), and
record the member in `structure.fork_carriers[]` (the field already exists in `model.py`).

---

## 3. Fingerprint strategy — known-artwork + known-tool identity

Format-ID answers *"what kind of file is this?"*. Fingerprinting answers *"is this a specific known
work / a specific known runtime build?"* — identity, which **outranks format** in the §1.2 ladder.
Two complementary mechanisms, exactly the canon's split:

### 3.1 Exact-hash detection tables (the ScummVM / NSRL model)

ScummVM's **AdvancedDetector** matches a game by a table of `{filename, md5, filesize}` tuples →
`gameId` + variant + language + platform; the MD5 is over **only the first 5000 bytes** (member
`_md5Bytes`, default 5000) for speed and robustness to appended data, with a tail-MD5 flag for the
inverse case; unknown filesets produce a structured *"unknown variant, please report"* with the
computed hash so the catalog grows ([v],[w],[x]). NSRL's RDS is the same idea at scale:
`{SHA-1, MD5, CRC32, filename, size}` per known file, used to *recognize* known application files
([y],[z]).

**Adopt this directly.** Add `static/tools/fingerprint.py` + two on-disk tables (TOML/JSON,
conservator-editable, versioned in-repo) using the **Logiqx-XML-compatible** shape so they
interchange with existing preservation tooling ([aa],[ab]):

```jsonc
// artworks.toml — KNOWN ARTWORK identity (intake consumer)
[[artwork]]
title = "native-GL-exe"            # ZKM collection id
files = [
  { name="rec208.exe", sha256="…", size=2451968, head_md5="…" },   # head_md5 = first 5000 bytes (ScummVM-style)
  { name="params208.txt", sha256="…", size=412 },
]

// tools.toml — KNOWN RUNTIME/TOOL identity (fleet-enrichment consumer)
[[tool]]
tool_id = "quicktime-7.7.9"
sha256 = "…"; imphash = "…"; size = 19112448
category = "runtime"; handles_mime = ["video/quicktime"]; handles_ext = [".mov",".qt"]
os_compat = ["windows-xp","windows-7"]
```

Matching logic (cheap → identity):
1. **SHA-256 whole-file** (already computable; `sf -hash sha256` or a one-line hash). Exact hit →
   `identity` set, `authority=fingerprint`, confidence HIGH. This is what recognizes a catalogued
   QuickTime/Flash/JRE build or a known artwork member.
2. **Head-MD5 (first 5000 bytes) + filesize** fallback when whole-file differs but the head matches —
   catches an artwork member with appended installer padding (the ScummVM rationale ([v])). Emit
   "known variant (appended data)".
3. **No match → structured unknown report.** Emit a `fingerprint-miss` finding carrying
   `{filename, sha256, head_md5, size}` so a human can promote it into the table — exactly ScummVM's
   "unknown variant, please report" growth loop ([x]). This is the catalog-growth seam.

### 3.2 Fuzzy hashing for variants (TLSH primary, ssdeep optional)

For *"looks like QuickTime 7.x but not a catalogued build"* — recompiled/patched/variant binaries —
exact hash fails by design. Add **TLSH** ([ac],[ad]):
- Store a TLSH digest alongside each `tools.toml` / `artworks.toml` entry.
- On a fingerprint miss, compute the member's TLSH and find nearest catalog entries by **distance**:
  `<30` → high-confidence variant (FP ≈0.0018%), `30–100` → probable variant (flag for review),
  `>100` → unrelated ([ad]).
- **Why TLSH over ssdeep:** ssdeep (CTPH) only compares signatures of the *same/adjacent block size*,
  so files of different sizes score 0 and it "quickly loses granularity"; TLSH has no block-size
  restriction, a fixed 35-byte digest, a 50-byte minimum input, absolute distance thresholds, and
  scales to O(n log n) clustering — strictly better for "is this a build-variant of a known tool"
  ([ae],[ac],[ad]). Keep **ssdeep** available as an optional advisory only (NSRL also publishes
  ssdeep sets, so it interoperates ([z])).

### 3.3 Binary build-provenance hashes (PE/ELF clustering)

For executables specifically, three sub-fingerprints let the catalog match a build *even when the
whole-file hash differs* (different patch level, same toolchain):
- **imphash** — MD5 of the ordered, lowercased `dll.function` import list; "same imphash ⇒ same IAT
  ⇒ compiled from the same source in the same manner." Already trivially derivable —
  `pefile.get_imphash()`, and `binary_parse.py` already parses the PE import table ([f]).
- **Rich-header hash** — MD5 of the cleartext VC++ Rich header (`@comp.id` toolchain/build markers);
  fingerprints the exact build toolchain/era ([g]). Pairs with imphash to corroborate.
- **telfhash** (ELF imphash, TLSH-based) for ELF/Mach-O members ([af]).

These feed both the §3.1 catalog (store imphash/Rich-hash per tool) and DIE's compiler/packer output
(L4) — together they're the "era/toolchain" fingerprint that PRONOM and magika cannot produce.

### 3.4 How it plugs into BOTH consumers (one engine, DESIGN §1.1)

```
                       ┌──────────── reconciled classification (§1.3) ──────────────┐
 member ─► magic ─► magika ─► siegfried ─► legacy_sigs ─► binary_id ─► fingerprint ─►│
                       └────────────────────────────────────────────────────────────┘
                                            │                              │
            INTAKE consumer  ◄──────────────┘            FLEET ENRICHMENT  ┘ consumer
   identity? → KB structure.formats[].identity        identity? → EnrichmentProposal.proposed
   (the work / a member is a KNOWN catalogued thing)   (this binary IS quicktime-7.7.9 → fill
   miss → fingerprint-miss finding → grow artworks.toml  category/handles_mime/handles_ext/os_compat
                                                          at HIGH confidence; miss → grow tools.toml)
```

- **Intake path (`domain/pipeline.py`):** `fingerprint` runs in static-1 like any tool; the
  reconciler promotes an `identity` hit into `structure.formats` and the verdict ("a known
  catalogued work: *native-GL-exe*"). Misses become the catalog-growth report.
- **Fleet enrichment path (`domain/enrich.py`):** this is the **highest-value** use. `enrich()`
  already folds Finding `detail` keys into the flat catalog map (`_fold_findings_into_proposal`,
  `_CATALOG_FIELDS` = category/tool_class/handles_mime/handles_ext/…). A `fingerprint` finding whose
  `detail` carries those keys at **HIGH confidence** (exact SHA-256 match) will, by the existing
  "deterministic outranks the model" rule (`_rank`), **beat the LLM's proposal** — so a catalogued
  runtime is enriched *deterministically by hash*, the model only fills the genuinely-unknown long
  tail. This needs **zero change** to `enrich.py`; the new tool just emits findings carrying the
  catalog keys. That is the cleanest possible wiring of fingerprint-by-hash into the
  stub→draft→reviewed→published flow.

---

## 4. Fixing the magika-content-type-leak into `dependency_graph`

### 4.1 The actual mechanism (verified in code)

`magika.py` emits `Finding(kind="content-type", layer=Layer.GUEST, detail={... "is_text": ...})`.
That GUEST-layer content-type finding then drives **graph/routing decisions it has no business
driving**:

1. **Routing leak** — `pipeline.py:_member_is_text()` (`f.kind == "content-type"` →
   `detail["is_text"]`) routes the type-routed quick pass and the text deep-read **off magika's raw
   ML guess**. magika is coarse on legacy formats (216 labels, synthetic training data for scarce
   types, no version awareness — ([a],[b])): a Director `.dxr` or an Authorware `.a7r` mis-labeled
   `txt`/`unknown` gets mis-routed.
2. **Layer leak** — content-type is an *identification* fact, but it's stamped `Layer.GUEST` (the
   "what runtime / how it launches" layer per DESIGN §1B). It sits in the guest layer next to the
   real dependency/runtime findings. While `graph.py:build_run_graph` only consumes `kind ==
   "dependency"` and `kind == "tree"` for edges (so content-type doesn't *directly* add an edge
   today), it pollutes the guest-layer finding set, and any future guest-layer consumer that
   iterates GUEST findings (or any LLM round reading the guest layer) sees an ML content guess
   presented as a guest-layer fact. The leak is **architectural**: a content-class signal is
   wearing the guest layer's authority and steering guest/graph behavior.

### 4.2 The fix (three small, surgical changes)

1. **Route off `format_class`, not raw magika.** Change `_member_is_text` (and the
   `type-routed quick pass`) to read the **reconciled** record's `format_class`/`is_text` (§1.3) —
   which is derived from the *winning* identifier (PRONOM byte-match / legacy_sig > magika), with
   magika only the fallback. A Director movie is then `format_class=director` (binary, route to
   binary deep-read), never "text because magika guessed `txt`." This removes the *behavioral* leak:
   the dependency-graph/quick-pass routing is now driven by archival identity, not an ML content
   guess.
2. **Re-layer content-type to STRUCTURE/identification, not GUEST.** Give content-type findings a
   non-guest home so they can't masquerade as guest-layer facts. Options, in preference order:
   - **(a) `Layer.STRUCTURE`** — add a structure/identification layer (cleanest; content-type, format,
     legacy-format, fingerprint all live there; the guest layer holds only runtime/deps/entry-point).
     This matches DESIGN §6.1 where `structure.formats` is already separate from `layers.guest`.
   - **(b) keep `Layer.GUEST` but tag** `detail["role"] = "identification"` and make the reconciler
     the *only* reader — a smaller change if adding a Layer enum value is undesirable.
3. **Subordinate magika in the reconciler.** magika never becomes the authority when a deterministic
   identifier (PRONOM byte-match, legacy_sig, fingerprint) fired (§1.2). Its value is exactly what
   DESIGN §4 intended — a *second opinion that surfaces a conflict*, recorded in `conflicts[]`, not a
   silent driver of class/routing. Its `is_text`/`group` stay available as *advisory* fields on the
   reconciled record, never as the routing authority.

Net effect: magika stays the **fast pre-filter** it's good at (cheap triage over every member,
strong on scripts/macros), but it can no longer (a) decide text-vs-binary routing for legacy formats
it mis-IDs, nor (b) sit in the guest layer dressed as a runtime/dependency fact. The dependency graph
and runtime story are built only from **binary_parse dependency findings** + **reconciled
format_class** + **detect_runtime** — never from a raw content-type ML guess.

---

## 5. Concrete build order (recommendation)

1. **Reconciler + `format_class` canonical table** (`domain/classify.py`) — unlocks everything;
   immediately fixes the magika-leak routing (§4.2 #1) with no new tools.
2. **Re-layer content-type** (§4.2 #2) — one-line layer change + reconciler as sole reader.
3. **`legacy_sigs` tool** (§2.2) — the highest-value coverage gain for ZKM's Director/Authorware era.
4. **`fingerprint` tool + `tools.toml`** (§3) — start with the **fleet-enrichment** side (known
   runtimes, lower-risk, immediate payoff — DESIGN §8 "build enrichment first"); exact SHA-256 +
   imphash; TLSH variant-matching second.
5. **`binary_id` (DIE) + Rich/imphash** (§1.1 L4) — toolchain/packer/era provenance.
6. **`artworks.toml` + fingerprint-miss growth loop** (§3.1) — the ScummVM "unknown variant, report"
   catalog-growth seam, last (needs a corpus to seed).

Everything stays inside the existing charter: each layer is a self-registering `@register_tool`
plugin; the reconciler is pure `domain/` logic next to `graph.py`; no framework imports; degraded
paths preserved (a missing `sf`/`diec`/tlsh binary just drops that layer's opinion, as siegfried
already does).

---

## Sources

Format-ID canon:
- [a] Magika model/labels: https://github.com/google/magika/blob/main/assets/models/standard_v3_3/README.md · paper https://arxiv.org/html/2409.13768v1
- [b] Magika 1.0 (Rust, synthetic data for scarce types): https://opensource.googleblog.com/2025/11/announcing-magika-10-now-faster-smarter.html
- [c] Siegfried (identifiers, basis/warning, roy custom sigs): https://github.com/richardlehane/siegfried · https://github.com/richardlehane/siegfried/wiki/Identifying-file-formats · https://github.com/richardlehane/siegfried/wiki/Building-a-signature-file-with-ROY
- [d] DROID signature reliability (extension<binary<container, EXTENSION_MISMATCH): https://github.com/digital-preservation/droid/blob/master/Signature%20syntax.md · https://github.com/digital-preservation/droid/blob/main/README.md
- [e] Detect-It-Easy (compiler/linker/packer, `diec -j`, MIT): https://github.com/horsicq/Detect-It-Easy
- [f] imphash (Mandiant): https://cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing/
- [g] Rich header hash: https://www.ntcore.com/files/richsign.htm · https://forensicitguy.github.io/rich-header-hashes-with-pefile/
- [h] Tika recursive `/rmeta` + MIME detection: https://cwiki.apache.org/confluence/display/tika/RecursiveMetadata · https://tika.apache.org/3.0.0/detection.html
- libmagic strengths/failure modes: https://manpages.debian.org/unstable/libmagic1t64/magic.5.en.html · https://blog.trailofbits.com/2022/07/01/libmagic-the-blathering/
- [u] TrID + TrIDScan (AGPLv3 scanner): http://mark0.net/soft-trid-e.html · http://mark0.net/soft-tridscan-e.html
- FITS conflict-surfacing model: https://github.com/harvard-lts/fits

Legacy-art format coverage (PRONOM PUIDs + magic):
- [i] fmt/106 Flash v3: https://www.nationalarchives.gov.uk/pronom/fmt/106 · [j] fmt/775 Flash 29: https://www.nationalarchives.gov.uk/pronom/fmt/775
- [k] SWF FWS/CWS/ZWS: https://www.file-recovery.com/swf-signature-format.htm · https://open-flash.github.io/documentation/swf/swf/
- [l] VRML fmt/93, fmt/94: https://www.nationalarchives.gov.uk/pronom/fmt/93
- [m] VRML magic / format: http://fileformats.archiveteam.org/wiki/VRML · https://en.wikipedia.org/wiki/VRML
- [n] HyperCard fmt/1490: https://www.nationalarchives.gov.uk/PRONOM/fmt/1490 · [o] STAK@0x04: https://blogs.loc.gov/thesignal/2021/07/all-hyped-up-for-hypercard-further-adventures-with-an-apple-legacy-format/
- [p] Director DCR fmt/486: https://www.nationalarchives.gov.uk/pronom/fmt/486 · [q] Director Mac fmt/317: https://www.nationalarchives.gov.uk/pronom/fmt/317
- [r] Director file format (RIFX/XFIR, MV93, FGDM/MDGF): https://nosamu.medium.com/a-tour-of-the-adobe-director-file-format-e375d1e063c0 · [s] DCR signatures: https://medusa.library.illinois.edu/file_formats/215
- [t] Authorware (no PUID; .a7r/.a7p): https://fileinfo.com/extension/a7r · https://fileinfo.com/extension/a7p · https://en.wikipedia.org/wiki/Adobe_Authorware

Fingerprinting + fuzzy hashing:
- [v] ScummVM AdvancedDetector header (md5 of beginning, _md5Bytes=5000, TAILMD5): https://raw.githubusercontent.com/scummvm/scummvm/master/engines/advancedDetector.h
- [w] AdvancedDetector impl (computeStreamMD5, _md5Bytes default 5000): https://raw.githubusercontent.com/scummvm/scummvm/master/engines/advancedDetector.cpp
- [x] Unknown-variant report + example tuple: https://raw.githubusercontent.com/scummvm/scummvm/master/engines/sci/detection_tables.h · https://lists.scummvm.org/pipermail/scummvm-tracker/2023-June/041108.html
- ScummVM checksum integrity DB (preservation): https://blogs.scummvm.org/phoenixflame101/ · https://github.com/scummvm/scummvm-sites
- [y] NSRL intro + de-NISTing: https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/about-nsrl/nsrl-introduction
- [z] NSRL RDS fields + ssdeep/sdhash non-RDS sets: https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/about-nsrl/nsrl-frequently-0 · https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/non-rds-hash
- [aa] Logiqx XML DAT format: https://github.com/SabreTools/SabreTools/wiki/DatFile-Formats · [ab] Logiqx DTD: https://raw.githubusercontent.com/Logiqx/logiqx-www/master/Dats/datafile.dtd
- TOSEC / No-Intro / Redump: https://en.wikipedia.org/wiki/TOSEC · https://datomatic.no-intro.org/ · http://wiki.redump.org/index.php?title=Redump.org
- [ac] ssdeep (CTPH, block-size limit, score 0–100): https://ssdeep-project.github.io/ssdeep/index.html · https://dasec.h-da.de/wp-content/uploads/2012/06/icdf2c_ctph-final.pdf
- [ad] TLSH (distance thresholds, min 50 bytes, HAC-T clustering): https://github.com/trendmicro/tlsh · https://documents.trendmicro.com/assets/wp/wp-locality-sensitive-hash.pdf
- [ae] ssdeep vs TLSH/sdhash limitations: https://www.researchgate.net/publication/251702903_An_evaluation_of_forensic_similarity_hashes · https://arxiv.org/abs/1708.03346
- [af] telfhash (ELF imphash via TLSH): https://github.com/trendmicro/telfhash

### Verification caveats (re-check before freezing)
- PRONOM format counts, TrID DB size, magika label counts are **version snapshots** — re-verify live.
- **Authorware "no PUID"** is a negative search result — confirm at
  https://www.nationalarchives.gov.uk/pronom/puid/propuidsearch.aspx before stating definitively.
- Director DCR `FGDM`/`MDGF` + cast `FGDC` FourCCs came partly via mirrors (Medusa/nosamu) while
  archiveteam/LOC were intermittently unreachable — confirm against a known sample.
- ScummVM constant is `_md5Bytes` (default 5000), not the brief's hypothesized name; Rich-header
  original description is Daniel Pistelli/ntcore (not "Plohmann").
