# behavior-linker-design.md — welding per-format behavior fragments into one cross-process chain

**Status:** design · **Date:** 2026-07-31 · **For:** `artwork-autopsy` `src/autopsy/domain/behavior.py` (a new linker pass) + `src/autopsy/domain/ref_resolver.py` (new, being built on `feat/behavior-resolver`)
**Reads:** `behavior-map.py` (the graph the linker mutates) · `cartography.py` (the narrower in-bundle resolver we generalize)
**Companion:** `cartography-all-tracks.md` (the STRUCTURAL run-graph resolver), `runtime-modules-design.md` (the per-format modules that emit the fragments)

Each format module reads its own runtime well: `web_behavior` lifts a Flash/JS `fetch(url)`, the PHP code-semantics pass lifts an `exec-sink`, and each emits a correct `behavior` fragment. But every module stops at its own process edge. The behavior map that results is a heap of disconnected islands — the Flash node, the PHP node, the bash node, the endpoint node — with the string that names the next hop buried inside `detail`, unresolved. This doc specifies the pass that welds those islands into one connected cross-language / cross-process chain.

---

## 0. The problem — four fragments, no weld

The motivating case is a born-digital work whose control crosses four runtimes, each naming the next by an unresolved string:

```
  Flash (.swf)         PHP (btn_air.php)        bash (getAir.sh)         net
  getURL(              shell_exec(              curl                     idd.example.jp
   "btn_air.php")  -->  "sh getAir.sh")     -->  "http://idd..."     -->  (dead host)
```

Each hop is read by a DIFFERENT module, and each names its successor as a plain string it cannot resolve — the SWF knows only the literal `"btn_air.php"`, the PHP knows only the literal `"getAir.sh"`, the bash knows only the literal URL. Today those strings land in the behavior map as follows (all in `behavior.py::_lift_code_semantics`, behavior.py:85-135):

1. **Flash `getURL`** → a `behavior` / `fetch-mechanism` fragment. If a `host` is present it becomes a `NETWORK_ENDPOINT` (behavior.py:113-119); an in-bundle target like `btn_air.php` is NOT resolved to the PHP component.
2. **PHP `exec-sink`** → `behavior:exec:{tgt}` node, with the shelled-out script kept ONLY as `detail["argv_script"]` (behavior.py:120-129). No node, no edge. The string is stranded.
3. **bash `curl`** → an endpoint node keyed on `host` — terminal, never joined to anything upstream.
4. The four nodes share no edge. The conservator's question — "when the button is pressed, what actually happens, end to end, and where does it die?" — has no path in the graph to answer it.

The weld we want: one connected sub-chain `component:…/front.swf --INVOKES--> behavior:exec --INVOKES--> component:…/getAir.sh --TALKS_TO--> endpoint:idd.example.jp`, each edge carrying provenance and a confidence that says whether we KNOW the hop (rvmc saw it) or merely HYPOTHESIZE it (a static name match).

**Code reality, verified:** the `exec-sink` CodeFact already carries the script as a first-class `references=(argv_script,)` tuple (analyzers.py:211,229), but the facade promotes `references` to a resolvable `file-reference` finding ONLY for `control-flow` facts (facade.py:70-86); `exec-sink` references are dropped there and survive solely as `detail["argv_script"]` in the behavior lift. So the successor string is stranded TWICE — once at the facade, once at the lift. The linker fixes this at the behavior-map layer without disturbing either upstream pass.

---

## 1. Design principles

1. **Blackboard, not message-passing.** Modules never call each other and never learn each other's IDs. Each writes its fragment to the shared `BehaviorMap` (the blackboard, behavior_map.py:213) and forgets it. The linker is a LATE deterministic pass that reads the whole board and adds the cross-fragment edges. This is the existing discipline (`build_behavior_map` is already the union of all modules for free, behavior.py:64-82) extended by one pass; no module gains a dependency on another.
2. **Deterministic owns the join.** The weld is a name match plus a graph mutation — bytes and strings, no model. It runs in `--no-llm` so the archival chain never depends on an LLM. The LLM's job is downstream: narrate the welded chain and judge the hops the resolver flags ambiguous, never to invent an edge.
3. **An unresolved outbound string is a BOUNDARY, and a boundary is a first-class node — never a dropped string.** This is the invariant every RE tool already honors: Ghidra keeps an unresolved call target as an `ExternalReference` / `ThunkReference`, IDA parks it in the `extern` segment, Joern emits a `METHOD` stub with `isExternal=true`. We adopt the rule verbatim: every outbound reference (a POST route, an exec argv, a curl URL, an include path) becomes a node with a stable `ref` key the moment it is seen. Resolution is a SEPARATE step that may or may not later bind that node to a real component; failure to resolve leaves a legitimate placeholder, not a hole.
4. **Static is a hypothesis; runtime is the upgrade.** A static name match ("`btn_air.php` in the bundle is probably the target of this `getURL`") is a real edge but a WEAK one — `Provenance(observed="static")`, MEDIUM. When rvmc later runs the work and observes the actual hop (captured HTTP, traced `execve`, an opened socket), the same edge is re-linked with `Provenance(observed="runtime")` and upgraded to HIGH via the existing confidence-merge (behavior_map.py:180-210, `_merge_claim`). A runtime observation that CONTRADICTS the static guess surfaces in `conflicts` (behavior_map.py:110-112) — the FITS lesson, never silently resolved. This static→runtime upgrade is the differentiator: a pure-static welder (CHARON, Joern) structurally cannot cross a process/network boundary; we model the crossing as a hypothesis and let the restore stage confirm it.

---

## 2. Prior art distilled

Cross-language / cross-boundary linking is solved practice in program analysis and RE; the artwork case adds the process+network crossing and the runtime upgrade. One row per mechanism, mapped to our model:

| Source | JOIN mechanism | External-ref representation | Static→runtime |
|---|---|---|---|
| **CHARON** (EuroS&P 2025) | NAME-BASED join: build a `callees` map from a boundary's exposed names, search the other language's graph for calls using those names, add CALL + data-dependency edges; multiple crossings chain. Name-collision FP rate 0.28% → track confidence + disambiguate. | Boundary's exposed names as join keys | none — pure static |
| **Joern CPG** | one language-agnostic node/edge schema; interprocedural join = a precomputed static `CALL -(CALL)-> METHOD` edge. | unresolved target = first-class `METHOD` stub, `isExternal=true` | none (dataflow is intra-procedural; cross-proc is exactly the part we add) |
| **RE xrefs** (Ghidra / IDA) | xref table binds a call site to a target address | `ExternalReference` / `ThunkReference` / `extern` segment — placeholder is first-class | binds at load/relocation time |
| **TChecker** (CCS 2022) | static-hypothesis→upgrade as an iterative call-graph ↔ dataflow FIXPOINT: resolve what you can, newly-resolved edges reveal new facts, repeat. | — | iterate to fixpoint |
| **Semantic annotations** | inject KNOWN behavior for un-analyzable targets (dead endpoints, opaque runtimes) via annotations keyed by full name + arg-index flows. | annotation stands in for the missing body | maps to our runtime-technique / revival-contract catalog |
| **Understand-Anything MCP** (`resolve_domain_to_code`) | resolver LADDER: exact `file_path` O(1) → directory-prefix → semantic ranking (token match to name/summary/tags, penalizing boilerplate). | — | — (resolver shape we adopt) |

The synthesis: CHARON's name-based join + Joern's one-schema-with-external-stubs + RE's placeholder invariant + the Understand-Anything resolver ladder give us the STATIC weld; TChecker gives us the fixpoint that lets each new edge reveal the next; semantic annotations + our runtime upgrade give us what pure-static tools lack — the boundary crossing confirmed by observation.

---

## 3. Our model

### 3.1 Outbound-reference nodes (the `ref` invariant)

Every outbound string a module reads becomes a node the moment it is emitted, keyed on a stable `ref`. `ref` is the raw successor name AS WRITTEN in the source (`"btn_air.php"`, `"getAir.sh"`, `"http://idd.example.jp/…"`), plus the emitting member and the relation the hop implies — the same triple `cartography.RefEdge` already carries (cartography.py:25-39), lifted from the structural RunGraph up to the behavior map. What each module emits:

| Module | Boundary | `ref` | relation | endpoint kind on resolve-fail |
|---|---|---|---|---|
| `web_behavior` (Flash/JS `getURL`/`fetch`/`XHR`) | in-process → in-bundle file OR net | the URL / path literal (web_behavior.py:104-132) | `TALKS_TO` (net) / `INVOKES` (local handler) | `NETWORK_ENDPOINT` |
| PHP code-semantics `exec-sink` | process → process | `detail["argv_script"]` (analyzers.py:206-222; today stranded, behavior.py:126) | `INVOKES` | `BEHAVIOR` (opaque sink) |
| PHP `fetch-mechanism` / `remote-include` | process → net | `detail["host"]` / URL (behavior.py:103-119) | `TALKS_TO` | `NETWORK_ENDPOINT` |
| bash / `curl` | process → net | the URL literal | `TALKS_TO` | `NETWORK_ENDPOINT` |

The rule is uniform: emit the successor as an outbound-reference node with `ref`, never as a `detail` string alone. For `exec-sink` this is the concrete fix — promote `argv_script` from `detail` to a first-class ref node (§0 item 2).

### 3.2 The resolver — `ref_resolver.resolve_ref` (being built on `feat/behavior-resolver`)

`cartography.resolve_and_link` (cartography.py:92-141) already resolves IN-BUNDLE local file refs against the RunGraph: `normalize_local_ref` → `member_set` membership → `match_member` basename fallback (cartography.py:41-74). It is the right engine but the wrong scope — it returns `None` for any `scheme://` URL (cartography.py:53) and it links into the STRUCTURAL graph, not the behavior map. `resolve_ref` generalizes it into a ladder that mirrors Understand-Anything's `resolve_domain_to_code`:

```
resolve_ref(ref, referrer, bmap, member_set, basename_index) -> Resolution
  rung 1  EXACT      ref is a known member / node id                     O(1)   HIGH
  rung 2  PATH       normalize_local_ref(referrer, ref) hits a member    O(1)   HIGH
                     (reuse cartography.normalize_local_ref verbatim)
  rung 3  BASENAME   match_member(ref, basename_index, member_set)       O(1)   MEDIUM
                     (reuse cartography.match_member; single hit only)
  rung 4  FUZZY      token overlap ref-tokens ↔ node label/summary/tags, MINUS a
                     boilerplate penalty (framework/vendor names down-weighted);
                     require margin over 2nd-best or return AMBIGUOUS      —     LOW
  else    UNRESOLVED keep the placeholder node; no bind                   —     —
```

`Resolution` = `{target_id | None, tier, confidence, ambiguous: bool}`. Rungs 1-3 are lifted straight from `cartography.py`; rung 4 is the new semantic tie-breaker with the boilerplate penalty (so `index.php` matching six members does not weld to a random one — it returns AMBIGUOUS and the LLM judges). This addresses CHARON's 0.28% collision tail: a single confident hit welds; a collision degrades to a flagged AMBIGUOUS boundary, never a wrong edge.

### 3.3 The linker pass

A new deterministic pass `link_behavior_boundaries(bmap, kb)`, run at the tail of `build_behavior_map` (after behavior.py:81, once every fragment is on the board):

```
for each outbound-reference node R in bmap (kind in {ref placeholders}):
    res = resolve_ref(R.ref, R.referrer, bmap, member_set, basename_index)
    if res.target_id and not res.ambiguous:
        # weld: re-point the referrer's edge from the placeholder onto the real component
        bmap.link(R.referrer, res.target_id, R.relation,
                  confidence=res.confidence,
                  provenance=[Provenance(source="behavior-linker",
                                         from_finding="ref-weld", observed="static")])
        drop the placeholder if fully absorbed   # cf. _fold_derived_casts re-point, behavior.py:160-172
    else:
        keep R as a first-class boundary node (external stub / AMBIGUOUS-flagged)
```

The re-point + dedup mechanics already exist — `_fold_derived_casts` (behavior.py:137-183) re-points edges off one node onto another and dedups; the linker reuses that shape. Every weld is idempotent via `upsert`/`link` merge (behavior_map.py:233-317), so re-running after a runtime write-back folds cleanly.

### 3.4 The iterative fixpoint

One pass is not enough: welding the Flash→PHP hop makes `btn_air.php` REACHABLE, which is what justifies trusting its own outbound `exec-sink` ref, whose weld makes `getAir.sh` reachable, and so on (TChecker's call-graph↔dataflow fixpoint). So the linker iterates:

```
repeat:
    n = count of newly-welded edges this round
until n == 0            # fixpoint; bounded by |ref nodes| (each welds at most once)
```

Each round can only ADD edges to real members (the resolver never fabricates a member — same grounding jail as `cartography`, cartography.py:126-138), so the fixpoint is monotone and terminates. The forward-reachability walk the run-graph cartographer already does (`_mark_reachability`, cartography-all-tracks.md) then runs over the welded behavior map for free — the chain's orphans collapse to the genuinely-unreferenced tail.

---

## 4. The runtime-observation upgrade

Static welds are hypotheses. rvmc restores the work, runs it, and captures ground truth: HTTP transactions off the proxy, `execve`/`CreateProcess` traces, socket opens. Each observation is written back as a `Finding` whose `source_tool` contains `rvmc` or whose `detail["observed"] == "runtime"` — `_observed` already maps both to `"runtime"` (behavior.py:52-56). The linker re-runs on the enriched KB and, for each observed hop, calls the SAME `bmap.link` with the SAME `(src, dst, relation)` but `Provenance(observed="runtime")`:

- **Confirmation.** Identical summary, stronger provenance → `_merge_claim` upgrades the edge confidence static→runtime (behavior_map.py:202-205). The Mermaid renderer already flags a runtime-observed node with `!` (behavior.py:755). A static-only guess and a runtime confirmation collapse to ONE HIGH edge.
- **Discovery.** rvmc observes a hop the static pass never saw (a URL computed at runtime, the `"(endpoint computed at runtime — not statically resolved)"` placeholder, behavior.py:344-349). `link` creates the edge fresh with `observed="runtime"`, HIGH — the placeholder is replaced by the real endpoint.
- **Contradiction.** rvmc observes a DIFFERENT successor than the static match. `_merge_claim` records the losing static summary in the node's `conflicts` (behavior_map.py:206-209) and the runtime claim wins. The conservator sees "static guessed X, the running work did Y" — surfaced, never silently overwritten (FITS).

For hops rvmc CANNOT exercise (a permanently dead endpoint, an opaque proprietary runtime), we fall back to semantic annotations keyed on the full ref name (prior-art row 5) — the runtime-technique / revival-contract catalog supplies the known behavior of that named boundary, so the edge is annotated rather than left blank.

---

## 5. Worked example — Flash → PHP → bash → net

**Fragments, as each module writes them to the blackboard (pre-link):**

```
web_behavior (front.swf → getURL):
  behavior          "getURL btn_air.php"            detail.ref="btn_air.php"
PHP codesem (btn_air.php → shell_exec):
  behavior:exec:btn_air.php  "shell_exec runs getAir.sh"  detail.argv_script="getAir.sh"   [STRANDED]
bash (getAir.sh → curl):
  endpoint:idd.example.jp    "reaches idd.example.jp (likely-dead)"
```

Nodes present, edges between them: NONE. Four islands.

**After `link_behavior_boundaries` (static, round-by-round):**

```
round 1:
  resolve_ref("btn_air.php", referrer=front.swf)  -> rung 2 PATH hit -> component:php/btn_air.php  HIGH
    weld: component:media/front.swf --INVOKES--> component:php/btn_air.php   observed=static, MEDIUM
  resolve_ref("getAir.sh",  referrer=btn_air.php) -> rung 3 BASENAME hit -> component:bin/getAir.sh MEDIUM
    weld: behavior:exec:btn_air.php --INVOKES--> component:bin/getAir.sh     observed=static, MEDIUM
round 2:
  getAir.sh now reachable; its curl ref already welded to endpoint:idd.example.jp
    (component:bin/getAir.sh --TALKS_TO--> endpoint:idd.example.jp           observed=static, MEDIUM)
round 3: n == 0 -> fixpoint
```

**Welded chain (one connected path):**

```
  component:media/front.swf
      │ INVOKES (getURL, static)
      ▼
  component:php/btn_air.php ──INVOKES──► behavior:exec:btn_air.php
      │                                      │ INVOKES (shell_exec, static)
      │                                      ▼
      │                                 component:bin/getAir.sh
      │                                      │ TALKS_TO (curl, static)
      │                                      ▼
      └────────────────────────────►  endpoint:idd.example.jp  (likely-dead)
```

**After rvmc runs it (runtime upgrade):** the proxy logs `GET btn_air.php`, an `execve("sh getAir.sh")` trace, and an outbound connect to `idd.example.jp:80` that 504s. The linker re-runs; all three edges re-link with `observed="runtime"` → HIGH (the `!` flag on each node in the Mermaid). The dead-host 504 confirms the endpoint status. The conservator now has the full end-to-end story, every hop HIGH-confidence and observation-backed, and knows exactly which boundary (the dead `idd.example.jp`) is why the button does nothing.

---

## 6. Scope, limits, open questions

**In scope.** File-granular / process-granular / endpoint-granular welds on the behavior map: one edge per boundary crossing, resolved by name, upgraded by observation. Reuses `cartography`'s resolver primitives and `behavior_map`'s merge/conflict machinery — small surface, one new module + one new pass.

**Out of scope (deliberately).** Sub-file dataflow (which VARIABLE carries the URL across the PHP function) — the run-graph doctrine keeps sub-file objects in `detail` + the LLM overlay, never as graph nodes (cartography-all-tracks.md "Scope discipline"). We weld the boundary, not the intra-procedural taint that reaches it.

**Limits the research flags, carried honestly:**

1. **Name-collision disambiguation.** CHARON's 0.28% FP is small but nonzero; our rung-4 AMBIGUOUS gate degrades a collision to a flagged boundary for the LLM rather than a wrong weld, but a confident-yet-wrong single basename hit (two `config.php` in different dirs, one shadowing) can still mis-weld. Mitigation: prefer PATH (rung 2, dir-relative) over BASENAME (rung 3), and record every non-exact weld's tier so the analyst can audit.
2. **Static reach vs runtime reach.** A hop guarded by a runtime condition the static pass cannot evaluate is welded as a hypothesis and only CONFIRMED or CONTRADICTED once rvmc exercises that path; an unexercised branch stays MEDIUM forever. That is honest (the map says "guessed, not seen"), not a bug — but it means the map's confidence is only as complete as rvmc's coverage.

**Future work (research-adjacent, not this pass):**

- **System-level provenance / SCDG merge.** A principled static+runtime merge (system-call dependency graphs, whole-system provenance) would subsume our two-phase link with a single unified graph. We deliberately take the cheaper blackboard-plus-upgrade route now; the SCDG merge is the heavier generalization if per-hop confidence proves insufficient.
- **Datalog weld rules.** The resolver ladder + fixpoint is expressible as a Datalog/Souffle recursive relation (à la CodeSurfer's blackboard rules); if the linker's join logic grows, moving the weld rules to a declarative engine would make the fixpoint and the collision policy auditable as data rather than code.
