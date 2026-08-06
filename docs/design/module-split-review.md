# Module-split review — the "good skeleton"

Read-only structural assessment of `src/autopsy/**/*.py`. marc's ask: *"see if we should split
big files into smaller modular files or helper functions."* Framing: autopsy is **pre-alpha, no
users** — back-compat / import-stability is **not** a constraint, so the target below is the
**ideal fresh layout**, not the least-disruptive edit. Effort/risk is noted per move so we can
sequence, but the recommendation is the good skeleton.

Measured on branch `feat/invocation-causality`. Total: **44,173 lines** across the tree.

Method: `wc -l` + a Python `ast` pass for per-file function/class counts and the longest function
in each file (god-functions are split candidates even in a mid-size file).

---

## 1. Size table — the top ~25 files

| Lines | Fns | Cls | Longest function (lines @ line) | Path |
|------:|----:|----:|---|---|
| 2217 | 58 | 7 | `run_investigation` (**727**@1487) | `reason/investigate.py` |
| 2043 | 58 | 0 | `build_run_graph` (240@333) | `domain/graph.py` |
| 2015 | 47 | 3 | `run_pipeline` (403@1581) | `domain/pipeline.py` |
| 1148 | 36 | 1 | `_decompile_chain` (77@424) | `reason/java.py` |
| 1145 | 33 | 0 | `_lift_code_semantics` (159@351) | `domain/behavior.py` |
| 1123 | 31 | 1 | `_rifx_chunkmap_findings` (86@300) | `reason/director.py` |
|  920 | 19 | 0 | `_manifest_extra_findings` (70@519) | `static/tools/java_fingerprint.py` |
|  878 | 24 | 2 | `_managed_pe_findings` (115@361) | `reason/dotnet.py` |
|  865 | 31 | 2 | `unpack` (145@720) | `static/tools/unpack.py` |
|  824 | 32 | 0 | `run_graph_dot` (82@342) | `domain/graph_dot.py` |
|  810 |  4 | 41 | `is_empty` (16@762) | `domain/model.py` |
|  763 | 36 | 5 | `investigate` (45@383) | `reason/pydanticai.py` |
|  761 | 20 | 0 | `dispatch_php` (69@380) | `reason/codesem/analyzers.py` |
|  740 | 27 | 0 | `entry_point` (51@689) | `static/tools/entry_point.py` |
|  726 | 27 | 3 | `template_understand_doc` (119@144) | `reason/understand.py` |
|  670 | 20 | 1 | `_stak_findings` (194@396) | `reason/hypercard.py` |
|  662 | 21 | 0 | `shells_out` (66@386) | `reason/codesem/lang/ruby.py` |
|  659 | 31 | 3 | `submit` (59@112) | `jobs/store.py` |
|  650 | 25 | 2 | `_layout_findings` (76@447) | `reason/unity.py` |
|  645 | 16 | 4 | `commodity_signal` (90@495) | `domain/scoping.py` |
|  612 | 14 | 0 | `render_report_html` (172@437) | `report_html.py` |
|  588 | 13 | 0 | `net_blocks_finding` (42@530) | `reason/net_probe.py` |
|  582 | 18 | 2 | `_net_probe_persisted_output` (86@399) | `reason/routing.py` |
|  570 | 19 | 5 | `matches` (82@239) | `runtime/models.py` |
|  540 | 18 | 0 | `create_app` (**406**@131) | `api/__init__.py` |
|  523 | 23 | 0 | `mount_web_ui` (**279**@244) | `web/__init__.py` |

The three files over 2000 lines are the whole story; everything below ~900 is either cohesive or
has a single extractable god-function, not a multi-responsibility file.

---

## Existing idioms (the splits must match these)

autopsy already has three clean modularization patterns. New sub-modules should look like these,
not invent a foreign structure:

- **Auto-registering plugin dir** — `static/tools/__init__.py` walks the directory and imports every
  `*.py` so each self-registers via `@register_tool`. Adding a tool = drop one file, edit nothing.
- **Façade + per-lang package** — `reason/codesem/` = `facade.py` (public `analyze_source`/
  `analyze_text`/`causal_source`) + `lang/<lang>.py` behaviour analyzers + `facts.py`/`parse.py`/
  `queryrun.py`/`nethost.py` support + `queries/<lang>/*.scm`. One engine, per-language files.
- **Per-format sibling modules** — `reason/<format>.py` (director/dotnet/flash/java/unity/hypercard),
  each a self-contained deep-reader. `domain/` is likewise mostly small focused modules
  (`cartography`, `scoping`, `runbook`, `preflight`, `ref_resolver`, …) — **except** the three
  giants below, which are the outliers that broke the pattern.

---

## 2. Split recommendations (prioritized by long-term payoff)

### P1 — `reason/investigate.py` (2217 lines) → an `reason/investigate/` package

The single worst file. `run_investigation` alone is **727 lines** and inlines **~18 tool closures**
as nested `def`s (the file's own section comments name the clusters):

- read-only navigation tools: `list_tree`@1571, `grep_sources`@1600, `read_slice`@1647
- graph accessors: `_graph_call`@1703, `entry_candidates`, `top_by_rank`, `get_node`, `neighbors`
- partial-results accumulator: `think`@1743, `note_finding`@1761, `record_endpoint`@1781 (72 lines)
- human-in-the-loop: `ask_researcher`@1857, `check_messages`@1905
- wayback/archive: `check_archive`@1927, `resolve_archive`@1951 (55 lines)
- extraction: `unpack`@2010, `deep_read`@2045 (78 lines)

Plus module-level report-building (`_to_report` 157 lines, `_partial_report` 60, `_endpoint_finding`,
`_merged_endpoints`, `_citation_valid`, `_cite_range`), lead-seeding (`_deterministic_leads` **153
lines**, `_codesem_leads`, `_unreached_members`), and orchestration glue (`_checkpoint`,
`_route_stalled_plan`, `_self_eval_notice`, prompt builders).

**Why split:** conflates (a) the pydantic-ai tool surface, (b) report synthesis, (c) deterministic
lead generation, (d) the run loop / checkpoint / stall-recovery orchestration, (e) prompt assembly.
Five responsibilities in one file, and the tools are closures that can't be unit-tested in isolation.

**Target layout** (mirrors `codesem/`: façade + a `tools/` package the run loop registers):

```
reason/investigate/
  __init__.py        # re-export run_investigation (public entry)
  loop.py            # run_investigation orchestration ONLY — build deps, register tools,
                     #   run the pydantic-ai agent, checkpoint/stall/finalize. ~200 lines.
  deps.py            # InvestigationDeps, _JailDeps, _resolve_jailed, _resolved_roots, _scrub_text
  tools/
    __init__.py      # collect + register the tool set onto the agent (matches static/tools auto-wire)
    navigation.py    # list_tree, grep_sources, read_slice, _rel_label, _record_read, _citation_valid
    graph.py         # graph accessors (entry_candidates, top_by_rank, get_node, neighbors)
    accumulator.py   # think, note_finding, record_endpoint, _merge_findings
    hitl.py          # ask_researcher, check_messages, _attach_guidance
    archive.py       # check_archive, resolve_archive
    extraction.py    # unpack, deep_read
  report.py          # _to_report, _partial_report, _endpoint_finding, _merged_endpoints, _EntryOut/
                     #   _ComponentOut/_EndpointOut/_InvestigationOutput output models
  leads.py           # _deterministic_leads, _codesem_leads, _codesem_member_basenames,
                     #   _unreached_members, _tree_summary
  prompts.py         # _system_prompt, _user_prompt, _finalize_prompt, _repair_tool_names,
                     #   _trim_tool_history
```

The tool closures currently capture `deps`/accumulator state via closure; extracting them means
passing a shared context object (the `InvestigationDeps` already exists for exactly this) or binding
with `functools.partial`. That is the only real work — the boundaries are already drawn by the
section comments.

- **Seam:** the file's own tool-cluster comments + report/leads/orchestration division.
- **Effort:** L. **Risk:** M — closure→context refactor for the tools; the run loop keeps the wiring.
  Tests get *easier* (tools become directly callable). No import-churn concern (pre-alpha).
- **Payoff:** highest. This is the agent's core and the file everyone will keep editing; today it is
  unnavigable and its tools are untestable.

### P2 — `domain/graph.py` (2043 lines, 58 fns, 0 classes) → split BUILD from PROJECT

The module docstring itself states two jobs: *"constructs the RunGraph, **then PROJECTS that graph
back into** the manifest fields (layers, suggestions, verdict/work_kind)."* Those are two phases with
different consumers and should be two modules.

- **Graph construction** — `build_run_graph` (240), all edge-adders (`_add_page_ref_edges`,
  `_add_form_action_edges`, `_add_backend_call_edges`, `_add_plugin_invocation_edges`,
  `_add_vrml_ref_edges`, `_add_file_reference_edges`, `_add_reads_edges`, `_add_network_edges`,
  `_cap_network_nodes`), member/digest/budget helpers.
- **Graph metrics** — `_mark_reachability`, `remark_reachability`, `_pagerank`, `rank_nodes`,
  `deep_read_targets`, `network_edges_resolved_or_flagged`.
- **Projection (graph → manifest)** — `project` (131), `_project_base_vm` (76), `_catalog_base_vm`,
  `_era_base_vm`, `_project_host`, `_project_verdict`, `_runtimes_from_findings`, `canon_runtime`,
  `_seed_deterministic_fidelity_risks`, `_seed_catalog_fidelity_risks`, `_dedup_fidelity`,
  `_classic_mac_evidence`, `_platform_family`, `_context_year`, `_work_kind_for`.

**Target layout** (a `domain/graph/` package, keeps the framework-free charter):

```
domain/graph/
  __init__.py      # re-export build_run_graph, project, rank_nodes, remark_reachability
  build.py         # build_run_graph + member/digest/budget/opaque helpers
  edges.py         # the eight _add_*_edges + endpoint classification (_classify_endpoint,
                   #   is_boilerplate_url, is_cruft_member, _flag_actionable)
  metrics.py       # reachability, pagerank, rank_nodes, deep_read_targets
  projection.py    # project + base-VM (era/catalog) + host/verdict/work_kind + fidelity-risk seeding
```

- **Seam:** build vs. metrics vs. projection — stated in the docstring, confirmed by the function
  clusters and the `# ---` section banners in the file.
- **Effort:** M. **Risk:** M — internal `_`-helpers are shared across clusters; a few will move to a
  `_common.py` or become args. `graph_dot.py` (824) already consumes this module and stays separate.
- **Payoff:** high. `projection.py` is where runtime/base-VM recommendation logic lives and where
  new runtimes land (per CONTRIBUTING-MODULES); isolating it from graph plumbing is a clarity win.

### P3 — `domain/pipeline.py` (2015 lines) → orchestrator + `domain/phases/` package

`run_pipeline` is **403 lines** of straight-line phase sequencing; the file already factors each
phase into its own function (`_scope_phase` 87, `phase1_static` 72, `_quick_pass_phase` 56,
`_build_graph_phase`, `_dispatch_phase`, `_code_semantics_phase`, `_deep_read_phase` 82,
`_causal_phase` 127, `_url_hint_phase`, `_network_scope_gate` 104, `_commodity_scope_gate` 66,
plus `_recursively_unpack` 72). The phases are cohesive units already — they just all live in one
file with the orchestrator and the `_add_findings`/priority plumbing.

**Target layout** (one file per phase, matching the "one concern per file" domain idiom):

```
domain/pipeline.py        # run_pipeline orchestration ONLY (the phase sequence + progress events)
domain/phases/
  __init__.py
  scope.py                # _scope_phase, _sample_members, _member_scan_ticker
  static.py               # phase1_static, _run_static_tools/_one/_workers, _recursively_unpack,
                          #   _apply_entry_point_finding, unpacked-root helpers
  quickpass.py            # _quick_pass_phase, _member_is_text, _text_members
  graph.py                # _build_graph_phase
  dispatch.py             # _dispatch_phase, RuntimeDispatcher, _ObservedTrace
  codesem.py              # _code_semantics_phase, _routes_to_deep_reader
  deepread.py             # _deep_read_phase
  causal.py               # _causal_phase, _runtime_of_outdir
  urlhints.py             # _url_hint_phase
  gates.py                # _network_scope_gate, _commodity_scope_gate, _network_scope_summary,
                          #   deterministic_done_gate, kb_unchanged, _researcher_stops
  findings.py             # _add_findings, _add_findings_priority, _is_identity_finding
```

- **Seam:** each `_*_phase` is already a self-contained step with a clear signature.
- **Effort:** M–L. **Risk:** M — phases share small helpers (`_unpacked_root`, `_under_any_root`)
  → a `phases/_shared.py`; `run_pipeline` keeps threading state between them.
- **Payoff:** high. The pipeline is the top-level control flow of the whole tool; a `phases/`
  package makes the DAG legible and each phase independently testable. NOTE: another agent is
  actively editing `_causal_phase` / behavior linkage — sequence this **after** that work lands to
  avoid a rebase collision on `causal.py`.

### P4 — `api/__init__.py::create_app` (406-line function) → FastAPI routers

`create_app` inlines **14 route handlers** as nested `def`s (`create_drive_job` 56, `create_job`
65, `get_job` 48, `get_events`, `get_preflight`, `confirm_preflight`, `cancel_job`,
`get_artifacts` 32, `enrich_tool` 42, `health`). Standard FastAPI idiom is `APIRouter` modules.

**Target:** `api/routes/{jobs,drive,preflight,artifacts,enrich,health}.py`, each an `APIRouter`;
`create_app` shrinks to app construction + `include_router` calls + shared deps (`_storage`,
`_store`, `_submit` → `api/deps.py`).

- **Effort:** M. **Risk:** L–M — handlers capture `storage`/`store` via closure; convert to FastAPI
  `Depends`. Idiomatic and well-trodden. **Payoff:** medium-high (clean HTTP surface).

### P5 — `web/__init__.py::mount_web_ui` (279-line function) → same treatment

12 nested route handlers (`ui_create_job` 66, `ui_job_view` 59, `ui_say`, chat-log endpoints).
Split into `web/routes/{jobs,chat,pages}.py` routers; `mount_web_ui` becomes registration + shared
`_storage`/`_chat_store` deps. **Effort:** M. **Risk:** L–M. **Payoff:** medium.

### P6 (light) — `domain/model.py` (810 lines, 41 dataclasses) → thematic `model/` package

Cohesive (it is *the* domain vocabulary) but large and central. As part of the good skeleton, a
theme split reads better than a wall of 41 classes:

```
domain/model/
  __init__.py     # re-export the flat namespace (everything imports from domain.model today)
  enums.py        # Layer, Confidence, Authority, JobStatus, CopyRole
  findings.py     # Finding, EntryPoint, FileNode, FormatCount, Structure, Note, Guess, SourceInfo
  layers.py       # Dependency, HostLayer, GuestLayer, NetworkEndpoint, NetworkLayer, Layers, FidelityRisk
  runbook.py      # RunbookStep, RunbookFlag, VerifyCheck, Runbook, BaseVMSuggestion, ToolSuggestion, Suggestions
  reports.py      # ComponentRecord, InvestigationReport, IntakeReport, UnderstandDoc, Artifacts, ...
  kb.py           # KBDoc, KBBundle
  job.py          # Job, JobContext, JobStatus, Budgets, Workspace, WorkspaceRoot
```

- **Effort:** S–M (mechanical). **Risk:** L (a re-exporting `__init__` keeps `from autopsy.domain.model import X` working; even without it, pre-alpha allows the churn). **Payoff:** medium — this is edited constantly; theme files are easier to navigate. Lower priority than P1–P3 because it is already cohesive.

---

## 3. Leave-as-is — big but cohesive/idiomatic

These are large because their **domain** is large, not because they conflate responsibilities. Do
not churn them.

- **`reason/java.py` (1148)**, **`reason/director.py` (1123)**, **`reason/dotnet.py` (878)**,
  **`reason/hypercard.py` (670)**, **`reason/unity.py` (650)**, **`reason/flash.py` (560)** — the
  per-format deep-readers. Each is one runtime's decompile/parse logic, and the per-format sibling
  file *is the idiom* (CONTRIBUTING-MODULES). Their longest functions (`_decompile_chain` 77,
  `_managed_pe_findings` 115, `_stak_findings` 194) are format-specific parsers — extract a helper
  or two if a single function gets unwieldy (see §4 for `_stak_findings`), but do not split the file.
- **`static/tools/*.py`** (`java_fingerprint` 920, `entry_point` 740, `unpack` 865, `max_patch`,
  `firefox_ext`, `mac_resource`) — each is one self-registering tool, the auto-import plugin idiom.
  One tool = one file is correct. `unpack.py::unpack` (145) is the one candidate for internal helper
  extraction (§4), not a file split.
- **`reason/codesem/analyzers.py` (761)** and **`codesem/lang/*.py`** — already the façade + per-lang
  layout. `analyzers.py` dispatches per-language; leave the package shape. If `analyzers.py` keeps
  growing, per-language dispatch bodies could move into their `lang/<lang>.py` file, but that is a
  refinement of an already-good structure, not a split.
- **`domain/scoping.py` (645)**, **`domain/graph_dot.py` (824)**, **`reason/net_probe.py` (588)**,
  **`reason/routing.py` (582)**, **`runtime/models.py` (570)**, **`runtime/dispatch.py` (538)**,
  **`jobs/store.py` (659)** — each one concern (scoping / DOT rendering / net probing / deep-read
  routing / runtime contracts / dispatch / job persistence). Cohesive. Watch their god-functions
  (§4) but keep the files.
- **`reason/pydanticai.py` (763)** — LLM client/provider wiring; one concern.

---

## 4. God-functions worth helper-extraction (even where the file stays)

Long single functions inside otherwise-fine files. Extract named helpers for readability/testability;
no file split needed.

| Function | File | Lines | Note |
|---|---|---:|---|
| `_lift_code_semantics` | `domain/behavior.py` | 159 | (being edited by another agent — coordinate) |
| `template_understand_doc` | `reason/understand.py` | 119 | doc assembly; split per section of the report |
| `render_report_html` | `report_html.py` | 172 | split per report section into `_render_<section>` helpers |
| `_stak_findings` | `reason/hypercard.py` | 194 | HyperCard STAK parse; extract per-chunk parsers |
| `unpack` | `static/tools/unpack.py` | 145 | extract per-archive-type unpackers |
| `_managed_pe_findings` | `reason/dotnet.py` | 115 | managed-PE metadata parse; extract table readers |
| `commodity_signal` | `domain/scoping.py` | 90 | scoring; extract per-signal helpers |
| `_swf_header_findings` | `reason/flash.py` | 93 | SWF header parse |
| `matches` | `runtime/models.py` | 82 | detection matcher; extract per-criterion checks |

(`build_run_graph` 240, `run_pipeline` 403, `create_app` 406, `run_investigation` 727 are covered by
the P1–P4 file splits above, not here.)

---

## 5. Recommended order

Do these first — highest readability payoff, and the risk is bounded by pre-alpha (no import
stability to preserve):

1. **P1 `reason/investigate.py` → `reason/investigate/` package.** The agent core, the most-edited
   and least-navigable file, and the tool-extraction makes the tools unit-testable — the biggest
   single maintainability win. Start with the `tools/` package (cleanest seam), then `report.py`,
   `leads.py`, `prompts.py`, leaving a slim `loop.py`.
2. **P2 `domain/graph.py` → `domain/graph/` (build / metrics / projection).** The docstring already
   declares the seam; `projection.py` is where runtime/base-VM contributors work, so isolating it
   pays off immediately.
3. **P4 `api/__init__.py` → `APIRouter` modules.** Small, idiomatic, low-risk FastAPI cleanup; good
   momentum win and it de-risks P5 (`web/`) by establishing the router pattern.

Defer **P3 `domain/pipeline.py`** until the concurrent `behavior*.py` / `_causal_phase` work lands —
splitting `causal.py` out mid-edit would collide. Do it right after, as the fourth move.
`domain/model.py` (P6) and the §4 helper extractions are opportunistic — fold them in as you touch
those files.
