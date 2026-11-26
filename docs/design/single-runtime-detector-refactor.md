# Plan: Make the catalog the single runtime detector; delete `detect_runtime.py`

Branch/worktree: `refactor/single-runtime-detector`.

## (a) Current-state findings

### The two detectors
- OLD: `src/autopsy/static/tools/detect_runtime.py` — self-registers via `@register_tool(name="detect_runtime", phases=(1,3), handles_ext=...)` at `detect_runtime.py:209-214`. Emits `runtime` + `runtime-suggestion` GUEST findings (`:246-267`). Source tool string `"detect_runtime (python)"`. Its detection surface: `_EXT_RUNTIME` dict (`:24-61`), `_MAGIC_RUNTIME` head sniff (`:64-73`), QuickTime legacy-codec FourCC scan `_quicktime_hit` over 256 KiB (`:80-117`), Director-projector PE scan `_detect_director_projector` (`:120-145`), JAR-manifest `_detect_jar_runtime` (`:148-164`), HTML `<applet>` `_detect_html_applet` (`:188-199`).
- NEW: catalog dispatch — `runtime-catalog.yaml` (21 modules) + `CatalogModule.matches` (`runtime/models.py:246-332`) + `runtime/dispatch.py`. Invoked by `_dispatch_phase` (`domain/phases/dispatch.py:64-98`) from `pipeline.py:301`. Emits the same `runtime` + `runtime-suggestion` kinds but RICHER: `detail["module_id"]`, `base_vm`, `era_os_hint`, `authority`, plus `fidelity_risk` and `dead-link` findings (`dispatch.py:305-409`).

### Consumer audit (every reader of `kind=="runtime"`/`"runtime-suggestion"`)
All substantive consumers run AFTER `_dispatch_phase` (`pipeline.py:301`) and are keyed to the RICHER catalog shape (they read `detail["module_id"]`, which `detect_runtime` never set):
- `domain/graph/projection.py:230-251` `_runtimes_from_findings` — folds ALL `kind=="runtime"` findings' `detail["runtime"]` label into `layers.guest.runtime` via `canon_runtime` (handles both labels and module_ids). `:331-339` `_platform_family` and `:510` base-VM pick read `detail["module_id"]`/`base_vm` — catalog-only. Runs in `project(kb)` at `pipeline.py:321`, after dispatch.
- `domain/behavior.py:680-685`, `runbook.py:45-47`, `inventory.py:62-72`, `network_profile.py:84`, `summary.py:146` — all consume post-dispatch, read `detail["runtime"]`/`module_id`/`env_recipe`.
- `reason/routing.py:505-536` `_runtime_id_for_target` — reads `detail["module_id"]`; `detect_runtime` findings (no module_id) were already invisible to it.
- `reason/net_probe.py:235`, `network_profile.py:67` `run_mode_from_runtime` — key on `suggested_engine`/`runtime`/`identified` substrings; catalog `runtime-suggestion.detail.suggested_engine` supplies the same words. Runs in deep-read/causal, after dispatch.
- `reason/director.py:877-893`, `reason/java.py:1105` — reference `detect_runtime` in comments/label-reading; consume post-dispatch, tolerant of the catalog labels.
- `report_html.py:264`, `behavior.py:77-80`, `graph_dot.py` — read `detail["observed"]=="runtime"` (an unrelated static-vs-runtime flag), NOT the finding kind. No impact.

Nothing between `phase1_static` (`pipeline.py:239`) and `_dispatch_phase` (`:301`) consumes a `runtime` finding: `_scope_phase` (`phases/scope.py`) only EMITS runtime findings for opaque subtrees (`:116`); `_quick_pass_phase` (`phases/quickpass.py`) only emits hints, reads none.

### Early-signal is not unique to detect_runtime
The format-specific static tools ALSO register `phases=(1,3)` and emit `kind="runtime"` in phase 1, independently: `quicktime.py:181,304`, `director_cast.py:191,302`, `java_fingerprint.py:273,573`, `firefox_ext.py:329`, `mac_resource.py:267,343`, `unpack.py:679` (classic_mac). So removing `detect_runtime` does not remove all early runtime signal.

### Dispatcher injection (is it ever None in prod?)
Both production entry points always inject the concrete dispatcher: `cli.py:220` and `jobs/execute.py:130` pass `dispatcher=_dispatch_runtimes` (adapter at `cli.py:52-63` / `execute.py:72-76`, wrapping `runtime.dispatch.dispatch`). `dispatcher is None` occurs ONLY in tests that call `run_pipeline` without it. The concrete dispatcher lives outside `domain/` deliberately (it loads yaml; charter keeps domain yaml-free — see `phases/dispatch.py:43-51`).

### Registry/wiring
`register_tool`/`REGISTRY` in `static/registry.py:83-115`; `REGISTRY.for_phase` consumed by `phases/static.py:90`. `detect_runtime` is referenced in the phase-1 docstring/comments at `phases/static.py:244` (comment only — no import). The tool is auto-imported via the package side-effect import `import autopsy.static.tools` (`pipeline.py:34`), so deleting the file + removing any `__init__`/explicit import is all the wiring removal needed.

### Tests
- DELETE wholesale: `tests/test_detect_runtime.py` — the only file that imports `autopsy.static.tools.detect_runtime` (`:14`) and asserts self-registration (`:17-21`).
- KEEP AS-IS (they hand-construct `detect_runtime`-SHAPED `runtime` findings to test DOWNSTREAM consumers; they do NOT import the deleted module, and the catalog emits the identical `kind`/`detail["runtime"]` contract): `tests/test_run_graph.py:747`, `tests/test_synthesis_projection.py:26`, `tests/test_inventory.py:29`, `tests/test_network_profile.py:100`, `tests/test_director_deep_reader.py:124`. Optional cosmetic: reword their `source_tool="detect_runtime …"` fixture strings + comments to `runtime-dispatch (catalog)` so the fixtures stop implying a deleted tool. Not required for green.
- KEEP: `tests/test_runtime_modules.py` (catalog + `require_magic` regressions).

### Docs
The task's `docs/reference/autopsy-modules.md` does NOT exist. Actual files mentioning `detect_runtime`: `docs/DESIGN.md`, `docs/ARCHITECTURE.md`, `docs/CONTRIBUTING-MODULES.md`, `docs/design/runtime-detection-design.md`, `docs/design/analysis-arsenal-design.md`, `docs/design/classifier-fingerprint-design.md`.

## (b) Ordered implementation steps

1. Coverage pre-port (BLOCKING — see risk R1). Add a minimal `palm_os` module to `runtime-catalog.yaml` covering `.prc`/`.pdb` (Palm OS resource → POSE emulator), OR consciously accept the drop and record it. This is the ONLY genuine gap. Files: `src/autopsy/runtime/runtime-catalog.yaml` (+ a one-line assertion in `tests/test_runtime_modules.py` if ported).
2. Delete the tool. Remove `src/autopsy/static/tools/detect_runtime.py`. Grep `src/autopsy/static/tools/__init__.py` for any explicit `detect_runtime` import and remove it (auto-registration is via directory import; confirm no hard reference).
3. Delete its test. Remove `tests/test_detect_runtime.py`.
4. De-fallback the dispatch phase. In `domain/phases/dispatch.py`: the `dispatcher is None` branch (`:80-84`) and the `except` branch (`:89-91`) carry stale "detect_runtime ran"/"detect_runtime findings stand" messages. Reword both to drop the detect_runtime reference (e.g. "no runtime dispatcher injected — skipped" / "dispatch FAILED — degraded, no runtime findings this run"). KEEP the try/except (crash-safety) and KEEP the None-skip (test-only path; do NOT pull the yaml catalog into `domain/` — that would break the charter boundary at `dispatch.py:43-51`). Files: `domain/phases/dispatch.py`.
5. Scrub stale references (comments/docstrings, no behavior): `phases/static.py:244`; comment/label mentions in `reason/net_probe.py:164,235,273,393`, `reason/director.py:877-893`, `reason/java.py:1105`, `static/tools/pe_behavior.py:3`, `static/tools/java_fingerprint.py:3`, `domain/network_profile.py:22,67`, `domain/graph/projection.py:88-231` — reword "detect_runtime" → "the runtime catalog / runtime-dispatch" where it names the source. Optional but recommended so the codebase stops advertising a deleted tool.
6. Docs. Update `docs/design/runtime-detection-design.md` (the doc that describes detect_runtime as the walker), `docs/DESIGN.md`, `docs/ARCHITECTURE.md`, `docs/CONTRIBUTING-MODULES.md`, `docs/design/analysis-arsenal-design.md`, `docs/design/classifier-fingerprint-design.md`: state the catalog dispatch is the single detector; remove the two-path/dedup narrative.
7. Optional fixture cosmetics (step (a) tests) — reword `source_tool` fixture strings as noted.

## (c) Risks + mitigations

- R1 — Coverage gap: Palm OS `.prc` (the ONE real gap). detect_runtime mapped `.prc`→Palm OS/POSE (`detect_runtime.py:60`); NO catalog module covers it. Mitigation: port a minimal `palm_os` catalog module in step 1 before deletion, or record the deliberate drop.
- R2 — QuickTime legacy-codec refinement (looks like a gap, isn't). detect_runtime scanned 256 KiB for QDM2/SVQ3/Cinepak to LABEL "legacy codec" (`:80-117`). `CatalogModule.matches` only reads the 64 KiB head and does NOT scan stsd, so that label is not reproduced in dispatch. BUT the dedicated `static/tools/quicktime.py` (phase 1, `:181`) already does the stsd codec analysis and emits the HIGH `runtime` finding, and the catalog `quicktime` module's `analysis_plan` (ffprobe/MP4Box, yaml `:382-384`) carries the codec-vs-transcode decision downstream. QuickTime detection itself is covered by ext + `moov`/`ftyp qt ` magic at offset 4 (`runtime-catalog.yaml:361-363`). Mitigation: none needed — verify via corpus (a Sorenson `.mov` still yields QuickTime runtime).
- R3 — Director projector / JAR manifest / HTML `<applet>` (covered, verify). Director projector `.exe`: `models.py:436-454` `_marker_layer` scans 4 MiB for `Director Player`/`IML32.DLL` + `director_cast.py`. JAR: `models.py:402-420` `_magic_confirmed` checks `META-INF/MANIFEST.MF`/`.class` in head, ext fallback to MEDIUM, + `java_fingerprint.py` proper zip parse. `<applet>`: `web_html` composition enumerates the `<applet` token (`models.py:70-77`, `_EMBED_SCAN` 2 MiB) → composes `java`, + `web_probe.py`. Mitigation: corpus regression on a Director projector, an executable JAR, and an applet page.
- R4 — Phase-ordering (the flagged #1 risk — assessed LOW). Removing the phase-1 emit shifts detect_runtime's runtime signal from phase 1 to the later `_dispatch_phase`. Confirmed no consumer between `pipeline.py:239` and `:301` reads a `runtime` finding (scope/quickpass emit-only), and the format-specific static tools still emit runtime in phase 1. All real consumers run after dispatch and already prefer the catalog's `module_id`-keyed findings. Mitigation: e2e corpus run comparing `layers.guest.runtime` before/after.
- R5 — Dispatcher-None test path. After deletion the None-branch message lies. Mitigation: reword (step 4); do not import yaml into domain. Tests asserting on runtime findings must inject `dispatcher=` (audit `tests/test_synthesis_projection.py`, `test_run_graph.py` — most construct findings directly and don't need it).

## (d) Verification checklist

- Unit/integration (laptop, `pytest`): `tests/test_runtime_modules.py` (catalog + require_magic), `tests/test_run_graph.py::test_detect_runtime_findings_projected_into_guest_runtime`, `tests/test_synthesis_projection.py`, `tests/test_inventory.py`, `tests/test_network_profile.py`, `tests/test_director_deep_reader.py`. Confirm `tests/test_detect_runtime.py` is gone and full suite is green.
- Static: `grep -rn detect_runtime src tests` returns only intentional historical doc mentions (ideally zero after step 5-6); confirm `import autopsy.static.tools` still loads with no dangling import.
- Regression corpus / e2e — run on the bench VM (`ssh scharc@192.168.233.207`), NOT the laptop. Drive the full pipeline over one artwork per detector class and assert `layers.guest.runtime` and the runbook `env_recipe` are unchanged vs a pre-refactor baseline: Director projector `.exe`, Shockwave `.dcr`, Flash `.swf`, executable `.jar` + applet HTML page, Sorenson/QDesign `.mov`, `.wrl`/`.x3d`, `.xpi`, `.safariextz`, `.unity3d`, HyperCard `.hc`, and (if ported) a Palm `.prc`. Any runtime that regresses to empty/`needs-human` is a gap to fix in the catalog.

### Verification result — 2026-08-04 (full 49-bundle corpus parity)

Ran a detection-parity harness over all 49 corpus bundles on the bench: for each, the set of
canonical runtimes `detect_runtime` found minus the set the catalog dispatch found. **No coverage
regression.** Four bundles flagged a delta, all false alarms:

- two bundles (a Director/native work, a legacy Firefox extension) — "Firefox/Mozilla extension" delta is a cosmetic LABEL-string mismatch;
  the catalog dispatch already reports "Firefox / Mozilla browser extension (.xpi)" for the same file.
  Moot post-refactor (the short label no longer exists).
- a browser-extension work (`.m4a`, brand `ftypM4A `), a Unity work (`.resource`, brand `ftypmp42`) —
  `detect_runtime` FALSE-fired QuickTime on any `ftyp`/`moov` box, demanding a QuickTime runtime for
  plain MP4/M4A media. The catalog correctly distinguishes `ftyp qt  ` (QuickTime runtime) from
  `isom/mp41/mp42/M4A ` (ISO-BMFF, any player). Deleting `detect_runtime` REMOVES these spurious
  "install QuickTime 7 VM" runbook steps — a latent-bug fix, not a regression.

Conclusion: the catalog dispatch covers every real runtime `detect_runtime` surfaced, and is strictly
more correct on the MP4-vs-QuickTime boundary. The refactor is safe to ship.
