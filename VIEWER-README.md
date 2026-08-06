# Interactive graph viewer (SKELETON)

A separate, researcher-facing interactive viewer for the graphs artwork-autopsy already builds:
the **run-graph** (files / components / endpoints), the **behavior-map**, and the new
**invocation-causality** edges (`invoker --[trigger·mechanism]--> seam`).

The existing report (`src/autopsy/report/report_html.py` + `domain/graph_dot.py`) renders these as **static Graphviz
SVG** in an offline HTML report — good for curators and print, but it pre-picks the seam-paths and
caps the causal graph at 140 edges. This viewer is the opposite tool: load the **whole** graph
(a big PHP work is 1700+ causal edges) and let a researcher pan/zoom, expand neighbours, follow any
path, filter, and collapse density — live in the browser.

This is a **working skeleton**: it renders sample data interactively and scales; the real pipeline
is **not** wired — only a graceful adapter + a clear integration seam (see below).

---

## Renderer decision: Drawflow (node boxes + wires) + ELK (layered layout) — not a force cloud

**Picked:** a **node-editor flow view** in the n8n / Node-RED idiom — titled boxes, bezier wires,
drill open/close — NOT a force-directed cloud and NOT a dot matrix. It reads as "the work starts
HERE, and on THIS event it does THAT", for researchers (art historians, not RE/coders).

- **Render:** [Drawflow](https://github.com/jerosoler/Drawflow), vendored at
  `src/autopsy/web/static/vendor/drawflow.min.js` + `drawflow.min.css` — the DOM node boxes,
  the wires, pan/zoom.
- **Layout:** [ELK](https://github.com/kieler/elkjs) (`elkjs`, vendored at
  `static/vendor/elk.bundled.js`) — `elk.algorithm: layered`, **left-to-right**
  (`elk.direction: RIGHT`). We do NOT hand-roll graph layout; ELK is the solved tool.
- **Glue** (`static/graph_viewer.js`, plain IIFE, no build step — ELK and Drawflow are UMD globals
  loaded via `<script>`, matching how the repo vendors mermaid/htmx): an **edge-label overlay**
  (Drawflow has no native edge labels; label divs live inside Drawflow's precanvas so they inherit
  the exact pan/zoom transform and track node drags), plus the **default-to-entry drill**, which is
  all this file really owns.

**Scale is handled by the drill, not the renderer.** DOM node boxes don't scale to thousands of
elements, and a historian can't read thousands of boxes anyway — so the viewer never shows them.
The opening view auto-expands from the entry/roots to ~`TARGET_VISIBLE` (48) boxes; a **`+N`
badge** on a box opens what it touches (at most `CHILD_CAP` = 40 children per expand, the rest
stay behind the badge), `−` re-collapses, and `HARD_MAX` (240) is the absolute visible ceiling so
ELK never chokes. Layout re-runs on every drill, so opening/collapsing a subtree re-tightens the
chart. The full graph (1700+ causal edges) stays loaded in memory; only the drilled-open subset is
laid out and rendered.

**Why not the extremes:** a d3 **force sim** collapses hub-heavy directed graphs into a hairball —
the one thing this view must not be, since the whole point is a readable left-to-right application
flow. **WebGL/Canvas** renderers scale to 10k+ points but give dots, not titled boxes with kind
icons and edge verbs — the historian-facing idiom is the requirement, and the drill keeps the
visible set small enough that DOM cost never matters.

---

## Files created

| File | Role |
|------|------|
| `src/autopsy/web/static/vendor/drawflow.min.js` + `drawflow.min.css` | vendored renderer (offline, no CDN — matches how mermaid/htmx are vendored) |
| `src/autopsy/web/static/vendor/elk.bundled.js` | vendored layout engine (elkjs, layered left-to-right) |
| `src/autopsy/web/static/graph_viewer.js` | the viewer (IIFE, no build step): load JSON, drill open/close, ELK layout → Drawflow draw, edge-label overlay, selection detail |
| `src/autopsy/web/static/graph_viewer.css` | self-contained dark styling for the 3-pane shell |
| `src/autopsy/web/templates/graph.html` | the standalone viewer page (left = controls, centre = flow canvas, right = detail) |
| `src/autopsy/web/graph_adapter.py` | **KB→JSON adapter** (`graph_json_from_report`) + **synthetic sample generator** (`sample_graph`) + CLI |
| `src/autopsy/web/routes/pages.py` | the two viewer routes (below) |

### Routes

- `GET /ui/jobs/{id}/graph` — the viewer **page** (standalone HTML, not an HTMX fragment).
- `GET /ui/jobs/{id}/graph.json` — the **data** (flat `{nodes, edges, meta}`).
  `id='sample'` always returns synthetic data; `?n=<count>` sets sample size for scale testing.

### Data contract

```jsonc
{
  "nodes": [{ "id", "label", "kind", "source_kind", "graph", "weight", "important", "detail" }],
  "edges": [{ "src", "dst", "label", "mechanism", "trigger", "kind", "tier", "detail" }],
  "meta":  { "job_id", "source": "report|sample|empty", "counts": { "nodes", "edges" } }
}
```
`source_kind` ∈ `original | decompiled`. `graph` ∈ `run | behavior | causal | cluster` (which of the
three graphs a node/edge came from). The viewer maps kinds → historian words/icons/colours and
mechanisms/triggers → plain-language wire labels straight off the data — no server round-trip.

---

## Demo (local, offline)

```bash
cd /x/coding/01-zkm/vmctl/artwork-autopsy   # (or this worktree)
PYTHONPATH=src python3 -m uvicorn --factory autopsy.api:create_app --host 127.0.0.1 --port 8791
# then open:
#   http://127.0.0.1:8791/ui/jobs/sample/graph          -> ~900 nodes / ~3300 edges
#   http://127.0.0.1:8791/ui/jobs/sample/graph.json?n=2000   (stress the layout)
```

Dump a standalone sample dataset (no server):

```bash
PYTHONPATH=src python3 -m autopsy.web.graph_adapter --nodes 1200 --seed 7 > sample-graph.json
```

**Interactions:** the flow starts at the entry and reads left → right. Scroll = zoom (anchored
under the cursor), drag the background = pan, drag a box = move it (wire labels follow),
**`+N` on a box** = open what it touches (`−` re-collapses), **click a box** = the right pane shows
its detail ("does" list = outgoing `on trigger · verb → target` edges, plus the node's `detail`
fields). Toolbar: *Fit*, zoom in/out, *Reset drill* (back to the auto-expanded opening view).

---

## Integration seam — where the REAL KB graph plugs in

The seam is one function and one route branch; the pipeline **already persists** the manifest the
adapter needs, so wiring is: **route → adapter → viewer**.

**Route** (`src/autopsy/web/routes/pages.py`, `ui_job_graph_json`): for a real `job_id` it reads the
job's report artifacts from disk (`_artifacts_from_disk` → `kb.manifest`) and, when present, feeds
that manifest through the adapter. It falls back to the synthetic sample only when there's no
manifest yet or `id='sample'`.

```
TODO(pipeline): drop the sample fallback once every finished job persists a manifest.
```

**Adapter** (`src/autopsy/web/graph_adapter.py`, `graph_json_from_report`): validates the manifest
as an `IntakeReport` and merges its three graphs. Exact field mapping (grep `# KB SEAM`):

- **Run-graph** (`IntakeReport.run_graph`, `_run_graph_part`):
  `GraphNode.id → id`, `.role → kind`, `.label → label`, PageRank `.rank → weight`,
  `.important → important`, `.digest`/`.confidence_tier`/`.incomplete → detail`;
  `GraphEdge.relation → mechanism` + `label` (structural edges carry no `trigger`),
  `.evidence → detail`, `.confidence_tier → tier`. `__`-prefixed layout anchors are dropped.
- **Behavior-map** (`IntakeReport.behavior_map`, `_behavior_part`):
  `BehaviorNode.kind → kind` (semantic kinds, distinct from run roles), `.summary/.layer/
  .confidence → detail`; `BehaviorEdge.relation → mechanism` + `label`, `.summary/.evidence → detail`.
- **Invocation-causality** (`IntakeReport.findings` where `detail['via']=='seam-causal'`,
  `_causal_part`) — the same extraction `domain/graph_dot.causal_graph_dot` does for the static SVG,
  but **uncapped**:
  `finding.target_path` (or `detail['invoker_site']`) → `file:<basename>` invoker node;
  `detail['seam']` → `file:<basename>` seam node, **unless** `detail['host']` is set → `endpoint:<host>`;
  `detail['trigger'] → edge.trigger`, `detail['mechanism'] → edge.mechanism`.

- **`source_kind` (original|decompiled)** — there is **no first-class field** today; `_node_source_kind`
  derives it from provenance `technique`/`location` (decompiler output lands under
  `analysis/<runtime>/` via `*decompile*`/`prays`/`ghidra`). **Replace this heuristic with a direct
  read** when the pipeline grows an explicit `source_kind` column on `GraphNode` — that is the one
  place the model should be extended for the viewer.

The adapter is degrade-safe: a malformed/empty manifest yields an empty graph (route → sample),
never a 500. Verified against a hand-built `IntakeReport` (run-graph entry/config nodes + two
seam-causal findings): produced 6 nodes / 3 edges with `params.txt` correctly tagged `decompiled`
and the `http-get·cron` causal edge to `endpoint:ads.geocities.com`.

---

## What is stubbed / not done (intentionally)

- **No pipeline wiring.** The real path works when a job has artifacts on disk, but the demo relies
  on the synthetic sample; the sample fallback is a stub with the TODO above.
- **`source_kind` is heuristic** (provenance sniff), pending a first-class field.
- **Density control is the drill only** (`+N`/`−` per box, `HARD_MAX` ceiling). No filter chips by
  kind/mechanism/trigger and no folder collapse — obvious next controls if the drill isn't enough.
- **No shared nav** from the report/job views into the viewer yet (add a `…/graph` link).
