# Invocation causality — the "why / by-what / how" layer

Status: design + validated prototype (2026-08-01). Research-grounded (deep-research run
`wf_c2a0af87`, 27 sources / 24 confirmed claims / 1 refuted). **Not built into the pipeline yet.**

## 1. The problem, and the reframe

The run graph is **level 1: structure** — which files/components/endpoints exist and how they
*statically link* (`contains` / `imports` / `reads` / `connects` / `navigates`). It shows *that*
`furnit.swf` navigates to `16yahoo.html` and *that* the work reaches `FurnitureFind.com`. It does
**not** show the **causality**: *why* execution reaches a node, *what* invokes it, and *how* — the
trigger event, the invoking call-site, and the call mechanism.

For a conservator the inner workings are the point. "The SWF connects to yahoo" is inventory;
"*as the movie plays, each timeline frame `getUrl`s the next distress-search page — the ghost is
auto-typing into a search engine*" is the work.

**The reframe (marc, 2026-08-01):** do **not** render this as another graph. A per-call-site causal
graph combinatorially explodes for a complex work (thousands of frame/handler edges) and its
marginal gain over the structural graph is thin — you'd be drawing 120 edges to say "it's a
timeline." Instead, lift the causal facts into a **retrieval layer the analyst agent cites** — an
"inner voice" — so that when a researcher asks, *in the research frame*, "why does it hit yahoo? what
triggers that?" over the HITL chat, the agent answers with the grounded `trigger / invoker /
mechanism`, not a hand-wave. Causality becomes **feature-location Q&A**, not a diagram.

## 2. Research grounding

### It is a recognised, hard, *distinct* problem (CS)
Event-driven, framework-based programs (Flash/ActionScript, Director/Lingo — same class as Android
GUIs) **invert control**: the runtime, not a linear `main()`, invokes registered callbacks on
triggers (frame entry, clicks, clip events). Traditional whole-program CFG/dataflow "cannot be
directly used" and naive structural graphs "do not capture true invocation sequences" (ECOOP 2019
LIPIcs.ECOOP.2019.1; SOAP 2015 *Static Analysis for Android GUIs: Callbacks and Beyond*). Recovering
`trigger → handler → API call` is therefore a genuinely separate problem from structural linking.

### There is a ready representation that matches our triple
The **Callback Control-Flow Graph** (Yang et al., ICSE 2015 / IEEE 7194564) annotates each node as
`(handler h, widget v)` — "handler `h` ran due to an event on widget `v`" — and `(lifecycle l,
window w)`. The **Callback Control Flow Automaton** (Iowa State thesis / IEEE TSE 2019) is an EFSM
whose transitions carry guards for control transfer between callbacks. Our proposed edge annotation
`(invoker, trigger, mechanism)` **is** a CCFG-style annotation — adopt that model, don't invent one.

### The binding sites are already exposed by our own decompilers
FFDec/JPEXS surfaces the AS1/AS2 trigger→action binding sites directly, without executing:
`DoAction` (frame/timeline), `BUTTONCONDACTION` (`on(press/release)` button handlers),
`CLIPACTIONRECORD` (`onClipEvent`), plus a reconstructed per-script CFG and a `URLS.txt` report.
ProjectorRays restores editable Director/Lingo (frame scripts, sprite behaviours, handlers). So the
call-sites we **already decompile** carry the invoke data — this is a *lift*, not new RE.

### Conservation independently demands exactly this
Significant-properties research defines what to preserve as **behavioral conditions**, not a file
inventory — "object-only descriptions reveal little about the functioning of an artwork"; MoMA treats
documenting *how source code determines aesthetic behavior* as the core deliverable; code resituation
requires locating *which* code is defunct to reanimate it (Falcão; Engel — AIC EMG Review). A
code→behavior causal layer is the correct conservation deliverable, not a nice-to-have. (This is the
autopsy thesis: bound the work, subtract commodity, capture significant behavior.) — One adjacent
over-claim (that MoMA/NYU made static SE-analysis the *field-standard* conservation vehicle) was
**refuted 0-3** in verification; the sources support a behavior/significance *orientation*, not
endorsement of any toolchain.

### The honest static limit → rvmc handoff
Static recovery of callback control flow is provably **incomplete/unsound** for framework-induced
edges: undocumented callback edges were discoverable *only* by validating against real execution
traces (Verivita, ECOOP 2019 — "surprising unsoundnesses"). Some invocation causality —
framework-induced sequencing, data-dependent dispatch (a `getUrl` target built by string
concatenation), timeline races — is genuinely only recoverable dynamically. That is precisely the
existing **autopsy (static claims) → rvmc (dynamic verification)** boundary.

### Load-bearing caveat: AVM1/AVM2 split
FFDec's clean `DoAction`/`BUTTONCONDACTION`/`CLIPACTIONRECORD` trigger exposure is **AS1/AS2 only**.
AS3/AVM2 event binding via `addEventListener()` lives in DoABC bytecode and needs points-to/dataflow.
So the cheap, high-precision causal layer covers *older* Flash cleanly and **degrades for AS3** — but
the target corpus (2000s net.art: e-poltergeist 2002, most CYF Flash works) is AS1/AS2, so the easy
win lands exactly where the collection is.

## 3. What the prototype proved (e-poltergeist, Thomson & Craighead)

`/tmp/causal_extract.py` lifts `(invoker, trigger, mechanism, target, resolution)` from the JPEXS
decompile — pure parse, no execution. On e-poltergeist's 5 SWFs:

- **120 causal call-sites, 120 literal / 0 computed** — static-only fully covers this work; no rvmc
  handoff needed.
- **1 button:** `DefineButton2_3 · on(release) → getUrl("http://www.FurnitureFind.com", "_blank")`
  — the *why* behind the otherwise-mysterious FurnitureFind endpoint in the report.
- **119 timeline frames:** `frame_N · enterFrame → getUrl("<N>yahoo.html" | "movewin4.html")`, in
  frame order (47→movewin2, 57→1yahoo, 74→2yahoo, … 196→16yahoo). The work is a **self-playing
  timeline** that walks the browser through a scripted sequence of yahoo distress-searches — the
  ghost auto-typing "can anyone hear me" into a search engine. The structural graph showed the edges;
  only the causal lift shows they are **automatic and ordered**, which *is* the piece.

## 4. Design

### Extraction — AS1/AS2-first lift (deterministic, parse-only)
A reason-layer extractor over the existing decompile output (FFDec assets for Flash; ProjectorRays
Lingo for Director). Per call-site emit a `causal` finding:

```
detail = {
  invoker:    "furnit.swf :: DefineButton2_3",   # component + symbol
  site:       "DefineButton2_3" | "frame_57",     # binding site
  trigger:    "button:on(release)" | "timeline:enterFrame(57)" | "clip:onClipEvent(load)",
  mechanism:  "getUrl" | "loadMovie" | "loadVariables" | "fscommand" | "gotoAndPlay",
  target:     "http://www.FurnitureFind.com" | "16yahoo.html" | "<computed>",
  resolution: "literal" | "computed-unresolved" | "internal-frame",
}
```

Attach it to the *existing* `navigates`/`connects` edge (edges already carry `relation` + `evidence`
+ `confidence_tier`) as structured provenance — the edge stops being a flat "references filename"
string and gains why/by-what/how. **No new graph is rendered.**

### Consumption — the inner voice (the actual deliverable)
The causal findings are retrieval context for the analyst. When the researcher asks in the **research
frame** over the HITL chat ("why does it reach yahoo?", "what fires FurnitureFind?", "is this
user-driven or automatic?"), the analyst answers from the causal findings with citations:
> "Automatic. `furnit.swf` frame 57's `enterFrame` action `getUrl`s `1yahoo.html`; the timeline
> steps through 1→16yahoo.html as it plays. Only FurnitureFind is user-driven — button
> `DefineButton2_3` `on(release)`."

This is feature-location Q&A grounded in decompiled call-sites — high value, bounded cost (the facts
are already extracted; no combinatorial render).

### Boundary — what becomes an rvmc claim
`resolution: computed-unresolved` (target built by dataflow), AS3/AVM2 `addEventListener` bindings,
and framework-induced sequencing are emitted as **`causal-claim`** findings for rvmc to verify by
observation — never asserted. Parse-never-execute holds; the static/dynamic seam is unchanged.

## 5. Decision & scope

- **Ship:** the deterministic AS1/AS2 causal-lift → `causal` findings + edge annotation → analyst
  retrieval for research-frame Q&A. Bounded, high-signal, covers the collection's Flash era.
- **Defer:** any rendered causal graph. It spirals for complex works and adds little over the
  structural graph + the Q&A layer.
- **Hand to rvmc:** computed targets, AS3/AVM2 event binding, framework sequencing (as claims).
- **Generalises:** Director/Lingo (ProjectorRays handlers/behaviours), and the same edge-annotation
  target fits the code-semantics deep-read's dispatcher/exec sinks for PHP/JS/native.

Prototype: `/tmp/causal_extract.py`. Research: deep-research `wf_c2a0af87` (full report in the run
transcript). Open question the research flagged: no conservation-domain prior art has attempted a
formal trigger/invoker/mechanism causal representation for artworks — this layer is plausibly novel
in the preservation field, so it doubles as a research contribution.
