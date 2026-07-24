# runtime-modules-design.md — the `RuntimeModule` protocol, dispatch & composition

**Status:** design · **Date:** 2026-06-24 · **For:** `artwork-autopsy`
**Reads:** `runtime-catalog.yaml` (the module DATA) · **Companion:** `runtime-detection-design.md` (the layered detection ladder)

A runtime is not a passive catalog row — it is an **expert module** a dispatcher loads once detection fires. Each module bundles everything needed to *identify, analyse, and re-run* one runtime. The catalog is the data; this doc is the contract and the control flow.

---

## 1. The `RuntimeModule` protocol

Each `runtime-catalog.yaml` entry materialises as a `RuntimeModule`. The engine code is generic; the per-runtime behaviour is data. Conceptually (Python protocol shape — keep `domain/` framework-free):

```python
class RuntimeModule(Protocol):
    id: str                      # stable dispatch key (e.g. "director", "java")
    name: str
    aliases: list[str]           # declared-runtime routing targets
    layer: Layer                 # primary conservation layer (host/guest/network)

    def matches(self, member: FileNode, head: bytes, ctx: IntakeReport) -> Match | None:
        """Fire if THIS member is this runtime. Returns Match{layer_fired, confidence,
        evidence} or None. Layered: ext → magic → container → embedded-string (detection doc §2).
        Pure, deterministic, parse-never-execute."""

    analysis_plan: list[Step]    # runtime-specific deep-read: {tool, action, extract[]}
                                 # (Director→ProjectorRays/Lingo; Java→CFR; Flash→JPEXS;
                                 #  native→Ghidra; QuickTime→MP4Box/ffprobe atom+codec dump)
    env_recipe: list[Step]       # ORDERED runbook: base-OS(era) → install player → deps → config
                                 # ("modify the environment, not the art" — DESIGN §1A)
    re_runner: ReRunner          # {modern:[Ruffle/DirPlayer/X_ITE/CheerpJ/ScummVM…], original:[VM…]}
    fidelity_notes: list[Risk]   # identity-defining experiential risks for THIS runtime
    known_endpoints: list[Host]  # the runtime's known (dead) servers → network layer / proxy
```

`Match.confidence` and `Match.layer_fired` are exactly the layered ladder of the detection doc (container/magic = HIGH, extension-only = MEDIUM). The five payload fields (`analysis_plan`/`env_recipe`/`re_runner`/`fidelity_notes`/`known_endpoints`) are *data on the module* — the dispatcher reads them; it does not need per-module code.

The module is the single place that knows, for its runtime: how to *recognise* it, how to *crack it open*, how to *rebuild its environment*, what to *run it with*, what *breaks its identity*, and what *dead servers* it phoned home to. That co-location is the point — a conservator adds a new runtime by adding one catalog entry, not by touching the pipeline.

---

## 2. Dispatch flow

```
                 ┌─────────────────────────── DECLARED RUNTIME? ───────────────────────────┐
                 │  JobContext.runtime / KB description  →  match vs every module.aliases    │
                 │  (case-insensitive substring)                                            │
                 └──────────────┬───────────────────────────────────┬─────────────────────┘
                          hit (HUMAN authority)               miss (undeclared)
                                │                                   │
                  load that module DIRECTLY            ── AUTO-DETECT over all members ──
                  (detection still runs to                 for each member, each module:
                   CONFIRM/REFINE, never to                module.matches(member, head, ctx)
                   override unless a DETERMINISTIC          (layered: ext→magic→container→string)
                   byte signal contradicts)                       │
                                │                                  │
                                └──────────────┬───────────────────┘
                                               ▼
                              ╔════════════════════════════════════╗
                              ║   matched modules = {M1, M2, …}     ║   ← may be MANY (multi-runtime)
                              ╚════════════════════════════════════╝
                                               │
                          none matched ────────┤──────── one-or-more matched
                                ▼              │
                       load `_fallback`        ▼
                       (AI-assisted,    COMPOSE the matched modules (§3):
                        conf=LOW,         · union analysis_plans → the deep-read set
                        FLAG needs-human) · merge env_recipes in order → one runbook
                                          · combine fidelity_notes + known_endpoints
                                          · runtime nodes → guest.runtime + base_vm + suggestions
```

Key properties:

- **Declared-runtime is the common case for a known collection.** Most ZKM intakes arrive with a curator's note ("this is a Director piece") or a KB description; the dispatcher honours it as a `HUMAN`-authority prior and uses detection only to confirm/refine. **Undeclared works fall back to auto-detection** — the full layered ladder.
- **Precedence stays `DETERMINISTIC > HUMAN > LLM_FALLBACK`** (`model.Authority`). A declared "Flash" that the bytes prove is Director loses to the bytes (and the contradiction is surfaced as a finding, FITS-style — never silently resolved).
- **Detection never short-circuits across modules** — every module gets a chance to match each member, because multi-runtime is normal.

---

## 3. Multi-module composition (the heart of the refinement)

A single artwork routinely needs **several runtimes at once**:
- **A Java/QuickTime-for-Java (MRJ) work** = Java (`.jar`) + QuickTime (`.mov`).
- **A sample work** = HTML frameset + JavaScript + IE6 + Pulse3D plugin (the `web_html` module composing flash/java/vrml/pulse3d embeds).

The dispatcher loads **all** matching modules and composes their payloads into one coherent plan:

| Field | Composition rule |
|---|---|
| **analysis_plan** | **UNION** — every matched module's deep-read runs (JPEXS *and* CFR *and* MP4Box, as applicable). Dedup by `(tool, action)`. The web_html module additionally *delegates*: each plugin embed it enumerates loads that embed's module, whose analysis_plan joins the union. |
| **env_recipe** | **MERGE IN LAYER ORDER** (host → guest → network, the runbook's existing order). Host steps first (one base VM that satisfies the strictest era — a Java+QT work → a single Win-XP/7 VM; native_pe XP + dotnet Win7 → Win7). Then each module's guest install steps (install JRE **and** QuickTime; install all plugins). Then network steps (one wayback/pywb proxy covering the union of endpoints). Conflicting base-OS picks → take the **most specific / latest-required** and FLAG the tension. |
| **re_runner** | Collected per runtime node — the conservator sees the modern engine for each (Ruffle for the SWF, CheerpJ for the applet, ffmpeg/QuickTime7 for the .mov). A composite work may need a single host (period browser VM) that hosts all, OR per-component modern engines on a modern page — both offered. |
| **fidelity_notes** | **CONCATENATE**, tagged by layer — the union of every runtime's identity risks (Java AWT drift + QuickTime codec/gamma; or Director timing + CRT look). Feeds `IntakeReport.fidelity_risks`. |
| **known_endpoints** | **UNION**, deduped by host — one network layer / one proxy config covering java.com + apple SW-update + macromedia + the per-artwork page host. |

**Composition into the existing model:** each composed module upserts a `NodeRole.RUNTIME` node in the `RunGraph`; `domain/graph.project` already unions runtime nodes into `layers.guest.runtime`, so the multi-runtime list falls out for free. `_project_base_vm` takes the merged base_vm; `build_suggestions` emits one `ToolSuggestion` per runtime with its re_runner; fidelity/endpoint seeds flow into the existing `fidelity_risks`/`network` paths. The **merged env_recipe is rendered as the ordered `Runbook`** (host→guest→network `RunbookStep`s), with any unresolved composition tension as a `RunbookFlag`.

---

## 4. The web / HTML+JS (net.art) module — a first-class type

`web_html` is its own category, distinct from native/Director/Java *apps*: the work is a **period-browser composition**. It is also the canonical **composition hub** — its detection enumerates the page's plugin embeds and the dispatcher loads each embed's module:

- **`matches`:** HTML magic (`<!DOCTYPE html`/`<html`) + IE-era markers (`MSIE 6.0`, `document.all`, `ActiveXObject`, `<!--[if IE]>`).
- **`analysis_plan`:** parse HTML/frameset tree → enumerate `<applet>`/`<embed>`/`<object>` + JS-injected embeds → **map each to a runtime module** (Flash/Java/Director/VRML/QuickTime/Pulse3D) → scan `href`/`src`/`action`/`codebase`/XHR for external URLs (→ network layer).
- **`env_recipe`:** period browser VM (IE6/Netscape on Win-XP/9x) → install **every** enumerated plugin (the merged set from the composed modules) → stand up a **wayback / pywb serve-from-archive proxy** for the dead network layer, rewriting hostnames → open `index.html`. Modern alt: oldweb.today / Webrecorder replay.
- **`re_runner`:** oldweb.today + Webrecorder (period browser+plugins in-browser); or Ruffle/CheerpJ/X_ITE for individual embeds on a modern page.
- **`fidelity_notes`:** IE6 quirks-mode layout + proprietary DHTML (the broken-by-design layout may *be* the work); dead backend/counters/guestbooks; if any embedded runtime has no re-runner (Pulse3D), the page is incomplete → VM-only.
- **`known_endpoints`:** the per-artwork page host + linked sites + plugin auto-download gates — all dead → proxy.

This is how the open-world net.art tail is handled as composition rather than a single guess.

---

## 5. The generic / unknown fallback module (`_fallback`)

When **no concrete module's `matches` fires** (no ext/magic/container/string hit, no declared runtime), the dispatcher loads `_fallback` — the AI-driven, never-force-a-guess path that gracefully handles the open-world zoo tail:

- **analysis_plan:** magika/format-ID best-effort classify → `scan_strings` for embedded URLs/runtime hints → `analysis/fast` LLM proposes a hypothesis.
- **env_recipe:** **FLAG needs-human** (runtime unidentified). Record the strongest partial signal + the LLM hypothesis as a `Guess` (`verify_in_rvmc=true`). Suggest a generic period VM only if the AI inferred an era — never assert a `base_vm` with confidence.
- **authority = `LLM_FALLBACK`** (lowest precedence): a later deterministic byte signal or a human always overrides. The member becomes a flagged GUEST `Finding` + a `RunbookFlag`, **never a forced classification**.

This realises the charter's *flag-every-guess* + the playbook's graceful-degradation: the cheap AI reasons about the unknown, but the system never claims a runtime it can't prove, and the human stays in the loop for the genuinely novel work.

---

## 6. Why this shape

- **One expert per runtime, co-located.** Detection + cracking + rebuilding + re-running + fidelity + dead-servers live together, so the knowledge compounds and a new runtime is one data entry.
- **Multi-module composition is native**, because real artworks are multi-runtime (a Java/QuickTime work, a sample work) — the flat map could never express that.
- **Declared-runtime is first-class**, matching how a real collection arrives (curator/KB already knows) while keeping bytes as the override.
- **The fallback keeps the open world open** — the zoo tail degrades to flagged-needs-human, never to a confident wrong answer.
- **It projects into the model already built** (`RunGraph` → `layers.guest.runtime` / `suggestions.base_vm` / `Runbook` / `fidelity_risks` / `network`) — no new pipeline, just richer, correct, composable inputs.

(Sources for every module's detection bytes, tools, engines, endpoints, and fidelity claims are inline in `runtime-catalog.yaml` and consolidated in `runtime-detection-design.md` §6.)
