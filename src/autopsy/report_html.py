"""Standalone, offline HTML report — the researcher-facing deliverable that RENDERS the graphs.

The KB docs (``kb/75-behavior-map.md`` …) carry the Mermaid diagrams as fenced source; Outline
turns them into pictures, but a researcher opening the artwork drive gets raw fences. This renders a
single ``analysis/report.html`` that draws the behavior map + run graph as diagrams and shows the
conservator narration — using a LOCAL copy of mermaid (``analysis/vendor/mermaid.min.js``, written
alongside by :mod:`autopsy.artifacts`). No CDN, no network: it opens on an air-gapped box.

Pure (no framework, no I/O): ``render_report_html`` takes the composed artifacts and returns a
string. The byte-writing (this file + the vendored mermaid copy) lives in ``artifacts.py``.
"""

from __future__ import annotations

import html
import re
from typing import Any

from autopsy.domain.behavior import behavior_diagram_mermaid
from autopsy.domain.kb import run_diagram_mermaid
from autopsy.domain.model import KBBundle

#: Where the vendored mermaid lands relative to report.html (artifacts.py writes it there).
MERMAID_REL = "vendor/mermaid.min.js"

_INLINE_CODE_RE = re.compile(r"`([^`]+)`")


def _inline(text: str) -> str:
    """Escape HTML, then render `backtick` spans as ``<code>`` (the only inline markup we emit)."""
    parts: list[str] = []
    pos = 0
    for m in _INLINE_CODE_RE.finditer(text):
        parts.append(html.escape(text[pos : m.start()]))
        parts.append(f"<code>{html.escape(m.group(1))}</code>")
        pos = m.end()
    parts.append(html.escape(text[pos:]))
    return "".join(parts)


def _md_to_html(md: str) -> str:
    """Minimal markdown -> HTML for the understand narration (headings, bullets, paragraphs).

    Deliberately tiny + dependency-free — the understand doc is simple (``#``/``##`` headings,
    ``-`` bullets, ``_italic markers_`` we leave as-is, backtick code). Anything richer than that is
    not produced by ``render_understand_md``, so a full markdown engine would be dead weight."""
    out: list[str] = []
    para: list[str] = []
    bullets: list[str] = []

    def _flush_para() -> None:
        if para:
            out.append(f"<p>{' '.join(_inline(p) for p in para)}</p>")
            para.clear()

    def _flush_bullets() -> None:
        if bullets:
            out.append("<ul>" + "".join(f"<li>{_inline(b)}</li>" for b in bullets) + "</ul>")
            bullets.clear()

    for raw in md.splitlines():
        line = raw.rstrip()
        if not line.strip():
            _flush_para()
            _flush_bullets()
            continue
        if line.startswith(("# ", "## ", "### ")):
            _flush_para()
            _flush_bullets()
            level, text = line.split(" ", 1)
            tag = {"#": "h2", "##": "h3", "###": "h4"}[level]
            out.append(f"<{tag}>{_inline(text)}</{tag}>")
        elif line.lstrip().startswith("- "):
            _flush_para()
            bullets.append(line.lstrip()[2:])
        else:
            _flush_bullets()
            para.append(line.strip())
    _flush_para()
    _flush_bullets()
    return "\n".join(out)


def _diagram_figure(caption: str, mermaid_src: str) -> str:
    """A mermaid figure block (client-rendered from the local mermaid copy)."""
    return (
        '<figure class="diagram">\n'
        f"  <figcaption>{caption}</figcaption>\n"
        f'  <div class="mermaid">{html.escape(mermaid_src)}</div>\n'
        "</figure>"
    )


def _investigation_html(kb: Any) -> str:
    """The analyst's deliverable: identification, component map, endpoints, honest unknowns."""
    inv = kb.investigation
    if inv is None:
        return ""
    parts: list[str] = ['<section class="investigation">', "<h3>Investigation (analyst)</h3>"]
    meta = []
    if inv.what_it_is:
        meta.append(f"<p>{_inline(inv.what_it_is)}</p>")
    if inv.runtime:
        meta.append(f"<p><b>Runtime:</b> {_inline(inv.runtime)}</p>")
    g = inv.grounding or {}
    meta.append(
        f'<p class="muted">confidence {html.escape(str(inv.confidence.value if hasattr(inv.confidence, "value") else inv.confidence))}'
        f" · {'complete' if inv.complete else 'incomplete'}{' · PARTIAL (composed from notes)' if inv.partial else ''}"
        f" · citations ok {html.escape(str(g.get('citations_valid', '?')))}"
        f" / hallucinated {html.escape(str(len(g.get('citations_hallucinated') or [])))}</p>"
    )
    parts.extend(meta)
    if inv.components:
        parts.append("<h4>Crucial parts</h4>\n<table><tr><th>component</th><th>role</th><th>evidence</th></tr>")
        for c in inv.components:
            ev = "<br/>".join(f"<code>{html.escape(e)}</code>" for e in c.evidence[:4])
            summary = f" — {_inline(c.summary)}" if c.summary else ""
            parts.append(
                f"<tr><td>{_inline(c.name)}</td><td>{_inline(c.role)}{summary}</td><td>{ev}</td></tr>"
            )
        parts.append("</table>")
    eps = kb.layers.network.endpoints
    if eps:
        parts.append(
            "<h4>Network endpoints (judged)</h4>\n<table><tr><th>endpoint</th><th>origin</th>"
            "<th>status</th><th>handling</th></tr>"
        )
        for ep in eps:
            origin = getattr(ep, "origin", "") or "—"
            parts.append(
                f"<tr><td><code>{html.escape(ep.url)}</code></td><td>{_inline(origin)}</td>"
                f"<td>{_inline(ep.status)}</td><td>{_inline(ep.handling)}</td></tr>"
            )
        parts.append("</table>")
    if inv.unknowns:
        parts.append("<h4>Flagged unknowns</h4><ul>")
        parts.extend(f"<li>{_inline(u)}</li>" for u in inv.unknowns)
        parts.append("</ul>")
    if inv.unexplored:
        parts.append("<h4>Deliberately unexplored</h4><ul>")
        parts.extend(f"<li>{_inline(u)}</li>" for u in inv.unexplored)
        parts.append("</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _sources_html(kb: Any) -> str:
    """Links to the persisted decompiled-source trees (relative — report.html lives in analysis/)."""
    rows: list[str] = []
    seen: set[str] = set()
    for f in kb.findings:
        if f.kind not in ("decompile", "disasm", "artifact"):
            continue
        outdir = str(f.detail.get("outdir") or f.detail.get("report_path") or "")
        if not outdir or outdir in seen:
            continue
        seen.add(outdir)
        # host-absolute → relative to the analysis dir when possible (offline-portable link)
        rel = outdir.split("/analysis/", 1)[1] if "/analysis/" in outdir else None
        label = html.escape(rel or outdir)
        link = f'<a href="{html.escape(rel)}">{label}</a>' if rel else f"<code>{label}</code>"
        rows.append(f"<li>{link} <span class=\"muted\">({_inline(f.source_tool or f.kind)})</span></li>")
    if not rows:
        return ""
    return (
        '<details class="sources"><summary>Decompiled / extracted sources</summary><ul>'
        + "\n".join(rows)
        + "</ul></details>"
    )


def _runbook_html(runbook: Any, suggestions: Any) -> str:
    """Revival plan: base-VM pick, tools, ordered setup steps, verify list (collapsed)."""
    if runbook is None and suggestions is None:
        return ""
    parts: list[str] = ['<details class="runbook"><summary>Revival plan (runbook + suggestions)</summary>']
    if suggestions is not None and suggestions.suggested_base_vm is not None:
        bv = suggestions.suggested_base_vm
        alts = f" (alternatives: {', '.join(map(html.escape, bv.alternatives))})" if bv.alternatives else ""
        parts.append(
            f"<p><b>Base VM:</b> <code>{html.escape(bv.pick)}</code>{alts}"
            f'<br/><span class="muted">{_inline(bv.rationale)}</span></p>'
        )
    if suggestions is not None and suggestions.suggested_tools:
        parts.append("<p><b>Tools:</b> " + ", ".join(
            f"<code>{html.escape(t.tool_id)}</code>" for t in suggestions.suggested_tools
        ) + "</p>")
    if runbook is not None and runbook.steps:
        parts.append("<h4>Setup</h4><ol>")
        parts.extend(
            f"<li>[{html.escape(str(s.layer.value if hasattr(s.layer, 'value') else s.layer))}] "
            f"{_inline(s.text)}</li>"
            for s in runbook.steps
        )
        parts.append("</ol>")
    if runbook is not None and runbook.verify:
        parts.append("<h4>Verify in rvmc</h4><ul>")
        parts.extend(f"<li>{_inline(v.text)}</li>" for v in runbook.verify)
        parts.append("</ul>")
    parts.append("</details>")
    return "\n".join(parts)


def _provenance_html(kb: Any) -> str:
    """Phase trace — how this analysis was produced (collapsed)."""
    if not kb.phase_trace:
        return ""
    return (
        '<details class="provenance"><summary>Provenance (phase trace)</summary><ol>'
        + "\n".join(f"<li>{_inline(p)}</li>" for p in kb.phase_trace)
        + "</ol></details>"
    )


def render_report_html(
    kb_bundle: KBBundle,
    *,
    runbook: Any = None,
    suggestions: Any = None,
    understand_md: str | None = None,
    mermaid_rel: str = MERMAID_REL,
) -> str:
    """Render the standalone, offline report for ``kb_bundle`` (+ optional understand narration).

    Draws the behavior map and structural run graph as Mermaid diagrams and folds in the conservator
    narration. ``mermaid_rel`` is the LOCAL script path (relative to this file); nothing loads from
    the network."""
    kb = kb_bundle.manifest
    title = kb.verdict or "Artwork autopsy report"
    job = kb.job_id or "artwork"

    bmap = kb.behavior_map
    behavior_fig = (
        _diagram_figure(
            "Behavior map — components, behaviours, assets, endpoints "
            "(<code>!</code> = observed running, <code>?</code> = conflict).",
            behavior_diagram_mermaid(bmap),
        )
        if bmap.nodes
        else '<p class="muted">No behaviour could be lifted (no entry point resolved).</p>'
    )
    graph = kb.run_graph
    run_nodes = [n for n in graph.nodes if not n.id.startswith("__")]
    # Open by default when readable; huge graphs (WEB-JAVA-class) stay collapsed.
    run_open = " open" if len(run_nodes) <= 80 else ""
    run_fig = (
        f'<details class="diagram-run"{run_open}><summary>Structural run graph '
        f"({len(run_nodes)} nodes)</summary>\n"
        + _diagram_figure("Files/components and how they link.", run_diagram_mermaid(graph))
        + "\n</details>"
        if run_nodes
        else ""
    )
    understand_html = (
        f'<section class="understand">\n{_md_to_html(understand_md)}\n</section>'
        if understand_md
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(job)} — autopsy report</title>
<!-- Local mermaid (no CDN — opens offline / air-gapped). -->
<script src="{html.escape(mermaid_rel)}"></script>
<script>mermaid.initialize({{ startOnLoad: true, theme: "neutral", securityLevel: "loose" }});</script>
<style>
  :root {{ color-scheme: light; }}
  body {{ font: 15px/1.55 -apple-system, system-ui, sans-serif; max-width: 60rem;
         margin: 2rem auto; padding: 0 1.2rem; color: #1a1a1a; }}
  h1 {{ font-size: 1.5rem; margin-bottom: .2rem; }}
  h3 {{ margin-top: 2rem; border-bottom: 1px solid #eee; padding-bottom: .3rem; }}
  code {{ background: #f4f4f4; padding: .05rem .3rem; border-radius: 4px; font-size: .9em; }}
  .muted {{ color: #888; }}
  table {{ border-collapse: collapse; margin: .6rem 0; }}
  th, td {{ border: 1px solid #ddd; padding: .35rem .6rem; text-align: left;
            vertical-align: top; font-size: .92rem; }}
  th {{ background: #f7f7f7; }}
  details {{ margin: 1rem 0; }}
  details > summary {{ cursor: pointer; font-weight: 600; }}
  .sub {{ color: #666; margin-top: 0; }}
  figure.diagram {{ margin: 1rem 0; }}
  figure.diagram figcaption {{ color: #666; font-size: .88rem; margin-bottom: .4rem; }}
  .mermaid {{ background: #fff; border: 1px solid #eee; border-radius: 10px; padding: 1rem; }}
  details.diagram-run summary {{ cursor: pointer; color: #444; margin-top: 1rem; }}
</style>
</head>
<body>
  <h1>{_inline(title)}</h1>
  <p class="sub">Job <code>{html.escape(job)}</code> · confidence {html.escape(str(kb.confidence or "?"))}
     · rendered from the behavior map (understand-layer). Analysis-only — verify in rvmc.</p>

  <h3>How it works together</h3>
  {behavior_fig}
  {run_fig}

  {_investigation_html(kb)}
  {understand_html}
  {_runbook_html(runbook, suggestions)}
  {_sources_html(kb)}
  {_provenance_html(kb)}
</body>
</html>
"""


__all__ = ["MERMAID_REL", "render_report_html"]
