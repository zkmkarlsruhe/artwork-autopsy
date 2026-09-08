"""Standalone, offline HTML report — the researcher-facing deliverable that RENDERS the graphs.

The KB docs (``kb/75-behavior-map.md`` …) carry the Mermaid diagrams as fenced source; Outline
turns them into pictures, but a researcher opening the artwork drive gets raw fences. This renders a
single ``analysis/report.html`` that draws the behavior map + run graph as PRE-RENDERED pictures:
the graphs are laid out server-side by Graphviz (``dot``) into scalable, zoomable SVG that is
embedded straight into the page. No client-side mermaid, no CDN, no network, no live layout of a
100-edge hairball in the browser — it opens crisp on an air-gapped box.

When ``dot`` is unavailable the report degrades to the DOT source in a collapsible block (the
picture is a nice-to-have; the manifest is the record).

Pure (no framework, no I/O beyond the ``dot`` subprocess in :mod:`autopsy.report.svg_render`):
``render_report_html`` takes the composed artifacts and returns a string. The byte-writing (this
file) lives in ``artifacts.py``.
"""

from __future__ import annotations

import html
import re
from typing import Any

from autopsy.domain.graph_dot import (
    behavior_map_dot,
    behavior_map_legend_html,
    behaviour_rows,
    causal_edge_count,
    causal_graph_dot,
    folded_copies,
    run_graph_dot,
    run_graph_legend_html,
)
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import KBBundle
from autopsy.domain.phases.gates import (
    endpoint_discount_reason,
    runtime_provisioning_hosts,
)
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.summary import (
    ReportSummary,
    behavior_map_reading,
    build_report_summary,
    run_graph_reading,
)
from autopsy.report.svg_render import render_dot_svg
from autopsy.textutil import readable_text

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


#: Extra marker note appended to each graph's "how to read this", per graph type (plain language).
_RUN_MARKERS = (
    "A bold outline and a <code>*</code> mark a file we think is especially worth a close look."
)
_BEHAVIOR_MARKERS = (
    "An <code>!</code> means we actually saw the work do this while it ran; "
    "a <code>?</code> means the evidence disagreed and the point is unresolved."
)


def _graph_figure(
    reading: str,
    how_to_read: str,
    legend_html: str,
    dot_src: str,
    *,
    caption: str,
    source_label: str,
) -> str:
    """A figure block: a plain-language reading, the pre-rendered SVG, a visual legend + how-to-read,
    and the collapsible DOT source.

    ``reading`` is the per-artwork narration; ``legend_html`` the colour/shape/line swatches. Falls
    back to just the DOT source when ``dot`` is unavailable (the SVG is a nice-to-have)."""
    svg = render_dot_svg(dot_src)
    body = (
        f'  <div class="graph-wrap">{svg}</div>\n'
        if svg
        else '  <p class="muted">Graph image unavailable (Graphviz <code>dot</code> not found) '
        "— the DOT source is below.</p>\n"
    )
    reading_html = f'  <p class="graph-reading">{_inline(reading)}</p>\n' if reading else ""
    return (
        '<figure class="diagram">\n'
        f"  <figcaption>{caption}</figcaption>\n"
        f"{reading_html}"
        f"{body}"
        f'  <details class="graph-key" open><summary>How to read this graph</summary>\n'
        f"    {legend_html}\n"
        f'    <p class="muted">{how_to_read}</p>\n'
        "  </details>\n"
        f'  <details class="graph-src"><summary>{html.escape(source_label)} (Graphviz DOT)</summary>'
        f"<pre>{html.escape(dot_src)}</pre></details>\n"
        "</figure>"
    )


def _folded_copies_html(graph: Any) -> str:
    """A plain-language list of the byte-identical copy sets merged in the run graph (or '')."""
    sets = folded_copies(graph)
    if not sets:
        return ""
    rows = [
        f"<li><code>{html.escape(name)}</code> &mdash; the same file in "
        f"{len(folders)} folders: {', '.join(f'<code>{html.escape(f)}</code>' for f in folders)}</li>"
        for name, folders in sets
    ]
    return (
        '<details class="folded-copies"><summary>Identical copies merged in the graph '
        f"({len(sets)})</summary>"
        + _help(
            "These files are byte-for-byte identical copies kept in several folders. The graph shows "
            "each set as one box to avoid clutter; every location is listed here."
        )
        + "<ul>"
        + "".join(rows)
        + "</ul></details>"
    )


def _help(text: str) -> str:
    """A one-line, static explainer lead-in describing WHAT a section shows + HOW to read it.

    Deterministic help text keyed to the section TYPE (never per-artwork data) — it tells a
    researcher who has never seen the tool what they are looking at."""
    return f'<p class="section-help">{text}</p>'


_ARTIST_HAND_TITLES = {
    "description": "Behaviour descriptions (the artist&rsquo;s own)",
    "comment": "Comments in the code",
    "copyright": "Authorship / copyright",
    "contact": "Contact / URLs",
}


def _scripts_html(kb: Any) -> str:
    """CAST & SCRIPTS section — every Lingo cast member the decompiler recovered, listed by the name
    the ARTIST gave it. For a work whose scripts are named descriptively (often the clearest window
    into how the author conceived the piece — e.g. a Japanese-Director work's ``ネットからテキストを
    読みこむ`` / "read text from the net"), this authored-naming layer is otherwise buried in the
    graph. Deterministic; omitted when there is no ProjectorRays script inventory."""
    inv = next(
        (
            f
            for f in kb.findings
            if f.kind == "dependency" and (f.detail or {}).get("via") == "projectorrays-scripts"
        ),
        None,
    )
    scripts = list((inv.detail or {}).get("scripts") or []) if inv else []
    if not scripts:
        return ""
    parts = [
        '<section class="scripts"><h3>Cast &amp; scripts (the author&rsquo;s naming)</h3>',
        _help(
            "Every Lingo cast member recovered by the decompiler, listed by the name the ARTIST gave "
            "it &mdash; often the clearest window into how the author organised the work. The "
            "recovered <code>.ls</code> source is linked under Decompiled sources."
        ),
        "<table><tr><th>cast</th><th>script</th><th>name (author)</th><th>handlers</th></tr>",
    ]
    for s in scripts[:400]:
        cast = html.escape(readable_text(str(s.get("cast", "") or "")))
        typ = f"{s.get('script_type', 'Script')} {s.get('member', '')}".strip()
        name = html.escape(readable_text(str(s.get("name", "") or ""))) or "&mdash;"
        handlers = ", ".join(html.escape(str(h)) for h in (s.get("handlers") or [])[:8])
        parts.append(
            f"<tr><td>{cast}</td><td>{html.escape(typ)}</td><td>{name}</td>"
            f'<td class="muted">{handlers}</td></tr>'
        )
    if len(scripts) > 400:
        parts.append(f'<tr><td colspan="4" class="muted">… and {len(scripts) - 400} more</td></tr>')
    parts.append("</table></section>")
    return "\n".join(parts)


def _artist_hand_html(kb: Any) -> str:
    """The ARTIST'S HAND section — the art-historian layer surfaced IN the report (not just a side
    doc): the artist's own words harvested verbatim from the source. Omitted when nothing was
    harvested (keeps the report lean, like the behaviours section). Names run through
    ``readable_text`` so a Shift-JIS / MacRoman source path reads correctly."""
    notes = [f for f in kb.findings if f.kind == "artist-note"]
    if not notes:
        return ""
    by_kind: dict[str, list[Any]] = {}
    for f in notes:
        by_kind.setdefault(str(f.detail.get("note_kind", "note")), []).append(f)
    parts = [
        '<section class="artist-hand"><h3>The artist&rsquo;s hand</h3>',
        _help(
            "The artist&rsquo;s own words, harvested verbatim from the source &mdash; code comments, "
            "authorship / copyright strings, contact URLs. Raw evidence for an art-historical "
            "reading; not interpreted."
        ),
    ]
    for kind in ("description", "comment", "copyright", "contact"):
        rows = by_kind.get(kind)
        if not rows:
            continue
        parts.append(f"<h4>{_ARTIST_HAND_TITLES.get(kind, kind)} ({len(rows)})</h4>\n<ul>")
        for f in rows[:60]:
            text = readable_text(str(f.detail.get("text", "")).replace("\n", " "))
            # WHERE the note was surfaced: prefer the decompiler's per-MEMBER provenance
            # (``source_file`` = the actual .ls/.java/… script) over the finding's ``target_path``
            # (the parent artifact, e.g. the .dcr) — else a description loses which script it documents.
            # ``<artifact>::`` is the transport prefix; drop it for a readable location.
            src = readable_text(str(f.detail.get("source_file") or f.target_path or ""))
            if "::" in src:
                src = src.split("::", 1)[1]
            # An LLM plain-English translation (the verbatim ORIGINAL above stays the record) —
            # explicitly hinted so it is never mistaken for the artist's literal words.
            translation = str(f.detail.get("translation", "")).strip()
            trans_html = (
                f'<div class="muted translation"><em>LLM translation:</em> '
                f"{html.escape(translation.replace(chr(10), ' '))}</div>"
                if translation
                else ""
            )
            parts.append(
                f"<li>{html.escape(text)} "
                f'<span class="muted">&mdash; <code>{html.escape(src)}</code></span>'
                f"{trans_html}</li>"
            )
        if len(rows) > 60:
            parts.append(f'<li class="muted">&hellip; and {len(rows) - 60} more</li>')
        parts.append("</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _summary_html(s: ReportSummary) -> str:
    """The ~10-second researcher read at the very top of the report (see :mod:`autopsy.domain.summary`).

    Assembled deterministically from already-produced manifest fields — no fabrication. Leads with
    what the work IS, then what it needs / how it behaves / what it reaches, and closes on the honest
    uncertainty statement + verdict (the part a born-digital autopsy must not bury)."""
    rows: list[str] = ['<section class="summary"><h3>At a glance</h3>']
    if s.headline:
        kind = f' <span class="muted">({_inline(s.work_kind)})</span>' if s.work_kind else ""
        rows.append(f'<p class="headline">{_inline(s.headline)}{kind}</p>')
    facts: list[str] = []
    need = ", ".join(s.runtimes) if s.runtimes else ""
    if s.host or need:
        parts = " on ".join(p for p in (need, s.host) if p)
        facts.append(f"<b>Runs on:</b> {_inline(parts)}")
    if s.behaviours:
        facts.append("<b>What it does:</b> " + _inline("; ".join(s.behaviours)))
    if s.endpoints:
        eps = ", ".join(f"<code>{html.escape(u)}</code> ({_inline(st)})" for u, st in s.endpoints)
        more = f" (+{s.endpoints_overflow} more)" if s.endpoints_overflow else ""
        facts.append(f"<b>Contacts online:</b> {eps}{more}")
    if s.peripherals:
        facts.append("<b>Physical hardware:</b> " + _inline(", ".join(s.peripherals)))
    if s.dependencies:
        facts.append(f"<b>Extra files it needs (bundled with it):</b> {s.dependencies}")
    if facts:
        rows.append("<ul>" + "".join(f"<li>{f}</li>" for f in facts) + "</ul>")

    # The honest-uncertainty statement — always shown, even at high confidence.
    unc: list[str] = []
    state = (
        "complete"
        if s.complete
        else ("PARTIAL (composed from notes)" if s.partial else "incomplete")
    )
    cv = (
        f", {s.citations_valid} pieces of evidence checked" if s.citations_valid is not None else ""
    )
    unc.append(
        f"Confidence <b>{html.escape(s.confidence or '?')}</b> &middot; analysis {state}{cv}."
    )
    if s.hallucinated:
        unc.append(
            f"{len(s.hallucinated)} claim(s) the tool itself flagged as not backed by evidence "
            "&mdash; treat as unverified: "
            + "; ".join(f"<code>{html.escape(h)}</code>" for h in s.hallucinated)
        )
    if s.unknowns:
        items = "".join(f"<li>{_inline(u)}</li>" for u in s.unknowns)
        more = (
            f'<li class="muted">(+{s.unknowns_overflow} more)</li>' if s.unknowns_overflow else ""
        )
        unc.append(f"Open questions:<ul>{items}{more}</ul>")
    rows.append(
        '<div class="uncertainty"><b>What is uncertain</b>'
        + "".join(f"<p>{u}</p>" for u in unc)
        + "</div>"
    )
    if s.verdict:
        rows.append(f'<p class="verdict"><b>Verdict:</b> {_inline(s.verdict)}</p>')
    rows.append("</section>")
    return "\n".join(rows)


def _behaviours_html(bmap: Any) -> str:
    """The capability sentences folded OUT of the behavior graph — full prose the graph only tags."""
    rows = behaviour_rows(bmap)
    if not rows:
        return ""
    out = [
        '<details class="behaviours" open><summary>Behaviours (capabilities)</summary>',
        _help(
            "Each thing the work actually does, matched to the part of it responsible. "
            "<b>observed</b> says whether we saw it happen while the work ran, or worked it out "
            "from reading the files."
        ),
        "<table><tr><th>component</th><th>behaviour</th><th>observed</th></tr>",
    ]
    for comp, text, observed in rows:
        out.append(
            f"<tr><td>{_inline(comp) if comp else '—'}</td><td>{_inline(text)}</td>"
            f"<td>{'runtime' if observed else 'static'}</td></tr>"
        )
    out.append("</table></details>")
    return "\n".join(out)


def _investigation_html(kb: Any) -> str:
    """The analyst's deliverable: identification, component map, endpoints, honest unknowns."""
    inv = kb.investigation
    if inv is None:
        return ""
    parts: list[str] = ['<section class="investigation">', "<h3>Investigation (analyst)</h3>"]
    parts.append(
        _help(
            "What the analysis concluded this work is, the parts that make it run, and every place "
            "on the internet it tries to reach. Every claim points to the evidence behind it, and "
            "anything still uncertain is flagged."
        )
    )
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
        parts.append("<h4>Crucial parts</h4>")
        parts.append(
            _help(
                "The files that do the real work of the piece — each with its job, and where "
                "in the files that conclusion came from."
            )
        )
        parts.append("<table><tr><th>component</th><th>role</th><th>evidence</th></tr>")
        for c in inv.components:
            ev = "<br/>".join(f"<code>{html.escape(e)}</code>" for e in c.evidence[:4])
            summary = f" — {_inline(c.summary)}" if c.summary else ""
            parts.append(
                f"<tr><td>{_inline(c.name)}</td><td>{_inline(c.role)}{summary}</td><td>{ev}</td></tr>"
            )
        parts.append("</table>")
    all_eps = kb.layers.network.endpoints
    # Non-artwork endpoints are DEMOTED, not deleted: universal commodity infrastructure (OS/runtime
    # auto-update, PKI revocation, time-sync, XML/RDF namespace, telemetry) AND runtime provisioning
    # (the runtime fetching its own components — origin=runtime) both split into a "recorded, not
    # pursued" fold, so the judged-endpoints table shows only artwork-candidate traffic. Uses the SAME
    # discount predicate as the network-scope gate (single source of truth) so the two never disagree.
    runtime_hosts = runtime_provisioning_hosts(kb)
    _reason = {e.url: endpoint_discount_reason(e, runtime_hosts=runtime_hosts) for e in all_eps}
    eps = [e for e in all_eps if not _reason.get(e.url)]
    commodity_eps = [e for e in all_eps if _reason.get(e.url)]
    if eps:
        parts.append("<h4>Network endpoints (judged)</h4>")
        parts.append(
            _help(
                "Every address on the internet the work tries to contact. <b>origin</b> says "
                "whether the address belongs to the artwork itself or is just background noise "
                "from the software it uses; <b>status</b> says whether the address still works "
                "today; <b>handling</b> is how a future exhibition would keep it working "
                "(redirect it, fake a reply, or serve a saved copy)."
            )
        )
        parts.append(
            "<table><tr><th>endpoint</th><th>origin</th><th>status</th><th>handling</th></tr>"
        )
        for ep in eps:
            origin = getattr(ep, "origin", "") or "—"
            parts.append(
                f"<tr><td><code>{html.escape(ep.url)}</code></td><td>{_inline(origin)}</td>"
                f"<td>{_inline(ep.status)}</td><td>{_inline(ep.handling)}</td></tr>"
            )
        parts.append("</table>")
    if commodity_eps:
        parts.append("<h4>Infrastructure &amp; runtime plumbing (recorded, not pursued)</h4>")
        parts.append(
            _help(
                "Addresses that are universal background plumbing — the operating system or player "
                "updating itself, checking a certificate, syncing the clock, naming an XML format, or "
                "the runtime downloading its own components — the same for every artwork. Recorded for "
                "completeness, but not part of the work's own network behaviour, so a future exhibition "
                "can ignore them."
            )
        )
        parts.append("<table><tr><th>endpoint</th><th>what it is</th></tr>")
        for ep in commodity_eps:
            parts.append(
                f"<tr><td><code>{html.escape(ep.url)}</code></td>"
                f"<td>{_inline(_reason.get(ep.url, ''))}</td></tr>"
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
        rows.append(
            f'<li>{link} <span class="muted">({_inline(f.source_tool or f.kind)})</span></li>'
        )
    if not rows:
        return ""
    return (
        '<details class="sources"><summary>Decompiled / extracted sources</summary>'
        + _help(
            "Links to the readable code and files recovered from inside the work, for anyone who "
            "wants to look deeper."
        )
        + "<ul>"
        + "\n".join(rows)
        + "</ul></details>"
    )


def _runbook_html(runbook: Any, suggestions: Any) -> str:
    """Revival plan: base-VM pick, tools, ordered setup steps, verify list (collapsed)."""
    if runbook is None and suggestions is None:
        return ""
    parts: list[str] = [
        '<details class="runbook"><summary>Revival plan (runbook + suggestions)</summary>',
        _help(
            "A first plan for rebuilding a computer this work can run on again — which base "
            "system, which extra software, the setup steps, and the checks to confirm it works. "
            "A starting suggestion, to be tried and confirmed, not a guarantee."
        ),
    ]
    if suggestions is not None and suggestions.suggested_base_vm is not None:
        bv = suggestions.suggested_base_vm
        alts = (
            f" (alternatives: {', '.join(map(html.escape, bv.alternatives))})"
            if bv.alternatives
            else ""
        )
        parts.append(
            f"<p><b>Base VM:</b> <code>{html.escape(bv.pick)}</code>{alts}"
            f'<br/><span class="muted">{_inline(bv.rationale)}</span></p>'
        )
    if suggestions is not None and suggestions.suggested_tools:
        parts.append(
            "<p><b>Tools:</b> "
            + ", ".join(
                f"<code>{html.escape(t.tool_id)}</code>" for t in suggestions.suggested_tools
            )
            + "</p>"
        )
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
        '<details class="provenance"><summary>Provenance (phase trace)</summary>'
        + _help(
            "The order of steps the tool took to produce this analysis — a record of how these "
            "findings were reached."
        )
        + "<ol>"
        + "\n".join(f"<li>{_inline(p)}</li>" for p in kb.phase_trace)
        + "</ol></details>"
    )


def render_report_html(
    kb_bundle: KBBundle,
    *,
    runbook: Any = None,
    suggestions: Any = None,
    understand_md: str | None = None,
) -> str:
    """Render the standalone, offline report for ``kb_bundle`` (+ optional understand narration).

    Draws the behavior map and structural run graph as PRE-RENDERED Graphviz SVG (laid out
    server-side, embedded inline) and folds in the conservator narration. Nothing loads from the
    network; no client-side layout."""
    kb = kb_bundle.manifest
    title = kb.verdict or "Artwork autopsy report"
    job = kb.job_id or "artwork"

    bmap = kb.behavior_map
    behavior_fig = (
        _graph_figure(
            behavior_map_reading(kb),
            "Each shape is one part of the work; an arrow points from a part to what it uses. "
            "The key below explains the shapes, colours and arrows. "
            f"{_BEHAVIOR_MARKERS} The full technical detail is in the tables further down.",
            behavior_map_legend_html(bmap),
            behavior_map_dot(bmap),
            caption="What the work does — a map of its behaviour.",
            source_label="Behavior map source",
        )
        if bmap.nodes
        else '<p class="muted">No behaviour could be lifted (no entry point resolved).</p>'
    )
    graph = kb.run_graph
    # Canonical member identity for the causal SVG, so it agrees with the interactive viewer and never
    # false-merges two different files that share a basename (see unified_graph).
    causal_midx = MemberIndex(
        n.id for n in graph.nodes if n.role is not NodeRole.NETWORK and not n.id.startswith("__")
    )
    run_nodes = [n for n in graph.nodes if not n.id.startswith("__")]
    # Open by default when readable; huge graphs (WEB-JAVA-class) stay collapsed.
    run_open = " open" if len(run_nodes) <= 80 else ""
    run_fig = (
        f'<details class="diagram-run"{run_open}><summary>Structural run graph '
        f"({len(run_nodes)} nodes)</summary>\n"
        + _graph_figure(
            run_graph_reading(kb),
            "Each box is a file inside the work; an arrow points from a file to the other files it "
            "needs. The key below explains the shapes, colours and arrows. "
            f"{_RUN_MARKERS} Files in the same folder are grouped in a labelled box, and many "
            "near-identical data files are folded into one “N data files” box to keep the "
            "picture readable. Byte-identical copies of a file (the same file kept in several "
            "folders) are merged into one box marked “N identical copies”; files that share a name "
            "but differ in content are kept separate and marked “different version”, because they "
            "are genuinely different versions.",
            run_graph_legend_html(graph),
            run_graph_dot(graph),
            caption="How the files fit together — the work's internal structure.",
            source_label="Run graph source",
        )
        + _folded_copies_html(graph)
        + "\n</details>"
        if run_nodes
        else ""
    )
    causal_n = causal_edge_count(kb.findings)
    causal_fig = (
        f'<details class="diagram-run"{" open" if causal_n <= 60 else ""}><summary>'
        f"Invocation causality ({causal_n} seam-path{'s' if causal_n != 1 else ''}"
        f"{', showing 140' if causal_n > 140 else ''})</summary>\n"
        + _graph_figure(
            "The inner workings: for every boundary the work crosses — a URL it reaches, a file it "
            "hands off to — the static path that leads there. WHY it fires (the trigger: a page load, "
            "a click, a timeline frame), BY WHAT (the invoking script/scope), and HOW (the call "
            "mechanism, read straight from the decompiled/source code). Static analysis — dynamic and "
            "data-built paths are verified in rvmc.",
            "Blue box = the invoking scope; each arrow is one seam-path, labelled "
            "<b>trigger · mechanism</b>; a red ellipse is a network endpoint, a green box a bundled "
            "file the work reaches.",
            "",
            causal_graph_dot(kb.findings, cap=140, member_index=causal_midx),
            caption="Why / by-what / how — the work's invocation causality.",
            source_label="Causal graph source",
        )
        + "\n</details>"
        if causal_n
        else ""
    )
    behaviours_html = _behaviours_html(bmap) if bmap.nodes else ""
    summary_html = _summary_html(build_report_summary(kb))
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
  .summary {{ background: #fafbfc; border: 1px solid #e6e8eb; border-radius: 10px;
              padding: .8rem 1.1rem; margin: 1.2rem 0; }}
  .summary h3 {{ margin-top: 0; border: 0; padding: 0; font-size: 1rem; }}
  .summary .headline {{ font-size: 1.05rem; margin: .2rem 0 .5rem; }}
  .summary ul {{ margin: .3rem 0; padding-left: 1.2rem; }}
  .summary .uncertainty {{ background: #fff8ec; border-left: 3px solid #e0a83e;
                           padding: .5rem .8rem; border-radius: 0 8px 8px 0; margin: .7rem 0 .3rem; }}
  .summary .uncertainty p {{ margin: .3rem 0; }}
  .summary .verdict {{ margin: .5rem 0 0; }}
  figure.diagram {{ margin: 1rem 0; }}
  figure.diagram figcaption {{ color: #666; font-size: .88rem; margin-bottom: .4rem; }}
  /* Pre-rendered graph: scroll a big picture instead of squashing it; the SVG scales to fit. */
  .graph-wrap {{ background: #fff; border: 1px solid #eee; border-radius: 10px; padding: 1rem;
                 overflow: auto; max-height: 80vh; }}
  .graph-svg {{ display: block; margin: 0 auto; }}
  .section-help {{ color: #666; font-size: .86rem; margin: .1rem 0 .6rem; }}
  .graph-reading {{ font-size: .95rem; margin: .2rem 0 .6rem; }}
  details.graph-key {{ margin: .5rem 0 0; }}
  details.graph-key > summary {{ font-weight: 600; font-size: .88rem; color: #444; }}
  .graph-legend {{ display: flex; flex-wrap: wrap; gap: 1.2rem; margin: .4rem 0; }}
  .graph-legend .legend-col {{ display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }}
  .graph-legend .legend-title {{ font-weight: 600; font-size: .8rem; color: #555; margin-right: .2rem; }}
  .graph-legend .legend-item {{ display: inline-flex; align-items: center; gap: .25rem;
                                font-size: .8rem; color: #333; }}
  .graph-legend svg.swatch, .graph-legend svg.swatch-line {{ vertical-align: middle; }}
  details.graph-src {{ margin: .4rem 0 0; }}
  details.graph-src summary {{ font-weight: 400; color: #888; font-size: .85rem; }}
  details.graph-src pre {{ background: #f7f7f7; border: 1px solid #eee; border-radius: 6px;
                           padding: .6rem; overflow: auto; font-size: .8rem; }}
  details.diagram-run summary {{ cursor: pointer; color: #444; margin-top: 1rem; }}
  p.ai-built {{ border-left: 3px solid #d8b25a; background: #fdfaf3; padding: .7rem .9rem;
                margin: 1rem 0; font-size: .9rem; color: #4a4a4a; }}
</style>
</head>
<body>
  <h1>{_inline(title)}</h1>
  <p class="sub">Job <code>{html.escape(job)}</code> · confidence {
        html.escape(str(kb.confidence or "?"))
    }
     · rendered from the behavior map (understand-layer). Analysis-only — verify in rvmc.</p>
  <p class="ai-built">This analysis software was written by AI agents, directed by a conservator,
     because the alternative was no tool at all &mdash; media-art conservation has an enormous
     surface and a tiny workforce. Findings are extracted deterministically and carry their
     evidence, so every claim below can be checked against the artwork itself. A starting point for
     conservation work, never a verdict.</p>

  {summary_html}

  <h3>How it works together</h3>
  {
        _help(
            "Two pictures of the same work: what it <b>does</b> (its behaviour), and how its files "
            "<b>fit together</b> (its structure). Each comes with a plain-language description and a "
            "short guide to reading it &mdash; no technical background needed."
        )
    }
  {behavior_fig}
  {behaviours_html}
  {run_fig}
  {causal_fig}

  {_investigation_html(kb)}
  {understand_html}
  {_scripts_html(kb)}
  {_artist_hand_html(kb)}
  {_runbook_html(runbook, suggestions)}
  {_sources_html(kb)}
  {_provenance_html(kb)}
</body>
</html>
"""


__all__ = ["render_report_html"]
