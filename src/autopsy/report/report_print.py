"""The print twin of the technical annex — the HTML that :mod:`autopsy.report.pdf` lays out into
``report.pdf``.

Same content as ``report.html`` (it renders the SAME :func:`report_body` from the manifest), changed
only where paper differs from a screen:

- every collapsible block is expanded (a closed ``<details>`` would lose its content on paper);
- a table of contents with page numbers, running headers (job, work title, date) and page numbers;
- the sections only the web report card shows (entry point, the three layers, fidelity risks, the
  tool suggestions with their reasons) under "Record details";
- repeated per-file lines folded into one line with a count and examples; a long table prints its
  first rows and rides along whole as an attached CSV file (data, not reading matter);
- every graph gets its own page, sized to the graph and capped at A2, as vector SVG with selectable
  text and a legend; a graph too big to read whole is drawn in parts only (by connection or
  folder), its full source attached;
- the Graphviz sources ride inside the PDF as attached files (listed in an appendix), not as
  hundreds of printed pages.

Pure apart from the ``dot`` subprocess (via :mod:`autopsy.report.svg_render`) and reading the
Finder schematic PNGs; the PDF library lives in :mod:`autopsy.report.pdf`.
"""

from __future__ import annotations

import base64
import html
import re
from collections import Counter
from pathlib import Path
from typing import Any

from autopsy.domain.graph_dot import (
    _ENDPOINT_CLUSTER,
    _MAX_NODES,
    _parent_dir,
    behavior_map_dot,
    behavior_map_legend_html,
    causal_edge_count,
    causal_graph_dot,
    graph_parts,
    run_graph_dot,
    run_graph_legend_html,
)
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import KBBundle
from autopsy.domain.phases.gates import endpoint_discount_reason, runtime_provisioning_hosts
from autopsy.domain.runbook import _verify_text
from autopsy.domain.runtime_graph import NodeRole, RunGraph
from autopsy.report.report_html import REPORT_CSS, report_body, schematic_path, table_or_csv
from autopsy.report.researcher import fold_member_lines, members_note, work_title
from autopsy.report.svg_render import render_dot_svg
from autopsy.textutil import readable_text

#: Largest figure page: A2 (420 x 594 mm), portrait or landscape — the biggest sheet a plotter or
#: print shop takes and a screen can still page through. A bigger graph is scaled down to fit (it
#: stays vector, so zoom brings the labels back); a graph too big for that is drawn in parts.
_A2_SHORT, _A2_LONG = 1191.0, 1684.0
_MARGIN = 36.0
_A4_W, _A4_H = 595.0, 842.0
#: Room above a figure for its title, note and legend (wrapped legends need more on a narrow page).
_RESERVE_WIDE, _RESERVE_NARROW = 230.0, 360.0
#: Nodes from OTHER parts drawn on a part page for context (the busiest neighbours first).
_PART_NEIGHBOURS = 20
#: Seam-paths per causal-graph part page (the HTML report's inline cap).
_CAUSAL_PART = 140
#: Graphviz budget per figure: the full graph of a 2,000-node work lays out in ~10 s with the
#: large-graph settings; the whole export is bounded again by the caller.
_DOT_TIMEOUT_FULL, _DOT_TIMEOUT_PART = 240.0, 60.0
#: Finder schematics are 1:1 screen pixels; drawn 2x on paper, without smoothing.
_SCHEMATIC_SCALE = 2.0

_SVG_SIZE = re.compile(r'(<svg\b[^>]*?)\swidth="([\d.]+)pt"\s+height="([\d.]+)pt"')


def _css_str(text: str) -> str:
    """``text`` as a CSS string literal (running headers). ``<`` and ``>`` become CSS escapes: the
    text sits in a ``<style>`` raw-text element, where a record-controlled ``</style>`` would
    otherwise end the stylesheet and inject markup into the print document."""
    flat = " ".join(text.split())
    esc = flat.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\3c ").replace(">", "\\3e ")
    return f'"{esc}"'


class _Figures:
    """Collects the figure pages (each its own named @page, sized to the figure)."""

    def __init__(self) -> None:
        self.css: list[str] = []
        self.pages: list[str] = []
        self.sources: list[tuple[str, str]] = []
        #: graphs that got no page (layout failed or out of time) — named in the sources appendix
        self.missing: list[str] = []

    @staticmethod
    def fit(w: float, h: float, reserve: float) -> float:
        """Scale factor (<= 1) that fits a ``w`` x ``h`` drawing plus ``reserve`` on an A2 page,
        in the orientation that loses least."""
        inner = [(_A2_SHORT, _A2_LONG), (_A2_LONG, _A2_SHORT)]
        return min(
            1.0,
            max(min((pw - 2 * _MARGIN) / w, (ph - 2 * _MARGIN - reserve) / h) for pw, ph in inner),
        )

    def _page(self, title: str, note: str, legend: str, body: str, w: float, h: float) -> str:
        anchor = f"fig-{len(self.pages) + 1}"
        reserve = _RESERVE_WIDE if w + 2 * _MARGIN >= 1000 else _RESERVE_NARROW
        page_w = max(_A4_W, w + 2 * _MARGIN)
        page_h = max(_A4_H, h + 2 * _MARGIN + reserve)
        self.css.append(
            f"@page {anchor} {{ size: {page_w:.0f}pt {page_h:.0f}pt; margin: {_MARGIN:.0f}pt; }}"
        )
        self.pages.append(
            f'<section class="figpage" id="{anchor}" style="page: {anchor}">'
            f"<h3>Figure {len(self.pages) + 1}. {html.escape(title)}</h3>"
            + (f'<p class="muted">{note}</p>' if note else "")
            + (f'<div class="fig-legend">{legend}</div>' if legend else "")
            + f'<div class="fig">{body}</div></section>'
        )
        return anchor

    def attach(self, source_label: str, dot_src: str) -> None:
        """Attach a graph's source without drawing it (a full graph whose parts are drawn)."""
        self.sources.append((source_label, dot_src))

    def graph(
        self, title: str, note: str, legend: str, dot_src: str, *, large: bool, source_label: str
    ) -> str:
        """A graph page; returns its anchor, or ``""`` when the graph could not be laid out (no
        empty page — the source is still attached and the miss named in the appendix).
        ``large`` = huge-graph layout settings."""
        timeout = _DOT_TIMEOUT_FULL if large else _DOT_TIMEOUT_PART
        svg = render_dot_svg(dot_src, timeout=timeout, responsive=False, large=large)
        m = _SVG_SIZE.search(svg or "")
        self.sources.append((source_label, dot_src))
        if svg is None or m is None:
            self.missing.append(title)
            return ""
        w, h = float(m.group(2)), float(m.group(3))
        # the narrow (larger) reserve: _page picks the reserve from the SCALED width
        k = self.fit(w, h, _RESERVE_NARROW)
        if k < 1.0:
            note += (
                f" Scaled to {k:.0%} to fit an A2 page &mdash; it is vector, zoom in to read "
                "the labels."
            )
        # Keep the viewBox, set the drawn size: scaling an SVG this way keeps it vector.
        svg = (
            svg[: m.start()]
            + f'{m.group(1)} width="{w * k:.1f}pt" height="{h * k:.1f}pt"'
            + (svg[m.end() :])
        )
        return self._page(title, note, legend, svg, w * k, h * k)

    def image(self, title: str, png: bytes, w_px: int, h_px: int) -> str:
        w, h = w_px * _SCHEMATIC_SCALE, h_px * _SCHEMATIC_SCALE
        k = self.fit(w, h, _RESERVE_NARROW)
        data = base64.b64encode(png).decode()
        body = (
            f'<img alt="icon layout schematic" class="pixelated" '
            f'style="width:{w * k:.0f}pt;height:{h * k:.0f}pt" src="data:image/png;base64,{data}">'
        )
        note = (
            "The stored icons redrawn at their stored positions (screen pixels, drawn without "
            "smoothing so each pixel stays sharp when zoomed)."
        )
        return self._page(title, note, "", body, w * k, h * k)


def _with_neighbours(part: list[str], edges: list[tuple[str, str]]) -> tuple[set[str], int]:
    """``part`` plus its busiest neighbours from other parts (context); returns (ids, #outside)."""
    inside = set(part)
    deg: Counter[str] = Counter()
    for a, b in edges:
        if a in inside and b not in inside:
            deg[b] += 1
        elif b in inside and a not in inside:
            deg[a] += 1
    return inside | {n for n, _ in deg.most_common(_PART_NEIGHBOURS)}, len(deg)


def _part_note(i: int, n: int, size: int, outside: int, unit: str) -> str:
    extra = (
        f" Up to {_PART_NEIGHBOURS} of the {outside} connected {unit} from other parts are drawn "
        "for context."
        if outside
        else ""
    )
    return f"Part {i} of {n}: {size} {unit} of the full graph.{extra}"


def _behaviour_figures(figs: _Figures, kb: Any) -> str:
    bmap = kb.behavior_map
    if not bmap.nodes:
        return ""
    large = len(bmap.nodes) > _MAX_NODES
    if not large:
        return figs.graph(
            f"Behaviour map ({len(bmap.nodes)} nodes)",
            "What the work does: each shape is one part of the work; an arrow points from a part "
            "to what it uses.",
            behavior_map_legend_html(bmap),
            behavior_map_dot(bmap),
            large=False,
            source_label="Behavior map source (full)",
        )
    # Too big to read whole: drawn in parts only (the full graph is a hairball no page shows);
    # its source rides along as an attachment.
    figs.attach("Behavior map source (full)", behavior_map_dot(bmap))
    first = ""
    edges = [(e.src, e.dst) for e in bmap.edges]
    parts = graph_parts([n.id for n in bmap.nodes], edges)
    for i, part in enumerate(parts, 1):
        ids, outside = _with_neighbours(part, edges)
        sub = bmap.model_copy(
            update={
                "nodes": [n for n in bmap.nodes if n.id in ids],
                "edges": [e for e in bmap.edges if e.src in ids and e.dst in ids],
            }
        )
        anchor = figs.graph(
            f"Behaviour map — part {i} of {len(parts)}",
            _part_note(i, len(parts), len(part), outside, "nodes")
            + " Parts follow the connections: neighbours land on the same page.",
            behavior_map_legend_html(sub),
            behavior_map_dot(sub),
            large=False,
            source_label=f"Behavior map source (part {i})",
        )
        first = first or anchor
    return first


def _run_figures(figs: _Figures, kb: Any) -> str:
    graph: RunGraph = kb.run_graph
    real = [n for n in graph.nodes if not n.id.startswith("__")]
    if not real:
        return ""
    large = len(real) > _MAX_NODES
    if not large:
        return figs.graph(
            f"Run graph ({len(real)} nodes)",
            "How the files fit together: each box is a file inside the work; an arrow points from "
            "a file to the other files it needs. Files in the same folder share a labelled box.",
            run_graph_legend_html(graph, max_nodes=None),
            run_graph_dot(graph, max_nodes=None),
            large=False,
            source_label="Run graph source (full)",
        )
    figs.attach("Run graph source (full)", run_graph_dot(graph, max_nodes=None))
    first = ""
    role = {n.id: n.role for n in real}
    edges = [(e.src, e.dst) for e in graph.edges if e.src in role and e.dst in role]

    def _folder(node_id: str) -> str:
        return _ENDPOINT_CLUSTER if role[node_id] is NodeRole.NETWORK else _parent_dir(node_id)

    parts = graph_parts(list(role), edges, key=_folder)
    for i, part in enumerate(parts, 1):
        ids, outside = _with_neighbours(part, edges)
        sub = RunGraph(
            nodes=[n for n in real if n.id in ids],
            edges=[e for e in graph.edges if e.src in ids and e.dst in ids],
        )
        folders = sorted({_folder(x) for x in part})
        where = folders[0] if len(folders) == 1 else f"{folders[0]} … {folders[-1]}"
        anchor = figs.graph(
            f"Run graph — part {i} of {len(parts)}: {readable_text(where) or '(top level)'}",
            _part_note(i, len(parts), len(part), outside, "files")
            + " Parts follow the folders of the work.",
            run_graph_legend_html(sub, max_nodes=None, collapse_leaves=False),
            run_graph_dot(sub, max_nodes=None, collapse_leaves=False),
            large=False,
            source_label=f"Run graph source (part {i})",
        )
        first = first or anchor
    return first


def _causal_figures(figs: _Figures, kb: Any) -> str:
    n = causal_edge_count(kb.findings)
    if not n:
        return ""
    graph = kb.run_graph
    midx = MemberIndex(
        (x.id for x in graph.nodes if x.role is not NodeRole.NETWORK and not x.id.startswith("__")),
        aliases=graph.member_aliases(),
    )
    how = (
        "Blue box = the invoking scope; each arrow is one seam-path, labelled trigger · "
        "mechanism; a red ellipse is a network endpoint, another box a bundled file the work "
        "reaches."
    )
    full_dot = causal_graph_dot(kb.findings, cap=n, member_index=midx)
    if n <= _CAUSAL_PART:
        return figs.graph(
            f"Invocation causality ({n} seam-paths)",
            how,
            "",
            full_dot,
            large=False,
            source_label="Causal graph source (full)",
        )
    figs.attach("Causal graph source (full)", full_dot)
    first = ""
    offsets = range(0, n, _CAUSAL_PART)
    for i, off in enumerate(offsets, 1):
        dot = causal_graph_dot(kb.findings, cap=_CAUSAL_PART, offset=off, member_index=midx)
        if "->" not in dot:
            break  # the ranking dedups finer than the count — nothing left to draw
        anchor = figs.graph(
            f"Invocation causality — part {i} of {len(offsets)}",
            f"Seam-paths {off + 1} to {min(off + _CAUSAL_PART, n)}, in the report's ranking "
            "(file-to-file paths first, then the busiest hubs). " + how,
            "",
            dot,
            large=False,
            source_label=f"Causal graph source (part {i})",
        )
        first = first or anchor
    return first


def _finder_figures(figs: _Figures, kb: Any, base_dir: Path | None) -> None:
    for f in kb.findings:
        if f.kind != "finder-layout":
            continue
        src = schematic_path(f, base_dir)
        canvas = f.detail.get("schematic_canvas")
        if src is None or not (isinstance(canvas, list) and len(canvas) == 4):
            continue
        cov = f.detail.get("coverage")
        if isinstance(cov, (int, float)) and cov <= 0:
            continue  # icons cover nothing of the canvas: the page would be empty
        _t, _l, h_px, w_px = (int(v) for v in canvas)
        figs.image(f"Finder layer — {readable_text(f.summary)}", src.read_bytes(), w_px, h_px)


#: Files named per dependency row on paper (the attached CSV carries every one).
_NEEDS_SHOWN = 6


def _dep_cell(col: int, text: str) -> str:
    if col == 0:
        return f"<code>{html.escape(text)}</code>"
    if col == 1:
        needs = text.split(", ")
        more = (
            f" &hellip; and {len(needs) - _NEEDS_SHOWN} more" if len(needs) > _NEEDS_SHOWN else ""
        )
        return html.escape(", ".join(needs[:_NEEDS_SHOWN])) + more
    return html.escape(text)


def _record_html(kb: Any, runbook: Any, suggestions: Any, attach: list[tuple[str, str]]) -> str:
    """The record fields the web report card shows that ``report.html`` does not."""
    ep = kb.entry_point
    host, guest = kb.layers.host, kb.layers.guest
    out = ['<section class="record"><h2>Record details</h2>']
    out.append("<h3>Entry point</h3>")
    if ep is not None:
        out.append(
            f"<p><code>{html.escape(ep.path)}</code> &mdash; {html.escape(ep.kind)} "
            f"({html.escape(str(ep.authority))}, confidence {html.escape(str(ep.confidence))})</p>"
            + (f'<p class="muted">{html.escape(ep.evidence)}</p>' if ep.evidence else "")
        )
    else:
        out.append('<p class="muted">Unresolved.</p>')
    out.append("<h3>Host / machine</h3><ul>")
    for label, val in (
        ("Base OS", host.base_os),
        ("Work code arch", host.arch),
        ("Display", host.display),
        ("Resolution", host.resolution),
        ("Peripherals", ", ".join(host.peripherals)),
        ("Why this base VM", host.base_vm_rationale),
    ):
        out.append(f"<li>{label}: {html.escape(str(val or '?'))}</li>")
    out.append("</ul><h3>Guest / application</h3><ul>")
    out.append(f"<li>Runtime: {html.escape(', '.join(guest.runtime) or '?')}</li>")
    out.append(f"<li>Entry point: <code>{html.escape(guest.entry_point or '?')}</code></li></ul>")
    if guest.dependency_graph:
        deps = guest.dependency_graph
        status = Counter(d.status for d in deps)
        out.append(
            '<p class="section-help">Other files it needs &mdash; <b>closed</b>: present in the '
            "bundle; <b>open</b>: missing, must be found.</p>"
            f"<p>{len(deps)} file(s) with dependencies: "
            + ", ".join(f"{n} {html.escape(k)}" for k, n in status.most_common())
            + ".</p>"
        )
        out.append(
            table_or_csv(
                "dependencies",
                ["file", "needs", "status"],
                [[d.from_, ", ".join(d.needs), d.status] for d in deps],
                attach=attach,
                cell=_dep_cell,
                widths=["40%", "47%", "13%"],
                abridged=any(len(d.needs) > _NEEDS_SHOWN for d in deps),
            )
        )
    out.append(
        "<h3>Fidelity risks</h3>"
        '<p class="section-help">The parts of the experience most at risk of being lost or altered '
        "when the work moves to new hardware.</p>"
    )
    if kb.fidelity_risks:
        # One line per distinct risk: the property/note pair once (the catalog derives one from the
        # other), per-file repeats folded with their count, labelled by what backs it.
        by: dict[tuple[str, str], list[str]] = {}
        for fr in kb.fidelity_risks:
            key = (str(getattr(fr.layer, "value", fr.layer)), str(fr.basis))
            by.setdefault(key, []).append(_verify_text(fr.property, fr.note))
        basis_label = {"observed": "observed", "inferred": "inferred", "template": "template"}
        out.append("<ul>")
        for (layer, basis), texts in sorted(
            by.items(), key=lambda kv: (kv[0][1] == "template", kv[0])
        ):
            for text, members in fold_member_lines(texts):
                out.append(
                    f"<li>[{html.escape(layer)} &middot; {basis_label.get(basis, basis)}] "
                    f"{html.escape(text)}{members_note(members)}</li>"
                )
        out.append("</ul>")
    else:
        out.append('<p class="muted">None recorded.</p>')
    if suggestions is not None and suggestions.suggested_tools:
        out.append("<h3>Suggested tools</h3><ul>")
        for t in suggestions.suggested_tools:
            out.append(
                f"<li><code>{html.escape(t.tool_id)}</code> &mdash; {html.escape(t.why)} "
                f'<span class="muted">[{html.escape(t.match)}]</span></li>'
            )
        out.append("</ul>")
    notes = [s for s in (runbook.steps if runbook is not None else []) if s.note]
    if notes:
        out.append("<h3>Runbook step notes</h3><ul>")
        out.extend(
            f"<li>{html.escape(s.text)} &mdash; {html.escape(s.note or '')}</li>" for s in notes
        )
        out.append("</ul>")
    out.append("</section>")
    return "\n".join(out)


def _endpoints_appendix(kb: Any, attach: list[tuple[str, str]]) -> str:
    """Every endpoint, one row each — the body's table clusters them by URL template."""
    eps = kb.layers.network.endpoints
    if not eps:
        return ""
    hosts = runtime_provisioning_hosts(kb)
    rows = [
        [
            e.url,
            e.origin or "—",
            e.status,
            e.handling,
            endpoint_discount_reason(e, runtime_hosts=hosts) or "",
        ]
        for e in eps
    ]
    return (
        f'<section class="appendix"><h2>Appendix: all network endpoints ({len(eps)})</h2>'
        '<p class="section-help">Every address the work contacts, one row each (the investigation '
        "table above groups addresses that share a URL pattern). <b>not pursued</b> names the "
        "background plumbing a future exhibition can ignore.</p>"
        + table_or_csv(
            "network-endpoints",
            ["endpoint", "origin", "status", "handling", "not pursued"],
            rows,
            attach=attach,
            cell=lambda i, v: f"<code>{html.escape(v)}</code>" if i == 0 else html.escape(v),
            widths=["40%", "14%", "12%", "14%", "20%"],
        )
        + "</section>"
    )


def _attachment_name(label: str, taken: set[str]) -> str:
    ext = ".csv" if label.endswith(".csv") else ".dot"
    stem = re.sub(r"[^a-z0-9]+", "-", label.lower().removesuffix(ext)).strip("-") or "graph"
    name, n = f"{stem}{ext}", 2
    while name in taken:
        name, n = f"{stem}-{n}{ext}", n + 1
    taken.add(name)
    return name


def _sources_appendix(attachments: list[tuple[str, str]], missing: list[str]) -> str:
    """Graph sources and long tables are machine-readable data, not reading matter (a big graph's
    DOT or a 700-row table runs to hundreds of pages): they ride INSIDE the PDF as attached files;
    this lists them, and names any graph that could not be laid out."""
    if not attachments:
        return ""
    miss = (
        '<p class="section-help">Not drawn (the layout failed or ran out of time; the source is '
        "attached): " + "; ".join(html.escape(m) for m in missing) + ".</p>"
        if missing
        else ""
    )
    return (
        '<section class="appendix"><h2>Appendix: attached files</h2>'
        '<p class="section-help">Attached to this PDF (open the PDF viewer&rsquo;s attachments '
        "panel): the Graphviz DOT source of every graph, for re-drawing it with any Graphviz "
        "tool, and every long table as CSV, for a spreadsheet.</p>"
        + miss
        + "<ul>"
        + "".join(
            f"<li><code>{html.escape(name)}</code> ({len(src.splitlines())} lines)</li>"
            for name, src in attachments
        )
        + "</ul></section>"
    )


_DETAILS_OPEN = re.compile(r"<details\b([^>]*)>\s*<summary>(.*?)</summary>", re.DOTALL)
_CLASS = re.compile(r'class="([^"]*)"')
_TABLE_HEAD = re.compile(r"<table>(\s*)<tr>(\s*<th>.*?</tr>)", re.DOTALL)
_HEADING = re.compile(r"<h([23])((?:\s[^>]*)?)>(.*?)</h\1>", re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
#: Graphviz numbers its SVG elements (``node1``, ``edge1``, ``graph0``…) per graph; with dozens of
#: graphs in one document those ids collide and would each become a PDF named destination.
_DOT_IDS = re.compile(r'\sid="(?:a_)?(?:node|edge|graph|clust)\d+"')


def _expand(body: str) -> str:
    """Paper has no disclosure widgets: every ``<details>`` becomes an open block whose summary is a
    heading (so it lands in the contents), and header rows repeat on every page of a long table."""

    def _block(m: re.Match[str]) -> str:
        cm = _CLASS.search(m.group(1))
        cls = cm.group(1) if cm else ""
        if "graph-key" in cls:
            return f'<div class="{cls}"><p class="key-title">{m.group(2)}</p>'
        return f'<div class="{cls}"><h3>{m.group(2)}</h3>'

    body = _DETAILS_OPEN.sub(_block, body).replace("</details>", "</div>")
    return _TABLE_HEAD.sub(r"<table>\1<thead><tr>\2</thead>", body)


def _with_toc(doc: str) -> tuple[str, str]:
    """Number every h2/h3 and build the contents list (page numbers via ``target-counter``)."""
    entries: list[str] = []

    def _anchor(m: re.Match[str]) -> str:
        level, attrs, inner = m.group(1), m.group(2) or "", m.group(3)
        anchor = f"sec-{len(entries) + 1}"
        text = " ".join(_TAG.sub("", inner).split())
        entries.append(f'<li class="toc-{level}"><a href="#{anchor}">{text}</a></li>')
        return f'<h{level} id="{anchor}"{attrs}>{inner}</h{level}>'

    doc = _HEADING.sub(_anchor, doc)
    toc = '<nav class="toc"><h2>Contents</h2><ul>' + "".join(entries) + "</ul></nav>"
    return doc, toc


def _print_css(job: str, title: str, date: str) -> str:
    short = title if len(title) <= 90 else title[:87] + "…"
    return f"""
  @page {{ size: A4; margin: 20mm 15mm 18mm;
    @top-left {{ content: {_css_str("Technical annex · job " + job)}; font-size: 7.5pt;
                 color: #777; }}
    @top-right {{ content: {_css_str(short)}; font-size: 7.5pt; color: #777; }}
    @bottom-left {{ content: {_css_str(date)}; font-size: 7.5pt; color: #777; }}
    @bottom-right {{ content: "page " counter(page) " of " counter(pages); font-size: 7.5pt;
                     color: #777; }} }}
  @page :first {{ @top-right {{ content: none; }} }}
  html {{ font-size: 9.5pt; }}
  body {{ font: 9.5pt/1.45 "DejaVu Sans", Helvetica, Arial, sans-serif; max-width: none;
         margin: 0; padding: 0; }}
  h1 {{ font-size: 16pt; }}
  h2 {{ font-size: 13pt; break-before: page; border-bottom: 1px solid #ccc; }}
  h3 {{ font-size: 11pt; break-after: avoid; }}
  table {{ width: 100%; }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; }}
  td, th {{ font-size: 8.5pt; overflow-wrap: break-word; }}
  code {{ overflow-wrap: anywhere; }}
  .graph-wrap {{ max-height: none; overflow: visible; padding: .4rem; }}
  .graph-wrap svg {{ max-height: 600pt; }}
  .key-title {{ font-weight: 600; font-size: 8.5pt; color: #444; margin: .3rem 0 0; }}
  .fig-ref a {{ color: #2a5db0; }}
  .fig-ref a::after {{ content: " (page " target-counter(attr(href), page) ")"; }}
  .toc ul {{ list-style: none; padding: 0; }}
  .toc li a {{ color: #1a1a1a; text-decoration: none; }}
  .toc li a::after {{ content: leader(".") target-counter(attr(href), page); }}
  .toc li.toc-3 {{ padding-left: 1.4em; font-size: 8.5pt; }}
  .figpage {{ break-before: page; }}
  .figpage h3 {{ margin-top: 0; border: 0; }}
  .figpage .fig svg, .figpage .fig img {{ display: block; }}
  img.pixelated {{ image-rendering: pixelated; }}
"""


def _system_figure(figs: _Figures, kb: Any) -> str:
    """The system graph (machines, devices, links) on its own vector page; ``""`` when there is none."""
    from autopsy.domain.system_graph import system_graph_dot

    dot = system_graph_dot(kb)
    if not dot:
        return ""
    return figs.graph(
        "The work as a system",
        "Computers, the devices their code drives, firmware and the links between machines; "
        "dashed = addressed by the code, not in the submitted files.",
        "",
        dot,
        large=False,
        source_label="System graph source",
    )


def render_report_print_html(
    kb_bundle: KBBundle,
    *,
    runbook: Any = None,
    suggestions: Any = None,
    understand_md: str | None = None,
    base_dir: Path | None = None,
    date: str = "",
) -> tuple[str, list[tuple[str, str]]]:
    """The complete print document for ``report.pdf`` (see the module docstring), and the files
    to attach to it: ``(name, text)`` — the Graphviz source of every graph."""
    kb = kb_bundle.manifest
    figs = _Figures()
    refs = {
        "behavior": _behaviour_figures(figs, kb),
        "run": _run_figures(figs, kb),
        "causal": _causal_figures(figs, kb),
        "system": _system_figure(figs, kb),
    }
    _finder_figures(figs, kb, base_dir)
    sources: list[tuple[str, str]] = []
    body = report_body(
        kb_bundle,
        runbook=runbook,
        suggestions=suggestions,
        understand_md=understand_md,
        sources=sources,
        fig_refs=refs,
        full=True,
        base_dir=base_dir,
    )
    figures = (
        '<section class="appendix"><h2>Figures</h2><p class="section-help">Every graph of the '
        "report on its own page, sized to the graph: vector drawings with real text, so zooming in "
        "never blurs and labels can be searched and copied. A graph too large to read on one page "
        "is also drawn in parts.</p>" + "".join(figs.pages) + "</section>"
        if figs.pages
        else ""
    )
    record = _record_html(kb, runbook, suggestions, sources)
    endpoints = _endpoints_appendix(kb, sources)
    taken: set[str] = set()
    attachments = [(_attachment_name(label, taken), src) for label, src in sources + figs.sources]
    content, toc = _with_toc(
        _DOT_IDS.sub(
            "",
            _expand(body)
            + record
            + figures
            + endpoints
            + _sources_appendix(attachments, figs.missing),
        )
    )
    # The title block (h1 + intro) stays on page 1 above the contents.
    split = content.find("</p>", content.find('class="ai-built"')) + len("</p>")
    job = kb.job_id or "artwork"
    title = work_title(kb)[0]
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(job)} — technical annex</title>
<style>
{REPORT_CSS}{_print_css(job, title, date)}{"".join(figs.css)}
</style>
</head>
<body>
{content[:split]}
{toc}
{content[split:]}
</body>
</html>
"""
    return doc, attachments


__all__ = ["render_report_print_html"]
