"""Lay out Graphviz DOT into an inline, responsive SVG — the impure step behind the report graphs.

The DOT source is produced purely by :mod:`autopsy.domain.graph_dot`; this adapter shells out to the
``dot`` binary (baked into the worker image) to lay it out server-side, once, at report-build time.
The result is embedded straight into the report HTML: scalable, crisp at any zoom, with selectable
text — no client-side mermaid, no CDN, no live layout of a 100-edge hairball in the browser.

Best-effort by contract: if ``dot`` is missing or errors, :func:`render_dot_svg` returns ``None`` and
the caller degrades to showing the DOT source in a collapsible block. A picture is a nice-to-have;
the machine-readable manifest is the record.
"""

from __future__ import annotations

import re
import shutil
import subprocess

#: The Graphviz layout binary. Present in the worker image (docker/Dockerfile apt list).
_DOT_BIN = "dot"

#: Strip the fixed pt width/height off the root <svg> so CSS controls the size and it scales to the
#: container; the viewBox stays, preserving aspect ratio. (Non-greedy, first tag only.)
_SVG_OPEN_RE = re.compile(r"<svg\b[^>]*>", re.IGNORECASE)
_WH_ATTR_RE = re.compile(r'\s(?:width|height)="[^"]*"', re.IGNORECASE)


def dot_available() -> bool:
    """Whether the ``dot`` binary is on PATH."""
    return shutil.which(_DOT_BIN) is not None


def _make_responsive(svg: str) -> str:
    """Drop the root <svg> fixed width/height and add a responsive style + class."""

    def _fix(m: re.Match[str]) -> str:
        tag = _WH_ATTR_RE.sub("", m.group(0))
        if "style=" not in tag:
            tag = tag[:-1] + ' style="max-width:100%;height:auto">'
        if "class=" not in tag:
            tag = tag[:4] + ' class="graph-svg"' + tag[4:]
        return tag

    return _SVG_OPEN_RE.sub(_fix, svg, count=1)


#: Layout knobs for a graph too big for the default settings (thousands of nodes): straight edges,
#: one network-simplex pass, cheap crossing minimisation. Measured on a 2,121-node / 8,615-edge run
#: graph: 79 s with the defaults, 9 s with these. The picture stays the same graph, just less pretty.
FAST_LAYOUT = (
    "-Gconcentrate=false",
    "-Gsplines=line",
    "-Gnslimit=1",
    "-Gnslimit1=1",
    "-Gmclimit=0.2",
    "-Gremincross=false",
)

#: ``unflatten`` staggers the leaves of a wide fan-out (one hub, thousands of children) over several
#: ranks, so the picture is not one 170,000-pt-tall column.
_UNFLATTEN = ("unflatten", "-f", "-l", "6", "-c", "40")


def render_dot_svg(
    dot_src: str,
    *,
    timeout: float = 20.0,
    responsive: bool = True,
    large: bool = False,
) -> str | None:
    """Lay ``dot_src`` out into an inline, responsive ``<svg>`` element, or ``None`` on any failure.

    The XML prolog + ``<!DOCTYPE>`` that ``dot -Tsvg`` emits are stripped so the SVG can be inlined
    directly in an HTML body. ``responsive=False`` keeps the natural pt width/height (a print page
    is sized to it); ``large`` applies :data:`FAST_LAYOUT` + ``unflatten`` for huge graphs."""
    if not dot_available():
        return None
    src = dot_src.encode("utf-8")
    try:
        if large and shutil.which(_UNFLATTEN[0]):
            src = subprocess.run(
                list(_UNFLATTEN), input=src, capture_output=True, timeout=timeout, check=True
            ).stdout
        proc = subprocess.run(
            [_DOT_BIN, "-Tsvg", *(FAST_LAYOUT if large else ())],
            input=src,
            capture_output=True,
            timeout=timeout,
            check=True,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    svg = proc.stdout.decode("utf-8", "replace")
    start = svg.find("<svg")
    if start == -1:
        return None
    return _make_responsive(svg[start:]) if responsive else svg[start:]


__all__ = ["dot_available", "render_dot_svg"]
