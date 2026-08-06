"""Persist a job's deliverables to disk — the write step the ports doc promised.

``domain/kb.py`` / ``domain/runbook.py`` compose everything in memory and the
callers were meant to write the bytes out; until now none did (the worker only
returned them into Redis). This adapter writes the full set into a job's
``Storage.reports_path`` — on an artwork drive that is ``<drive>/analysis/``:

    analysis/
      manifest.json       the IntakeReport (the machine-readable truth)
      behavior-map.json   the semantic behavior map (viewer/rvmc consume it standalone)
      understand.md       the conservator narration over the map (if supplied)
      runbook.json        env-construction steps + verify checks
      runbook.md          the same, rendered for humans
      suggestions.json    base-VM pick + tool set
      network-config.json the autopsy→rvmc transport handoff (schema 1)
      kb/00-overview.md … 75-behavior-map.md   the rendered KB docs
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import IntakeReport, KBBundle, Runbook, Suggestions
from autopsy.domain.network_profile import build_network_profile
from autopsy.domain.runbook import render_runbook_md
from autopsy.report.report_html import render_report_html


def utf8_safe(text: str) -> str:
    """Make ``text`` strictly UTF-8-encodable — lone surrogates become visible ``\\udcXX`` escapes.

    Member filenames with undecodable bytes (a Mac work's MacRoman/Shift-JIS names, smuggled into
    path strings via the OS ``surrogateescape`` handler) flow into findings and would otherwise
    crash every UTF-8 encode (atomic writes, ``model_dump_json``). The escape keeps the original
    byte visible in the record instead of silently dropping it.
    """
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def load_manifest(path: str | Path) -> IntakeReport:
    """Tolerant manifest re-reader — the ONLY correct way to load a written manifest.json.

    Surrogate-carrying member names serialize as lone ``\\ud`` escapes; pydantic_core's strict
    ``model_validate_json`` refuses those while Python's ``json.loads`` accepts them. Route
    through ``json.loads`` → ``model_validate`` so every written manifest round-trips.
    """
    return IntakeReport.model_validate(json.loads(Path(path).read_text()))


def _model_json(model: Any) -> str:
    """``model_dump_json`` that survives surrogate-carrying strings (see :func:`utf8_safe`)."""
    return json.dumps(model.model_dump(mode="json"), indent=2, ensure_ascii=False, default=str)


def write_artifacts(
    dest: str | Path,
    kb_bundle: KBBundle,
    runbook: Runbook,
    suggestions: Suggestions,
    *,
    understand_md: str | None = None,
) -> list[str]:
    """Write the deliverables into ``dest``; returns the relative paths written.
    Overwrites (a re-run supersedes the previous analysis).

    The behavior map rides in ``kb_bundle.manifest.behavior_map`` and is ALSO written standalone as
    ``behavior-map.json`` (the viewer/rvmc consume it alone — understand-layer). ``understand_md``,
    when supplied by the composing caller (which runs the ``Understander``), is written to
    ``understand.md`` (its ``kb/70-understand.md`` twin rides in ``kb_bundle.docs``)."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    def _write(rel: str, text: str) -> None:
        # Atomic (temp + os.replace): a crash mid-write can't leave a truncated manifest/runbook —
        # on a DriveStorage this analysis/ dir is the artwork's durable record. utf8_safe: member
        # names with undecodable bytes must not crash the record write.
        write_text_atomic(dest / rel, utf8_safe(text))
        written.append(rel)

    _write("manifest.json", _model_json(kb_bundle.manifest))
    # NOTE round-trip contract: member names may carry surrogate-escaped bytes; json.dumps
    # writes them as lone \ud escapes which pydantic_core's strict model_validate_json REFUSES.
    # Re-readers must use load_manifest() below (json.loads is tolerant) — the writer keeps the
    # REAL names so on-disk paths stay resolvable (decision 2026-07-19).
    _write("behavior-map.json", _model_json(kb_bundle.manifest.behavior_map))
    if understand_md is not None:
        _write("understand.md", understand_md)
    _write("runbook.json", _model_json(runbook))
    _write("runbook.md", render_runbook_md(runbook))
    _write("suggestions.json", _model_json(suggestions))
    # The network-transport handoff (schema 1) — rvmc reads this to auto-provision the wbc intercept
    # (transparent vs WinInet proxy, target-date, DNS wildcard) instead of a human re-deriving it.
    _write(
        "network-config.json",
        json.dumps(build_network_profile(kb_bundle.manifest), indent=2, ensure_ascii=False),
    )
    for doc in kb_bundle.docs:
        _write(f"kb/{doc.name}", doc.body)

    # Standalone, offline report: the behavior-map + run-graph are PRE-RENDERED server-side by
    # Graphviz (dot) into scalable SVG embedded straight into report.html (the KB fences only render
    # in Outline; a researcher opening the drive gets a crisp picture, no client-side mermaid, no
    # network). When dot is absent the report degrades to the DOT source in a collapsible block, so
    # this write always runs — the SVG is a nice-to-have, the manifest above is the record.
    _write(
        "report.html",
        render_report_html(
            kb_bundle, runbook=runbook, suggestions=suggestions, understand_md=understand_md
        ),
    )
    return written
