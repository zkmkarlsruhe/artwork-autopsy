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
      researcher-report.html  the work explained in plain language (autopsy.report.researcher)
      researcher-report.pdf   the same, as a PDF (~10-20 pages)
      report.html         the technical annex: the standalone offline record
      report.pdf          the same annex as a PDF (graphs as vector pages, long tables as CSV)
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import json
import logging
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import IntakeReport, KBBundle, Runbook, Suggestions
from autopsy.domain.network_profile import build_network_profile
from autopsy.domain.runbook import render_runbook_md
from autopsy.report.report_html import render_report_html
from autopsy.report.researcher import HTML_NAME as RESEARCHER_HTML
from autopsy.report.researcher import PDF_NAME as RESEARCHER_PDF
from autopsy.report.researcher import render_researcher_report_html
from autopsy.textutil import mask_personal_contacts

_log = logging.getLogger(__name__)

#: Wall-clock bound for the PDF export, seconds (``AUTOPSY_REPORT_PDF_TIMEOUT``; ``0`` disables it).
#: Measured on the bench: the largest real record (2,121-node run graph, 3,133-node behaviour map)
#: exports in well under this. The PDF is a rendering of the record — never worth failing a job for.
_PDF_TIMEOUT_ENV = "AUTOPSY_REPORT_PDF_TIMEOUT"
_PDF_TIMEOUT_DEFAULT = 900.0
#: The PDFs the bounded export child writes (researcher report first, then the technical annex).
PDF_NAMES = (RESEARCHER_PDF, "report.pdf")


def _pdf_timeout() -> float:
    try:
        return float(os.environ.get(_PDF_TIMEOUT_ENV, _PDF_TIMEOUT_DEFAULT))
    except ValueError:
        return _PDF_TIMEOUT_DEFAULT


def export_pdf_bounded(dest: str | Path) -> str | None:
    """Export the PDFs (:data:`PDF_NAMES`) from the record just written to ``dest``, in a child
    process under :func:`_pdf_timeout`. Returns ``None`` when all were written, else why not (a
    PDF the child finished before failing stays — the researcher report is written first).

    A child, not a thread: a pathological graph can hold the layout engine for minutes or balloon
    its memory, and only a process (group) can be killed at the bound. Any stale PDF is removed
    first, so a failed export never leaves an old report standing next to the record.
    """
    timeout = _pdf_timeout()
    dest = Path(dest)
    for name in PDF_NAMES:
        (dest / name).unlink(missing_ok=True)
    if timeout <= 0:
        return "disabled"
    try:
        # Own session: on timeout the whole group goes (the exporter AND its dot/unflatten
        # children), or a pathological layout would keep running past the bound.
        proc = subprocess.Popen(
            [sys.executable, "-m", "autopsy.report.pdf", str(dest)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return f"export could not start: {exc}"
    try:
        _out, err_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        for name in PDF_NAMES:  # a half-written temp file too; a finished PDF stays
            (dest / f".{name}.tmp").unlink(missing_ok=True)
        (dest / "report.pdf").unlink(missing_ok=True)
        return f"export exceeded {timeout:g} s"
    if proc.returncode != 0 or not all((dest / n).is_file() for n in PDF_NAMES):
        lines = (err_b or b"").decode("utf-8", "replace").strip().splitlines()
        return f"export failed (exit {proc.returncode}): {lines[-1] if lines else 'no output'}"[
            :500
        ]
    return None


def utf8_safe(text: str) -> str:
    """Make ``text`` strictly UTF-8-encodable — lone surrogates become visible ``\\udcXX`` escapes.

    Member filenames with undecodable bytes (a Mac work's MacRoman/Shift-JIS names, smuggled into
    path strings via the OS ``surrogateescape`` handler) flow into findings and would otherwise
    crash every UTF-8 encode (atomic writes, ``model_dump_json``). The escape keeps the original
    byte visible in the record instead of silently dropping it.
    """
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def record_identifiers(kb: IntakeReport) -> frozenset[str]:
    """The work's own names the reader renderings print verbatim even when shaped like an address:
    its volume names (a Mac path ``<volume>:folder:file`` is written against the exact name)."""
    vols = {
        str(f.detail["volume"])
        for f in kb.findings
        if f.kind == "finder-layout" and f.detail.get("volume")
    }
    return frozenset(
        vols | {r.value for r in kb.layers.host.requirements if r.property == "volume name"}
    )


def _record_text(rel: str, text: str, keep: frozenset[str] = frozenset()) -> str:
    """What goes into record file ``rel``: :func:`utf8_safe`, and for the READER renderings (``.md``,
    ``.html``) personal contact data masked, except the work's own names (``keep``, see
    :func:`record_identifiers`). Findings are masked when they are made (the JSON keeps their
    structured identifiers, e.g. an extension id shaped like an address); this pass covers the
    LLM-written prose rendered beside them. The PDF masks its own HTML (``report.pdf``)."""
    text = utf8_safe(text)
    return mask_personal_contacts(text, keep) if rel.endswith((".md", ".html")) else text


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


#: Checkpoint files live under their OWN names: the final record's names (``manifest.json``...)
#: stay untouched until ``write_artifacts``, so a checkpoint can never clobber a previous run's
#: completed record on a drive, and the API's "finalizing" window still keys on the real
#: ``manifest.json`` being absent. ``_artifacts_from_disk`` falls back to these when no final
#: record exists (the killed-run case).
CHECKPOINT_MANIFEST = "manifest.checkpoint.json"
CHECKPOINT_BEHAVIOR_MAP = "behavior-map.checkpoint.json"


def write_checkpoint(
    dest: str | Path, kb_bundle: KBBundle, *, behavior_map: object | None = None
) -> None:
    """Flush the RECORD of a still-running job under the ``*.checkpoint.json`` names.

    Called between phases / analyst sessions so a child killed at the wall clock (SIGTERM,
    SIGKILL, OOM, host reboot) still leaves a readable partial on disk. ``behavior_map`` -- the
    map is only lifted onto the KB by the pipeline's FINAL tail, so mid-run callers pass a
    freshly built one (build_kb's manifest IS the live kb; mutating it here is not an option).
    Deliberately skips runbook/report.html (the report render shells out to Graphviz; per-session
    that is not free). The final ``write_artifacts`` writes the real record and removes the
    checkpoint files. Same atomic per-file writes."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    write_text_atomic(dest / CHECKPOINT_MANIFEST, utf8_safe(_model_json(kb_bundle.manifest)))
    bm = behavior_map if behavior_map is not None else kb_bundle.manifest.behavior_map
    write_text_atomic(dest / CHECKPOINT_BEHAVIOR_MAP, utf8_safe(_model_json(bm)))


def write_artifacts(
    dest: str | Path,
    kb_bundle: KBBundle,
    runbook: Runbook,
    suggestions: Suggestions,
    *,
    understand_md: str | None = None,
    pdf: bool = True,
) -> list[str]:
    """Write the deliverables into ``dest``; returns the relative paths written.
    Overwrites (a re-run supersedes the previous analysis).

    The behavior map rides in ``kb_bundle.manifest.behavior_map`` and is ALSO written standalone as
    ``behavior-map.json`` (the viewer/rvmc consume it alone — understand-layer). ``understand_md``,
    when supplied by the composing caller (which runs the ``Understander``), is written to
    ``understand.md`` (its ``kb/70-understand.md`` twin rides in ``kb_bundle.docs``). ``pdf`` exports
    ``report.pdf`` from the written record (bounded; a failure is noted in the phase trace and the
    manifest re-written, never raised)."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    # Masked BEFORE rendering: markup the HTML adds (``<code>Phone:</code> …``) would split a label
    # from its number and hide it from the pass over report.html.
    if understand_md is not None:
        understand_md = mask_personal_contacts(understand_md)
    # A new record supersedes the previous run's PDFs even when this write exports none (the
    # provisional write before the LLM narration, export disabled) — never serve a stale one.
    for name in PDF_NAMES:
        (dest / name).unlink(missing_ok=True)
    written: list[str] = []
    keep = record_identifiers(kb_bundle.manifest)

    def _write(rel: str, text: str) -> None:
        # Atomic (temp + os.replace): a crash mid-write can't leave a truncated manifest/runbook —
        # on a DriveStorage this analysis/ dir is the artwork's durable record. utf8_safe: member
        # names with undecodable bytes must not crash the record write.
        write_text_atomic(dest / rel, _record_text(rel, text, keep))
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
    # The Finder-layout schematics the static tool drew into the workspace, kept with the record
    # under the relative name their finding carries (``finder-layout/<hash>.png``).
    for f in kb_bundle.manifest.findings:
        rel, src = f.detail.get("schematic"), Path(str(f.detail.get("schematic_file") or ""))
        if (
            f.kind == "finder-layout"
            and isinstance(rel, str)
            and rel == f"finder-layout/{Path(rel).name}"
            and src.is_file()
        ):
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(src.read_bytes())
            written.append(rel)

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
    # The researcher report: the work in plain language, from the same record (its PDF twin is
    # exported with the annex PDF below). A rendering — never worth failing the record write for.
    try:
        page = render_researcher_report_html(
            kb_bundle, date=_dt.datetime.now(_dt.UTC).strftime("%Y-%m-%d")
        )
    except Exception as exc:  # any render fault leaves the record intact
        _log.warning("%s not written for %s: %s", RESEARCHER_HTML, dest, exc)
        kb_bundle.manifest.phase_trace.append(f"{RESEARCHER_HTML}: not written — {exc}"[:500])
        (dest / RESEARCHER_HTML).unlink(missing_ok=True)
    else:
        _write(RESEARCHER_HTML, page)
    # The final record supersedes any mid-run checkpoint — drop the fallback files so readers
    # can never mix a stale checkpoint with the finished set.
    for name in (CHECKPOINT_MANIFEST, CHECKPOINT_BEHAVIOR_MAP):
        (dest / name).unlink(missing_ok=True)
    if pdf:
        err = export_pdf_bounded(dest)
        written += [n for n in PDF_NAMES if (dest / n).is_file()]
        if err is not None and err != "disabled":
            _log.warning("report PDFs not written for %s: %s", dest, err)
            kb_bundle.manifest.phase_trace.append(
                f"report.pdf: not written — {err} (re-export: autopsy report-pdf <analysis dir>)"
            )
            write_text_atomic(dest / "manifest.json", utf8_safe(_model_json(kb_bundle.manifest)))
    return written
