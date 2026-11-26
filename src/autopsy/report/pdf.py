"""``report.pdf`` — the job report as a PDF, laid out by WeasyPrint. The ONE owner of WeasyPrint.

Engine: WeasyPrint (HTML + CSS -> PDF). The report already exists as HTML rendered from the manifest
(:func:`autopsy.report.report_html.report_body`); WeasyPrint lays out that same content with paged
CSS (running headers, ``counter(page)``, ``target-counter`` contents, repeating table headers, named
pages sized per figure) and draws inline SVG as PDF vector paths with the labels as real, selectable
text. Pure Python on top of pango (already pulled in by Graphviz in the runtime image) — no browser.

:func:`export_report_pdf` re-renders from a written record (``analysis/`` dir or its
``manifest.json``) without re-running analysis; ``python -m autopsy.report.pdf <dir>`` is the child
the artifact writer runs under a time bound (a PDF must never hang or fail the job); it writes the
researcher report (:mod:`autopsy.report.researcher`) and then the technical annex.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path

from weasyprint import HTML, Attachment, URLFetcher

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import KBBundle, Runbook, Suggestions
from autopsy.report.artifacts import load_manifest, record_identifiers, utf8_safe
from autopsy.report.report_print import render_report_print_html
from autopsy.report.researcher import HTML_NAME as RESEARCHER_HTML
from autopsy.report.researcher import PDF_NAME as RESEARCHER_PDF
from autopsy.report.researcher import render_researcher_report_html
from autopsy.textutil import mask_personal_contacts

PDF_NAME = "report.pdf"
#: Every PDF the bounded export child writes, in the order it writes them (the short one first).
PDF_NAMES = (RESEARCHER_PDF, PDF_NAME)


def _record_dir(path: str | Path) -> tuple[Path, Path]:
    """(record dir, manifest path) for an ``analysis/`` dir or a ``manifest.json`` inside one."""
    p = Path(path)
    if p.is_dir():
        return p, p / "manifest.json"
    return p.parent, p


#: The print document is self-contained (images are ``data:`` URIs). Anything else it references
#: comes from the record — member names, URLs the artwork contacts — and must never be fetched:
#: not the network, and above all not ``file:`` (a crafted reference would embed a host file).
_FETCHER = URLFetcher(allowed_protocols={"data"})


def _record_date(manifest_p: Path) -> str:
    return _dt.datetime.fromtimestamp(manifest_p.stat().st_mtime, _dt.UTC).strftime("%Y-%m-%d")


def _write_pdf(
    doc: str, base: Path, dest: Path, attachments: list[Attachment], keep: frozenset[str]
) -> Path:
    """Lay ``doc`` out to ``dest`` atomically — a reader never sees a half-written PDF."""
    tmp = dest.with_name(f".{dest.name}.tmp")
    # Personal contact data never reaches a PDF, LLM prose included (see ``textutil``); the work's
    # own names (``keep``) stay verbatim.
    HTML(
        string=mask_personal_contacts(doc, keep), base_url=str(base), url_fetcher=_FETCHER
    ).write_pdf(tmp, attachments=attachments)
    os.replace(tmp, dest)
    return dest


def export_researcher_report(
    path: str | Path, out_dir: str | Path | None = None, *, html: bool = True
) -> Path:
    """Render ``researcher-report.pdf`` (and, with ``html``, ``researcher-report.html``) from a
    written record into ``out_dir`` (default: next to the manifest); returns the PDF path."""
    base, manifest_p = _record_dir(path)
    kb = KBBundle(manifest=load_manifest(manifest_p))
    dest_dir = Path(out_dir) if out_dir is not None else base
    date = _record_date(manifest_p)
    keep = record_identifiers(kb.manifest)
    if html:
        page = render_researcher_report_html(kb, date=date)
        write_text_atomic(dest_dir / RESEARCHER_HTML, utf8_safe(mask_personal_contacts(page, keep)))
    doc = render_researcher_report_html(kb, date=date, for_print=True)
    return _write_pdf(doc, base, dest_dir / RESEARCHER_PDF, [], keep)


def export_report_pdf(path: str | Path, out: str | Path | None = None) -> Path:
    """Render ``report.pdf`` from a written record; returns the PDF path (default: next to the
    manifest). Written atomically — a reader never sees a half-written PDF."""
    base, manifest_p = _record_dir(path)
    kb = load_manifest(manifest_p)
    runbook_p, sugg_p, und_p = (
        base / "runbook.json",
        base / "suggestions.json",
        base / "understand.md",
    )
    runbook = (
        Runbook.model_validate(json.loads(runbook_p.read_text())) if runbook_p.is_file() else None
    )
    suggestions = (
        Suggestions.model_validate(json.loads(sugg_p.read_text())) if sugg_p.is_file() else None
    )
    date = _record_date(manifest_p)
    doc, sources = render_report_print_html(
        KBBundle(manifest=kb),
        runbook=runbook,
        suggestions=suggestions,
        understand_md=und_p.read_text() if und_p.is_file() else None,
        base_dir=base,
        date=f"analysed {date}",
    )
    dest = Path(out) if out is not None else base / PDF_NAME
    keep = record_identifiers(kb)
    return _write_pdf(
        doc,
        base,
        dest,
        [
            Attachment(
                string=mask_personal_contacts(text, keep),
                name=name,
                description="Table (CSV)" if name.endswith(".csv") else "Graphviz DOT source",
            )
            for name, text in sources
        ],
        keep,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m autopsy.report.pdf <analysis-dir | manifest.json>", file=sys.stderr)
        return 2
    # The researcher report first: short, and the one a reader opens; the annex after it. Each
    # independent of the other — one failing never costs the other its PDF.
    failed = 0
    for export in (lambda p: export_researcher_report(p, html=False), export_report_pdf):
        try:
            print(export(args[0]))
        except Exception as exc:  # reported via the exit code + stderr
            print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
            failed = 1
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
