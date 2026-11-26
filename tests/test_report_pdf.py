"""report.pdf — the job report as a PDF (autopsy.report.pdf + report_print).

Synthetic record -> PDF, inspected with pypdf:
  * more pages than the report has top-level sections; a contents list;
  * every collapsed HTML section is on paper (text from the provenance / runbook blocks);
  * graph pages are VECTOR: no image XObject, the node labels are real text, page sized to the graph;
  * a graph past the inline node cap is drawn in readable per-part pages (a node the inline picture
    drops is on one), capped at A2, its full source attached;
  * long tables print their first rows and ride along as CSV; per-file risks print once;
  * the artifact writer exports it next to report.html, and a failed export never fails the write;
  * the API serves it and lists it.
"""

from __future__ import annotations

import io
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

pypdf = pytest.importorskip("pypdf")
try:  # WeasyPrint needs pango at import time; the runtime + CI images carry it
    import weasyprint  # noqa: F401
except OSError:  # pragma: no cover
    pytest.skip("WeasyPrint system libraries (pango) missing", allow_module_level=True)
if shutil.which("dot") is None:  # pragma: no cover
    pytest.skip("graphviz dot not installed", allow_module_level=True)

from autopsy.domain.behavior_map import (  # noqa: E402
    BehaviorMap,
    BehaviorNodeKind,
    BehaviorRelation,
)
from autopsy.domain.kb import build_kb  # noqa: E402
from autopsy.domain.model import (  # noqa: E402
    IntakeReport,
    JobStatus,
    NetworkEndpoint,
    SourceInfo,
)
from autopsy.domain.runbook import build_runbook, build_suggestions  # noqa: E402
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph  # noqa: E402
from autopsy.report.artifacts import write_artifacts  # noqa: E402
from autopsy.report.pdf import export_report_pdf  # noqa: E402


def _kb(*, files: int = 12) -> IntakeReport:
    """A synthetic record: an entry, ``files`` data files over 5 folders, a behaviour map, endpoints
    and the collapsed sections (provenance, runbook) carrying findable tokens."""
    kb = IntakeReport(
        job_id="job-pdf-test",
        source=SourceInfo(key="local", filename="work.zip"),
        status=JobStatus.DONE,
    )
    kb.verdict = "Synthetic projector work with a data folder"
    g = RunGraph()
    g.upsert("disc/start.exe", NodeRole.ENTRY, label="start.exe")
    g.get("disc/start.exe").important = True
    for i in range(files):
        nid = f"disc/folder{i % 5}/datafile{i:04d}.bin"
        # BINARY: never folded into an "N data files" stack, so every label is drawn
        g.upsert(nid, NodeRole.BINARY, label=nid.rsplit("/", 1)[1])
        g.link("disc/start.exe", nid, EdgeRelation.IMPORTS)
    g.upsert("http://gone.example/feed", NodeRole.NETWORK, label="http://gone.example/feed")
    g.link("disc/start.exe", "http://gone.example/feed", EdgeRelation.CONNECTS)
    kb.run_graph = g
    bm = BehaviorMap()
    bm.upsert("component:disc/start.exe", BehaviorNodeKind.COMPONENT, label="start.exe")
    bm.upsert("behavior:fetch", BehaviorNodeKind.BEHAVIOR, label="fetches a remote text feed")
    bm.upsert("endpoint:gone.example", BehaviorNodeKind.NETWORK_ENDPOINT, label="gone.example")
    bm.link("component:disc/start.exe", "behavior:fetch", BehaviorRelation.INVOKES)
    bm.link("behavior:fetch", "endpoint:gone.example", BehaviorRelation.TALKS_TO)
    kb.behavior_map = bm
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://gone.example/tile/{i}.txt") for i in range(30)
    ]
    kb.phase_trace = ["PROVENANCETOKEN step one", "step two"]
    return kb


def _record(tmp_path: Path, kb: IntakeReport) -> Path:
    dest = tmp_path / "analysis"
    write_artifacts(dest, build_kb(kb), build_runbook(kb), build_suggestions(kb), pdf=False)
    return dest


def _reader(path: Path) -> Any:
    return pypdf.PdfReader(io.BytesIO(path.read_bytes()))


def _figure_pages(reader: Any) -> list[Any]:
    """The figure pages (each opens with its "Figure N." title)."""
    return [p for p in reader.pages if re.search(r"^Figure \d+\. ", p.extract_text(), re.M)]


def _has_image(page: Any) -> bool:
    xobjs = (page.get("/Resources") or {}).get("/XObject") or {}
    return any(o.get_object().get("/Subtype") == "/Image" for o in xobjs.values())


def test_pdf_has_contents_expanded_sections_and_vector_graphs(tmp_path: Path) -> None:
    rec = _record(tmp_path, _kb())
    pdf = export_report_pdf(rec)
    assert pdf == rec / "report.pdf"
    reader = _reader(pdf)
    text = "\n".join(p.extract_text() for p in reader.pages)
    html = (rec / "report.html").read_text()
    sections = html.count("<h3") + html.count("<summary>")
    assert len(reader.pages) > sections // 2  # paginated, not one long page
    assert "Contents" in text and "Record details" in text
    # collapsed in report.html (<details> without open) -> on paper
    assert '<details class="provenance">' in html
    assert "PROVENANCETOKEN" in text
    # the full endpoint appendix lists every URL the body clusters into one row
    assert "Appendix: all network endpoints (30)" in text
    assert "http://gone.example/tile/29.txt" in text
    figs = _figure_pages(reader)
    assert figs, "every graph gets its own page sized to it"
    for page in figs:
        assert not _has_image(page), "graph pages must be vector, not raster"
        assert float(page.mediabox.width) >= 595  # never smaller than A4; grows with the graph
    fig_text = "\n".join(p.extract_text() for p in figs)
    assert "start.exe" in fig_text  # labels are text (selectable / searchable)
    assert "gone.example" in fig_text


def test_large_graph_is_drawn_in_parts_capped_at_a2(tmp_path: Path) -> None:
    """A graph past the inline cap is a hairball no page shows readably: it is drawn in parts only
    (its full source attached), every figure page at most A2."""
    kb = _kb(files=400)
    rec = _record(tmp_path, kb)
    reader = _reader(export_report_pdf(rec))
    pages = [p.extract_text() for p in reader.pages]
    assert not any("Run graph — full graph" in t for t in pages)
    assert any("Run graph — part 2 of" in t for t in pages)
    # every file is on some part page, including a non-important leaf the inline cap drops
    assert any("datafile0398.bin" in t for t in pages if "Run graph — part" in t)
    figs = _figure_pages(reader)
    for page in figs:
        w, h = sorted((float(page.mediabox.width), float(page.mediabox.height)))
        assert w <= 1191.5 and h <= 1684.5, "figure pages are capped at A2"
    names = {name for name, _ in _attachments(reader)}
    assert "run-graph-source-full.dot" in names


def _attachments(reader: Any) -> list[tuple[str, bytes]]:
    return [(name, data[0]) for name, data in reader.attachments.items()]


def test_long_tables_ride_as_csv_and_risks_print_once(tmp_path: Path) -> None:
    """A 300-row table prints its first rows and is attached whole as CSV; per-file risks fold into
    one line with a count, and the property/note pair prints once."""
    from autopsy.domain.enums import Layer
    from autopsy.domain.model import FidelityRisk

    kb = _kb()
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://gone.example/tile/{i}.txt") for i in range(300)
    ]
    kb.fidelity_risks = [
        FidelityRisk(
            layer=Layer.GUEST,
            property=f"m{i}.dir: tempo up to 60 fps — RISKTOKEN at or above what period hard",
            note=f"m{i}.dir: tempo up to 60 fps — RISKTOKEN at or above what period hardware",
            basis="inferred",
        )
        for i in range(50)
    ]
    rec = _record(tmp_path, kb)
    reader = _reader(export_report_pdf(rec))
    text = "\n".join(p.extract_text() for p in reader.pages)
    assert "http://gone.example/tile/299.txt" not in text  # not printed …
    att = dict(_attachments(reader))
    assert "http://gone.example/tile/299.txt" in att["network-endpoints.csv"].decode()  # … attached
    assert "First 15 of 300 rows" in text
    record = text[text.rindex("Record details") :]  # the section, not its contents entry
    assert record.count("RISKTOKEN") == 1  # 50 per-file lines, one printed line
    assert "50 files" in record


def test_artifact_writer_exports_pdf_next_to_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pipeline's own writer (the runner's child calls it) exports report.pdf, bounded."""
    monkeypatch.setenv("AUTOPSY_REPORT_PDF_TIMEOUT", "300")
    kb = _kb()
    written = write_artifacts(
        tmp_path / "analysis", build_kb(kb), build_runbook(kb), build_suggestions(kb)
    )
    assert {"report.pdf", "report.html", "researcher-report.pdf", "researcher-report.html"} <= set(
        written
    )
    assert (tmp_path / "analysis" / "report.pdf").read_bytes().startswith(b"%PDF")
    assert (tmp_path / "analysis" / "researcher-report.pdf").read_bytes().startswith(b"%PDF")


def test_failed_pdf_export_never_fails_the_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over the time bound: no PDF, no exception, a note in the phase trace + re-written manifest,
    and a stale PDF from a previous run is not left standing."""
    monkeypatch.setenv("AUTOPSY_REPORT_PDF_TIMEOUT", "0.01")
    dest = tmp_path / "analysis"
    dest.mkdir()
    (dest / "report.pdf").write_bytes(b"%PDF stale")
    (dest / "researcher-report.pdf").write_bytes(b"%PDF stale")
    kb = _kb()
    written = write_artifacts(dest, build_kb(kb), build_runbook(kb), build_suggestions(kb))
    assert "report.pdf" not in written and not (dest / "report.pdf").exists()
    assert not (dest / "researcher-report.pdf").exists()
    trace = json.loads((dest / "manifest.json").read_text())["phase_trace"]
    assert any(t.startswith("report.pdf: not written") for t in trace)


def test_cli_report_pdf_reexports_from_manifest(tmp_path: Path) -> None:
    from autopsy.cli import main

    rec = _record(tmp_path, _kb())
    out = tmp_path / "copy.pdf"
    assert main(["report-pdf", str(rec / "manifest.json"), "-o", str(out)]) == 0
    assert out.read_bytes().startswith(b"%PDF")


class _DoneStore:
    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return {"status": "done", "result": {}} if job_id == "job-pdf-test" else None


def test_api_serves_and_lists_the_pdf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from autopsy import api as api_module
    from autopsy.api import create_app
    from autopsy.config import Settings, StorageSettings
    from autopsy.storage import build_storage

    settings = Settings(storage=StorageSettings(root=str(tmp_path / "state")))
    job_id = "job-pdf-test"
    rec = Path(build_storage(settings).reports_path(job_id))
    write_artifacts(rec, *_bundle(_kb()), pdf=False)
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _settings: _DoneStore())
    client = TestClient(create_app(settings))
    arts = client.get(f"/jobs/{job_id}/artifacts").json()
    assert arts["reports"] == {
        "researcher-report.html": f"/jobs/{job_id}/researcher-report.html",
        "researcher-report.pdf": None,
        "report.html": f"/jobs/{job_id}/report.html",
        "report.pdf": None,
    }
    export_report_pdf(rec)
    arts = client.get(f"/jobs/{job_id}/artifacts").json()
    assert arts["reports"]["report.pdf"] == f"/jobs/{job_id}/report.pdf"
    resp = client.get(f"/jobs/{job_id}/report.pdf")
    assert resp.status_code == 200 and resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")
    assert "attachment" in resp.headers["content-disposition"]
    assert client.get(f"/jobs/{job_id}/report.html").status_code == 200
    assert client.get("/jobs/no-such-job/report.pdf").status_code == 404


def _bundle(kb: IntakeReport) -> tuple[Any, Any, Any]:
    return build_kb(kb), build_runbook(kb), build_suggestions(kb)


def test_run_graph_part_pages_draw_every_file() -> None:
    """The inline/full picture folds a folder of sink data files into one "N data files" stack;
    a part page exists to show those files, so it draws each one."""
    from autopsy.domain.graph_dot import run_graph_dot

    g = RunGraph()
    g.upsert("disc/start.exe", NodeRole.ENTRY, label="start.exe")
    for i in range(30):
        g.upsert(f"disc/pics/pic{i:02d}.dat", NodeRole.DATA, label=f"pic{i:02d}.dat")
        g.link("disc/start.exe", f"disc/pics/pic{i:02d}.dat", EdgeRelation.READS)
    assert "pic07.dat" not in run_graph_dot(g)  # folded into the stack
    assert "pic07.dat" in run_graph_dot(g, max_nodes=None, collapse_leaves=False)


def test_record_text_cannot_inject_markup_into_the_print_document() -> None:
    """The title rides into a CSS string inside <style>: a record-controlled ``</style>`` must not
    end the stylesheet (it would let a crafted title add e.g. an attachment link)."""
    from autopsy.domain.enums import Authority, Confidence, Layer
    from autopsy.domain.model import Finding, KBBundle
    from autopsy.report.report_print import render_report_print_html

    kb = _kb(files=2)
    evil = '</style><link rel="attachment" href="file:///etc/hostname">'
    kb.verdict = evil
    kb.findings.append(  # the running header carries the work's title
        Finding(
            kind="provenance",
            layer=Layer.GUEST,
            summary="work",
            detail={"title": evil},
            evidence="intake",
            source_tool="intake",
            confidence=Confidence.MEDIUM,
            authority=Authority.HUMAN,
        )
    )
    doc, _ = render_report_print_html(KBBundle(manifest=kb))
    style = doc[doc.index("<style>") : doc.index("</style>")]
    assert (
        "</style" not in style[1:] and "<link" not in doc.split("</style>", 1)[1].split("<body>")[0]
    )
    assert '<link rel="attachment"' not in doc


def test_rewritten_record_drops_the_previous_pdf(tmp_path: Path) -> None:
    """A rerun's record supersedes the old PDF even when it exports none (the provisional write)."""
    dest = tmp_path / "analysis"
    dest.mkdir()
    (dest / "report.pdf").write_bytes(b"%PDF previous run")
    kb = _kb(files=2)
    write_artifacts(dest, *_bundle(kb), pdf=False)
    assert not (dest / "report.pdf").exists()


def test_abridged_dependency_cells_still_attach_the_full_table(tmp_path: Path) -> None:
    from autopsy.domain.model import KBBundle
    from autopsy.domain.model.layers import Dependency
    from autopsy.report.report_print import render_report_print_html

    kb = _kb(files=2)
    kb.layers.guest.dependency_graph = [
        Dependency(from_="disc/start.exe", needs=[f"lib{i}.dll" for i in range(20)])
    ]
    doc, attachments = render_report_print_html(KBBundle(manifest=kb))
    csv = dict(attachments)["dependencies.csv"]
    assert "lib19.dll" in csv and "lib19.dll" not in doc
    assert "Long cells shortened" in doc
