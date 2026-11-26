"""researcher-report.html / .pdf — the work explained in plain language (autopsy.report.researcher).

Synthetic record carrying every kind of internal vocabulary the real reports leaked (node ids,
record paths, job ids, section tags, the downstream tool's name, an instruction to the model, a
tool-coverage complaint) plus per-file risks, a catalogue template risk and a licence-owner string:
  * none of the internal tokens reaches the rendered report;
  * page 1 says what the work is and how it starts (title, the four answers);
  * per-file risks fold into one line; a template risk never appears;
  * open questions are about the work and say what would answer them;
  * a software licensee / owner string is never offered as maker or publisher;
  * the PDF is short; the writer, CLI, API and web card carry both products.
"""

from __future__ import annotations

import io
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from autopsy.domain.enums import AnswerStatus, Authority, Confidence, Layer
from autopsy.domain.kb import build_kb
from autopsy.domain.model import (
    ComponentRecord,
    EntryPoint,
    FidelityRisk,
    Finding,
    IntakeReport,
    InvestigationReport,
    JobStatus,
    KBBundle,
    SourceInfo,
    SynthesisAnswer,
    SynthesisDoc,
)
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import write_artifacts
from autopsy.report.researcher import (
    fold_member_lines,
    grouped_risks,
    inventory,
    open_questions,
    plain,
    render_researcher_report_html,
)

#: Must never appear in the researcher report (marc's acceptance grep + the review's leak list).
_DENY = re.compile(
    r"behavior:|/state/|HOST_LAYER|CONSERVATOR|rvmc|judge it|pyghidra|"
    r"side-car|DESIGN §|\.unpacked|director-cast|gwdg",
    re.IGNORECASE,
)
#: The job id belongs exactly once in the report: the record line closing section 7.
_JOB_ID = re.compile(r"\bjob-[0-9a-f]{6,}")
_JOB = "job-0a1b2c3d4e5f"
_ROOT = f"/state/jobs/{_JOB}/work.zip.unpacked/disc.iso.unpacked"


def _f(kind: str, detail: dict[str, Any], *, target: str | None = None, **kw: Any) -> Finding:
    return Finding(
        kind=kind,
        layer=kw.pop("layer", Layer.GUEST),
        summary=kw.pop("summary", kind),
        detail=detail,
        evidence=kw.pop("evidence", "synthetic"),
        source_tool=kw.pop("source_tool", "synthetic"),
        confidence=Confidence.MEDIUM,
        authority=kw.pop("authority", Authority.DETERMINISTIC),
        target_path=target,
    )


def _kb() -> IntakeReport:
    kb = IntakeReport(
        job_id=_JOB,
        source=SourceInfo(key="local", filename="work.zip"),
        status=JobStatus.DONE,
    )
    kb.verdict = "classic_mac_application launched by Start requiring Director/Shockwave"
    kb.entry_point = EntryPoint(
        path="disc.iso.unpacked/Start",
        kind="classic_mac_application",
        authority=Authority.LLM_FALLBACK,
        evidence="investigator: — judge it",
        confidence=Confidence.LOW,
    )
    kb.layers.host.arch = "68k"
    kb.layers.guest.runtime = [
        "Classic Mac OS",
        "Director/Shockwave",
        "System Bits (opaque dependency — 3 files)",
    ]
    kb.findings = [
        # the intake label (the upload's file name) is no title
        _f("provenance", {"artist": None, "title": "work"}, authority=Authority.HUMAN),
        _f(
            "identity-clues",
            {
                "titles": [
                    {
                        "value": "Sample Disc One",
                        "source": "document first line",
                        "member": "disc.iso.unpacked/Read Me",
                    },
                    {"value": "SAMPLEVOL", "source": "volume name (HFS)", "member": "disc.iso"},
                ],
                "credits": [
                    {
                        "value": "Ada Example",
                        "source": "Director text member",
                        "member": "disc.iso.unpacked/ABOUT.DIR",
                        "role": "a disc by",
                    },
                    {
                        "value": "Example Press",
                        "source": "Director text member",
                        "member": "disc.iso.unpacked/ABOUT.DIR",
                        "role": "Publisher",
                    },
                ],
                "owners": [
                    {
                        "value": "Licence Holder Ltd",
                        "source": "Director file info (last saved by)",
                        "member": "disc.iso.unpacked/MAIN.DIR",
                        "also_in": 40,
                    },
                    {
                        "value": "Authoring Tool 4.0",
                        "source": "resource vers (Get Info string)",
                        "member": "disc.iso.unpacked/Start",
                    },
                ],
                "years": {"1994": {"© line (Director text member)": 3, "volume created (HFS)": 1}},
            },
        ),
        _f(
            "authored-documentation",
            {
                "path": "disc.iso.unpacked/Read Me",
                "launch": [{"sentence": "Double-click Start to begin.", "kinds": ["launch"]}],
                "requirements": [
                    {"sentence": "Use System 7.1 or later.", "kinds": ["os"]},
                    {"sentence": "At least 4 MB of RAM.", "kinds": ["ram"]},
                ],
            },
            authority=Authority.PUBLISHER,
        ),
        *[
            _f(
                "media",
                {"track_type": "Video", "codec": "cvid", "duration": "90.0"},
                target=f"{_ROOT}/movie{i}.mov",
            )
            for i in range(2)
        ],
        _f("media", {"track_type": "Audio", "duration": "30"}, target=f"{_ROOT}/song.aif"),
        _f(
            "content-type",
            {"label": "txt", "group": "text"},
            target=f"{_ROOT}/notes.txt",
            source_tool="magika 1.0",
        ),
        _f(
            "format",
            {"type_code": "MV93"},
            target=f"{_ROOT}/MAIN.DIR",
            source_tool="mac_resource (python/struct)",
        ),
        _f(
            "format",
            {"type_code": "MV93"},
            target=f"{_ROOT}/Start.director-cast-0.dir",  # the tool's own carved copy
            source_tool="mac_resource (python/struct)",
        ),
    ]
    kb.fidelity_risks = [
        *[
            FidelityRisk(
                layer=Layer.GUEST,
                property=f"M{i}.DIR: tempo up to 60 fps — at or above what period hardware r",
                note=f"M{i}.DIR: tempo up to 60 fps — at or above what period hardware rendered",
                basis="inferred",
            )
            for i in range(5)
        ],
        FidelityRisk(
            layer=Layer.HOST,
            property="TEMPLATERISK CRT look",
            note="TEMPLATERISK CRT look; dithering is the aesthetic",
            basis="template",
        ),
        FidelityRisk(
            layer=Layer.GUEST,
            property="colour depth",
            note="every movie sets the colour depth to 8 bits (verify in rvmc)",
            basis="observed",
        ),
    ]
    kb.investigation = InvestigationReport(
        what_it_is=f"Sample Disc One — an interactive disc; see behavior:render:{_ROOT}/MAIN.DIR",
        components=[
            ComponentRecord(name="Start", role="entry_point", summary="the projector"),
            ComponentRecord(name="MAIN.DIR", role="content", summary="the main screen"),
            ComponentRecord(
                name="Extras", role="UNVERIFIED (no grounded evidence) — extras", summary="extra"
            ),
        ],
        unknowns=[
            "pyghidra side-car unavailable (timed out) for Start",
            "Which year was the disc first shown — the credits say 1994, the label 1993?",
        ],
    )
    kb.synthesis = SynthesisDoc(
        job_id=_JOB,
        answers=[
            SynthesisAnswer(
                question="What does the artwork do?",
                status=AnswerStatus.EVIDENCED,
                answer="Sample Disc One is an interactive projector work by Ada Example. "
                f"It stores its state in HOST_LAYER {_ROOT}/MAIN.DIR (job {_JOB}).",
            ),
            SynthesisAnswer(
                question="How does it work, and how does it run?",
                status=AnswerStatus.EVIDENCED,
                answer="The viewer double-clicks Start, which opens MAIN.DIR.\n"
                "1. **Start**: shows the title screen.\n"
                "2. **Main**: the CONSERVATOR_RECORD says the viewer clicks on — judge it.",
            ),
            SynthesisAnswer(
                question="What are the technical details needed to rebuild it?",
                status=AnswerStatus.ASSUMED,
                answer="Classic Mac OS with QuickTime; verify in rvmc.",
                assumption="the period QuickTime version is the one on the disc",
            ),
            SynthesisAnswer(
                question="What parts of the internet must be reconstructed for it to run?",
                status=AnswerStatus.OPEN,
                answer="",
                researcher_question="Did the disc ever connect to the publisher's server?",
            ),
        ],
    )
    return kb


def _html() -> str:
    return render_researcher_report_html(KBBundle(manifest=_kb()), date="2026-10-04")


def _text(doc: str) -> str:
    body = doc.split("<body>", 1)[1]
    return re.sub(r"<[^>]+>", " ", re.sub(r"<svg\b.*?</svg>", " ", body, flags=re.S))


def test_no_internal_vocabulary_reaches_the_reader() -> None:
    doc = _html()
    assert _DENY.findall(doc) == []
    assert len(_JOB_ID.findall(doc)) == 1
    assert doc.index(_JOB) > doc.index("7. How this report was made")
    assert "TEMPLATERISK" not in doc


def test_page_one_says_what_the_work_is_and_how_it_starts() -> None:
    text = _text(_html())
    head = text[:1500]
    assert "Sample Disc One" in head  # h1: the documented title, not the machine verdict
    assert "classic_mac_application" not in text
    assert "The work in brief" in head
    assert "Sample Disc One is an interactive projector" in head  # answer 1, its lead
    assert "double-clicks Start" in head  # answer 2, its lead
    assert "an assumption" in text and "open" in text  # every answer carries its status


def test_identity_sources_and_licensee_strings() -> None:
    doc = _html()
    ident = doc[doc.index("1. What the work is") : doc.index("2. How it starts")]
    assert "documentation shipped on the disc (Read Me)" in ident
    assert "credits inside the program (ABOUT.DIR)" in ident
    assert "Example Press" in ident.split("Publisher / edition", 1)[1]  # the Publisher role
    # the authoring software's licensee is neither maker nor publisher; software version
    # strings are never offered
    assert "Licence Holder Ltd" not in ident
    assert "Authoring Tool 4.0" not in ident
    assert ">work<" not in ident  # the upload label is not a researcher-given title


def test_risks_are_folded_evidence_backed_and_never_templates() -> None:
    groups = grouped_risks(_kb().fidelity_risks)
    assert [b for b, _t, _m in groups] == ["observed", "inferred"]
    _basis, text, members = groups[1]
    assert text.startswith("tempo up to 60 fps") and len(members) == 5
    doc = _html()
    risks = doc[doc.index("5. What is at risk") : doc.index("6. Open questions")]
    assert risks.count("<li>") == 2
    assert "5 files, e.g. M0.DIR, M1.DIR, M2.DIR and 2 more" in risks
    assert "seen in the files" in risks and "inferred, to be confirmed" in risks


def test_open_questions_are_about_the_work_with_who_answers() -> None:
    qs = open_questions(_kb())
    texts = [q for q, _w in qs]
    assert any("publisher's server" in q for q in texts)
    assert any("first shown" in q for q in texts)
    assert any(q.startswith("Is it right that the period QuickTime") for q in texts)
    assert not any("timed out" in q for q in texts)  # the tool's own coverage is no question
    assert all(who for _q, who in qs)
    assert "What would answer it" in _html()


def test_terms_explained_once_and_inventory_counted() -> None:
    text = _text(_html())
    assert text.count("a self-running program made with Director") == 1
    assert text.count("Macromedia Director, a 1990s authoring program") == 1
    inv = {k: (n, note) for k, n, note in inventory(_kb())}
    assert inv["movies"] == (2, "total running time about 3 min 0 s")
    assert inv["sounds"][0] == 1
    assert inv["Director movies"][0] == 1  # the carved copy is not a file on the disc
    assert inv["texts"][0] == 1


def test_plain_and_fold_helpers() -> None:
    assert plain(f"See {_ROOT}/A.DIR and behavior:x:y; verify in rvmc.") == (
        "See and ; check in a live run."
    )
    assert (
        plain("A fact. The pyghidra side-car timed out. Another fact.") == "A fact. Another fact."
    )
    folded = fold_member_lines(
        ["[label] a.dir: slow", "[label] b.dir: slow", "c.dir: alone", "c.dir: alone"]
    )
    assert folded == [("[label] slow", ["a.dir", "b.dir"]), ("c.dir: alone", [])]


# --- the PDF + the delivery paths -------------------------------------------------------------

_PDF_LIBS = shutil.which("dot") is not None


def _pdf_ok() -> bool:
    try:
        import pypdf  # noqa: F401
        import weasyprint  # noqa: F401
    except (ImportError, OSError):
        return False
    return _PDF_LIBS


needs_pdf = pytest.mark.skipif(not _pdf_ok(), reason="WeasyPrint/pango/dot/pypdf missing")


def _record(tmp_path: Path) -> Path:
    kb = _kb()
    dest = tmp_path / "analysis"
    write_artifacts(dest, build_kb(kb), build_runbook(kb), build_suggestions(kb), pdf=False)
    return dest


def test_writer_writes_the_researcher_html(tmp_path: Path) -> None:
    from autopsy.domain.own_records import OWN_RECORDS

    rec = _record(tmp_path)
    page = (rec / "researcher-report.html").read_text()
    assert "Sample Disc One" in page and 'href="researcher-report.pdf"' in page
    assert 'href="researcher-report.html"' in (rec / "report.html").read_text()
    assert {"researcher-report.html", "researcher-report.pdf"} <= OWN_RECORDS


@needs_pdf
def test_pdf_is_short_and_page_one_answers(tmp_path: Path) -> None:
    import pypdf

    from autopsy.report.pdf import export_researcher_report

    rec = _record(tmp_path)
    pdf = export_researcher_report(rec)
    assert pdf == rec / "researcher-report.pdf"
    reader = pypdf.PdfReader(io.BytesIO(pdf.read_bytes()))
    assert 1 <= len(reader.pages) <= 20
    first = reader.pages[0].extract_text()
    assert "Sample Disc One" in first and "The work in brief" in first
    text = "\n".join(p.extract_text() for p in reader.pages)
    assert _DENY.findall(text) == []
    assert len(_JOB_ID.findall(text)) == 1


@needs_pdf
def test_cli_writes_both_products(tmp_path: Path) -> None:
    from autopsy.cli import main

    rec = _record(tmp_path)
    out = tmp_path / "out" / "report-annex.pdf"
    out.parent.mkdir()
    assert main(["report-pdf", str(rec), "-o", str(out)]) == 0
    assert out.read_bytes().startswith(b"%PDF")
    assert (out.parent / "researcher-report.pdf").read_bytes().startswith(b"%PDF")
    assert (out.parent / "researcher-report.html").is_file()


class _DoneStore:
    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return {"status": "done", "result": {}} if job_id == _JOB else None


@needs_pdf
def test_api_serves_the_researcher_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from autopsy import api as api_module
    from autopsy.api import create_app
    from autopsy.config import Settings, StorageSettings
    from autopsy.report.pdf import export_researcher_report
    from autopsy.storage import build_storage

    settings = Settings(storage=StorageSettings(root=str(tmp_path / "state")))
    rec = Path(build_storage(settings).reports_path(_JOB))
    kb = _kb()
    write_artifacts(rec, build_kb(kb), build_runbook(kb), build_suggestions(kb), pdf=False)
    monkeypatch.setattr(api_module, "_build_jobstore", lambda _settings: _DoneStore())
    client = TestClient(create_app(settings))
    reports = client.get(f"/jobs/{_JOB}/artifacts").json()["reports"]
    assert reports["researcher-report.html"] == f"/jobs/{_JOB}/researcher-report.html"
    assert reports["researcher-report.pdf"] is None
    export_researcher_report(rec, html=False)
    resp = client.get(f"/jobs/{_JOB}/researcher-report.pdf")
    assert resp.status_code == 200 and resp.content.startswith(b"%PDF")
    assert "attachment" in resp.headers["content-disposition"]
    page = client.get(f"/jobs/{_JOB}/researcher-report.html")
    assert page.status_code == 200 and "inline" in page.headers["content-disposition"]


def test_web_card_leads_with_the_researcher_report() -> None:
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    tpl = Path(__file__).resolve().parents[1] / "src" / "autopsy" / "web" / "templates"
    env = Environment(loader=FileSystemLoader(str(tpl)), autoescape=select_autoescape())
    reports = {
        "researcher-report.html": "/jobs/j/researcher-report.html",
        "researcher-report.pdf": "/jobs/j/researcher-report.pdf",
        "report.html": "/jobs/j/report.html",
        "report.pdf": "/jobs/j/report.pdf",
    }
    page = env.get_template("_report.html").render(
        status="done",
        behavior_diagram=None,
        run_diagram=None,
        job_id="j",
        runbook=None,
        suggestions=None,
        manifest={"verdict": "x"},
        reports=reports,
    )
    i_res, i_annex = page.index("Researcher report:"), page.index("Technical annex:")
    i_raw = page.index("/jobs/j/artifacts")
    assert i_res < i_annex < i_raw
    assert "/jobs/j/files/researcher-report.pdf" in page[i_res:i_annex]


# --- review fixes -------------------------------------------------------------------------------


def test_overview_draws_recorded_connections_not_a_star() -> None:
    from autopsy.report.researcher import _overview_dot

    kb = _kb()
    assert kb.investigation is not None
    kb.investigation.components = [
        ComponentRecord(name="Start", connections=["Player"]),
        ComponentRecord(name="Player", connections=["Data"]),
        ComponentRecord(name="Data"),
        ComponentRecord(name="Loose part"),
    ]
    dot = _overview_dot(kb) or ""
    assert "start -> c1;" in dot and "c1 -> c2;" in dot
    assert "start -> c2;" not in dot  # no invented direct arrow
    assert "start -> c3 [style=dotted" in dot  # unrecorded connection: dotted


def test_ffprobe_tracks_and_base_os_and_researcher_title() -> None:
    from autopsy.report.researcher import _Glossary, _needs_html, work_title

    kb = _kb()
    kb.findings.append(
        _f("media", {"track_type": "video", "duration": "60"}, target=f"{_ROOT}/clip.avi")
    )
    assert dict((k, n) for k, n, _ in inventory(kb))["movies"] == 3
    kb.layers.guest.runtime = [".NET Framework"]
    kb.layers.host.base_os = "windows"
    kb.findings = [f for f in kb.findings if f.kind != "authored-documentation"]
    row = _needs_html(kb, _Glossary())
    assert "windows" in row.split("Operating system", 1)[1].split("</tr>", 1)[0]
    kb.findings.append(
        _f("provenance", {"title": "Sample Disc One Extended"}, authority=Authority.HUMAN)
    )
    assert work_title(kb)[0] == "Sample Disc One Extended"  # a contained clue never outranks it


# --- host requirements, generic risks, platform-grouped runbook ---------------------------------


def _kb_with_requirements() -> IntakeReport:
    from autopsy.domain.model.layers import HostRequirement

    kb = _kb()
    kb.layers.host.requirements = [
        HostRequirement(
            property="resolution",
            value="640x480",
            source="Director movie config (stage): 9 of 10 movies; also 1024x768 (stored Finder)",
        ),
        HostRequirement(
            property="colour depth",
            value="8-bit (256 colours)",
            source="Director movie config (bit depth): 10 of 10 movies",
        ),
        HostRequirement(
            property="memory",
            value="2500 KB partition (2000 KB minimum)",
            source="SIZE resource: Start: 2500 KB preferred, 2000 KB minimum (SIZE -1)",
        ),
        HostRequirement(
            property="os",
            value="Use System 7.1 or later.",
            source="shipped documentation disc.iso.unpacked/Read Me",
        ),
        HostRequirement(
            property="volume name",
            value="SAMPLEVOL",
            source="12 member(s) reference absolute paths 'SAMPLEVOL:…'",
        ),
    ]
    kb.generic_risks = [
        FidelityRisk(
            layer=Layer.HOST,
            property="GENERICRISK gamma",
            note="GENERICRISK gamma shift between platforms",
            basis="template",
        )
    ]
    return kb


def test_section_four_reads_the_declared_requirements_with_sources() -> None:
    doc = render_researcher_report_html(KBBundle(manifest=_kb_with_requirements()), date="d")
    needs = doc[doc.index("4. What it needs to run") : doc.index("5. What is at risk")]
    assert "640x480" in needs and "settings stored in the Director files (9 of 10 movies)" in needs
    assert "8-bit (256 colours)" in needs
    assert "2500 KB partition" in needs and "memory setting stored in the program (Start)" in needs
    assert "Use System 7.1 or later." in needs and "shipped documentation (Read Me)" in needs
    assert "SAMPLEVOL" in needs and "Disc name to keep" in needs
    assert "SIZE resource" not in needs and "Director movie config" not in needs
    assert "GENERICRISK" not in doc  # generic risks are annex-only
    assert "analysis reference: " + _JOB in doc


def test_annex_shows_requirements_generic_risks_and_platform_runbook() -> None:
    from autopsy.domain.model import Runbook, RunbookStep
    from autopsy.report.report_html import render_report_html

    kb = _kb_with_requirements()
    runbook = Runbook(
        title="t",
        steps=[
            RunbookStep(layer=Layer.HOST, text="ALLSTEP mount the disc read-only"),
            RunbookStep(layer=Layer.GUEST, text="WINSTEP install the saver", platform="windows"),
            RunbookStep(layer=Layer.GUEST, text="OSXSTEP copy the bundle", platform="macosx"),
            RunbookStep(layer=Layer.GUEST, text="LAUNCHSTEP start the work"),
        ],
    )
    page = render_report_html(KBBundle(manifest=kb), runbook=runbook)
    assert "Generic risks for this runtime family (not observed)" in page
    assert "GENERICRISK gamma shift" in page
    assert "Director movie config (bit depth): 10 of 10 movies" in page  # annex keeps the record
    win = page[page.index("Setup — Windows version") : page.index("Setup — Mac OS X version")]
    osx = page[page.index("Setup — Mac OS X version") :]
    osx = osx[: osx.index("</ol>")]
    # each version gets the complete sequence: shared steps keep their place around its own
    assert win.index("ALLSTEP") < win.index("WINSTEP") < win.index("LAUNCHSTEP")
    assert "OSXSTEP" not in win
    assert osx.index("ALLSTEP") < osx.index("OSXSTEP") < osx.index("LAUNCHSTEP")
    assert "WINSTEP" not in osx


def test_requirements_keep_documented_screen_and_base_os() -> None:
    kb = _kb_with_requirements()
    kb.layers.host.requirements = [r for r in kb.layers.host.requirements if r.property == "memory"]
    kb.layers.guest.runtime = [".NET Framework"]
    kb.layers.host.base_os = "windows"
    kb.findings.append(
        _f(
            "authored-documentation",
            {
                "path": "disc.iso.unpacked/Manual",
                "requirements": [
                    {"sentence": "A 13-inch colour monitor is needed.", "kinds": ["display"]},
                    {"sentence": "A 68030 processor or better.", "kinds": ["cpu"]},
                ],
            },
        )
    )
    doc = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    needs = doc[doc.index("4. What it needs to run") : doc.index("5. What is at risk")]
    assert "13-inch colour monitor" in needs and "68030 processor" in needs
    assert "windows" in needs.split("Operating system", 1)[1].split("</tr>", 1)[0]
    assert ">Screen size</td><td>unknown" not in needs
    assert ">Colour depth</td><td>unknown" not in needs  # the quoted display line covers it


# --- network use -------------------------------------------------------------------------------


def test_network_line_follows_the_network_use_verdict() -> None:
    from autopsy.domain.model.layers import NetworkUse
    from autopsy.report.researcher import network_line

    kb = _kb()
    for use, want in (
        (
            NetworkUse(verdict="fetches", fetched=["data.example"], opened=["home.example"]),
            "uses the internet (it fetches fixed addresses from data.example); also links out to "
            "web pages "
            "(home.example)",
        ),
        (NetworkUse(verdict="opens", opened=["home.example"]), "links out to web pages (home"),
        (
            NetworkUse(verdict="mentions-only", mentioned=["press.example"]),
            "does not use the internet (web addresses only appear in its text or documents: "
            "press.example)",
        ),
        (NetworkUse(verdict="none"), "does not use the internet"),
    ):
        kb.layers.network.network_use = use  # assignment marks the field as recorded
        assert network_line(kb).startswith(want)
    doc = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    needs = doc[doc.index("4. What it needs to run") : doc.index("5. What is at risk")]
    assert "does not use the internet" in needs


def test_network_line_derives_the_verdict_for_an_old_record() -> None:
    from autopsy.domain.model import NetworkEndpoint
    from autopsy.report.researcher import network_line

    kb = IntakeReport.model_validate(_kb().model_dump(mode="json", exclude={"layers"}))
    kb.layers.network.endpoints = [NetworkEndpoint(url="http://www.w3.org/1999/xhtml")]
    assert "network_use" not in kb.layers.network.model_fields_set  # a pre-verdict record
    assert network_line(kb).startswith("does not use the internet")


def test_partial_requirements_fill_screen_and_colours_from_the_host_fields() -> None:
    """One declared requirement (memory) must not hide the screen size / display the analysis
    derived from the image: missing properties fall back to the populated host fields."""
    kb = _kb_with_requirements()
    kb.layers.host.requirements = [r for r in kb.layers.host.requirements if r.property == "memory"]
    kb.layers.host.resolution, kb.layers.host.display = "640x512", "HIRES+LACE"
    doc = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    needs = doc[doc.index("4. What it needs to run") : doc.index("5. What is at risk")]
    assert ">Screen size</td><td>640x512" in needs and "HIRES+LACE" in needs
    assert ">Screen size</td><td>unknown" not in needs
    assert ">Colour depth</td><td>unknown" not in needs
    assert "2500 KB partition" in needs
