"""The Finder layer reaches the narrator, the synthesis fact table, the runbook and the report as
structured facts (lattice, pitch, bands, screen, icon designs) — not only as one-line summaries."""

from __future__ import annotations

import re

from autopsy.ai.understand import _context_blocks, template_understand_doc
from autopsy.domain.model import Finding, IntakeReport, KBBundle, Layer, SourceInfo
from autopsy.domain.phases.synthesis import finder_layer_facts, report_fact_table
from autopsy.domain.runbook import build_runbook, render_runbook_md
from autopsy.report.report_html import _finder_layout_html


def _volume(dominate: bool = True) -> Finding:
    return Finding(
        kind="finder-layout",
        layer=Layer.GUEST,
        summary="Finder layer of volume 'Vol'",
        evidence="catalog",
        source_tool="test",
        detail={
            "scope": "volume",
            "volume": "Vol",
            "visible_items": 400,
            "folders": 12,
            "windows_with_placed_items": 3,
            "empty_folders_with_window": 9,
            "screen": {"extent": [700, 900], "smallest_standard_fit": "1024x768"},
            "open_on_mount": {"desktop_folder": "Desktop Folder", "open_folder_list": None},
            "data_forks": {
                "files": 380,
                "empty": 0,
                "under_1k": 370,
                "resource_fork_is_only_icon": 360,
            },
            "custom_icons": {
                "items": 400 if dominate else 3,
                "share": 1.0 if dominate else 0.01,
                "designs": 2,
                "dominate": dominate,
                "by_design": [
                    {"design": "aaaa11112222", "items": 300, "types": ["ICN#", "icl8"]},
                    {"design": "bbbb33334444", "items": 100, "types": ["ICN#"]},
                ],
            },
        },
    )


def _window(scope: str = "root", pitch: int = 31, bands: bool = True) -> Finding:
    d: dict = {
        "scope": scope,
        "path": "" if scope == "root" else "Desktop Folder",
        "placed": 255,
        "view": "0x0100",
        "lattice": {
            "rows": 15,
            "cols": 17,
            "pitch_v": pitch,
            "pitch_h": pitch,
            "fill": 1.0,
            "overlap_px": [1, 1],
        },
        "coverage": 0.817,
        "custom_icon_designs": {"aaaa11112222": 255},
    }
    if bands:
        d["vertical_bands"] = {"count": 14, "longest_px": 732, "spanning_canvas": 14}
    return Finding(
        kind="finder-layout",
        layer=Layer.GUEST,
        summary="Finder layout",
        detail=d,
        evidence="catalog",
        source_tool="test",
    )


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.hfs"))
    kb.findings.extend(findings)
    return kb


def test_facts_carry_the_structure_bounded() -> None:
    kb = _kb(_volume(), _window("desktop"), *[_window() for _ in range(12)])
    facts = finder_layer_facts(kb)
    text = "\n".join(facts)
    assert (
        "lattice 17 cols x 15 rows at 31x31 px pitch, fill 100%, icons overlap by up to 1 px"
        in text
    )
    assert "14 continuous vertical band(s), 14 spanning the screen" in text
    assert "smallest standard screen showing it whole: 1024x768" in text
    assert "layout extent 900x700 px" in text
    assert "custom icons dominate" in text and "aaaa11112222 x300 (ICN#/icl8)" in text
    assert "desktop folder 'Desktop Folder'" in text
    assert sum("placed icon(s)" in f for f in facts) == 8  # bounded window lines


def test_narrator_synthesis_and_template_get_the_facts() -> None:
    kb = _kb(_volume(), _window())
    block = _context_blocks(kb)
    assert "<<<FINDER_LAYER" in block and "17 cols x 15 rows at 31x31 px pitch" in block
    assert "(Finder layer)" in block
    table = report_fact_table(kb)
    assert "--- FINDER LAYER" in table and "1024x768" in table
    assert "17 cols x 15 rows" in template_understand_doc(kb).how_it_behaves
    assert "Finder layer" not in report_fact_table(_kb())


def test_runbook_gets_finder_prerequisites_when_layout_is_content() -> None:
    from autopsy.domain.graph import project

    kb = _kb(_volume(), _window())
    project(kb)  # the screen + depth the layout needs are host requirements
    md = render_runbook_md(build_runbook(kb))
    assert "Screen resolution: 1024x768" in md and "stored Finder layout of volume 'Vol'" in md
    assert "Colour depth: at least 8-bit (256 colours)" in md and "(icl8)" in md
    assert "'Always snap to grid' OFF" in md and "READ-ONLY (as a CD-ROM)" in md
    assert "items of 'Desktop Folder' are drawn on the desktop" in md
    assert md.count("derived from the stored Finder layout") >= 4
    # host lines sort into Layer 1
    assert md.index("Screen resolution") < md.index("## Layer 2")


def test_runbook_trigger_is_generic() -> None:
    # tight lattice alone (no bands, custom icons rare) still triggers; a loose plain grid does not
    assert "snap to grid" in render_runbook_md(
        build_runbook(_kb(_volume(False), _window(pitch=31, bands=False)))
    )
    plain = build_runbook(_kb(_volume(False), _window(pitch=64, bands=False)))
    assert "snap to grid" not in render_runbook_md(plain) and not plain.verify


def test_report_states_the_finder_layer_as_evidence() -> None:
    html = _finder_layout_html(_kb(_volume(), _window()))
    assert "not an interpretation" in html and "17 cols x 15 rows at 31x31 px pitch" in html


def test_finder_wording_follows_the_carrier_tag_everywhere() -> None:
    """Finder data from AppleDouble sidecars in a zip (a Mac-made archive) is no disc: the report,
    the researcher report, the narrator and the synthesis fact table say "copy", never "disc"
    (regression: "When the disc is inserted, the Finder …" on five non-disc works)."""
    from autopsy.report.researcher import render_researcher_report_html

    def _sidecar(f: Finding) -> Finding:
        return f.model_copy(update={"detail": {**f.detail, "carrier": "appledouble"}})

    kb = _kb(_sidecar(_volume()), _sidecar(_window()))
    kb.source = SourceInfo(key="local", filename="work.zip")
    texts = {
        "report": _finder_layout_html(kb),
        "researcher": render_researcher_report_html(KBBundle(manifest=kb)),
        "narrator": _context_blocks(kb),
        "fact table": report_fact_table(kb),
    }
    for where, text in texts.items():
        assert not re.search(r"\bdisc\b", text, re.IGNORECASE), where
        assert "AppleDouble" in text or where == "researcher", where
    assert re.search(r"Opened in the Finder\b[^.]*, the copy shows 400 items", texts["researcher"])
    disc = _kb(_volume(), _window())  # a volume's own catalog, or a pre-tag record
    assert "When the disc is inserted, the Finder" in render_researcher_report_html(
        KBBundle(manifest=disc)
    )
    assert "the disc&rsquo;s catalog" in _finder_layout_html(disc).replace("&#x27;", "&rsquo;")
