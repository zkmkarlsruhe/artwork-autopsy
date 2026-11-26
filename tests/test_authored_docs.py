"""Shipped documentation (Read Me / manual) as evidence: detection, decoding, the extracted launch /
requirement / credit hints, and how the entry point, the base VM and the prompts use them. All
fixtures are synthetic, built here; the product names are made up.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.graph.projection import _project_base_vm
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.phases.findings import _is_identity_finding
from autopsy.domain.phases.static import _apply_entry_point_finding
from autopsy.domain.phases.synthesis import report_fact_table
from autopsy.static.tools import extract_meta
from autopsy.static.tools.authored_docs import authored_docs, is_documentation_name
from autopsy.static.tools.entry_point import entry_point
from tests.test_hyperstudio import _home_stack, _write_work
from tests.test_mac_resource import _build_appledouble


def _kb() -> IntakeReport:
    return IntakeReport(job_id="doc", source=SourceInfo(key="local", filename="disc.zip"))


def _finder(path: Path, type_code: bytes, creator: bytes) -> None:
    sidecar = path.with_name("._" + path.name)
    sidecar.write_bytes(_build_appledouble({9: type_code + creator + b"\x00" * 24}))


def _docs(root: Path) -> dict[str, dict]:
    return {
        f.detail["path"]: f.detail
        for f in authored_docs(str(root), _kb())
        if f.kind == "authored-documentation"
    }


def _search(root: Path) -> Finding | None:
    return next(
        (f for f in authored_docs(str(root), _kb()) if f.kind == "documentation-search"), None
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Read Me 1st", True),
        ("README.TXT", True),
        ("lisez-moi.rtf", True),
        ("leesmij.html", True),
        ("Léame", True),
        ("Liesmich.txt", True),
        ("Sample 7.5 --Read Me", True),
        ("license.txt", True),
        ("readmeat.txt", False),
        ("Thread Meter", False),
        ("Index.html", False),
    ],
)
def test_documentation_names_in_several_languages(name: str, expected: bool) -> None:
    assert is_documentation_name(name) is expected


def test_classic_mac_readme_macroman_cr_and_requirements(tmp_path: Path) -> None:
    text = (
        "Welcome to Example Disc\r\rFor best results:\r\t1) Use System 7.1 or later.\r"
        "\t2) Have at least 4 MB of RAM, 8 is better.\r"
        "\t3) Install QuickTime 2.0 before starting.\r\rExampleView\u2122 is a trademark.\r"
    ).encode("mac_roman")
    doc = tmp_path / "Read Me 1st"
    doc.write_bytes(text)
    _finder(doc, b"TEXT", b"ttxt")
    d = _docs(tmp_path)["Read Me 1st"]
    assert d["finder_type"] == "TEXT" and d["format"] == "text" and d["language"] == "en"
    assert "ExampleView™" in d["excerpt"] and "\r" not in d["excerpt"]
    kinds = {k for r in d["requirements"] for k in r["kinds"]}
    assert {"os", "ram", "software"} <= kinds
    os_req = next(r for r in d["requirements"] if r["os"])
    assert os_req["os"] == [{"family": "classic-mac", "versions": ["7.1"]}]
    assert os_req["sentence"] == "1) Use System 7.1 or later."


def test_simpletext_read_only_is_a_document_whatever_its_name(tmp_path: Path) -> None:
    doc = tmp_path / "Before You Begin"
    doc.write_bytes(b"Turn off virtual memory before you begin.\r")
    _finder(doc, b"ttro", b"ttxt")
    other = tmp_path / "Install Helper"  # readme-class NAME, but an application
    other.write_bytes(b"\x00\x01\x02" * 50)
    _finder(other, b"APPL", b"XXXX")
    assert set(_docs(tmp_path)) == {"Before You Begin"}


def test_utf16_readme_decodes(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_bytes("Run SETUP.EXE from the disc.".encode("utf-16"))
    assert _docs(tmp_path)["readme.txt"]["excerpt"] == "Run SETUP.EXE from the disc."


def test_html_readme_launch_hint_resolves_to_a_bundle_member(tmp_path: Path) -> None:
    saver = tmp_path / "osx" / "Demo Drift.saver" / "Contents"
    saver.mkdir(parents=True)
    (saver / "Info.plist").write_bytes(b"<plist/>")
    (tmp_path / "windows").mkdir()
    (tmp_path / "windows" / "Demo Drift.scr").write_bytes(b"MZ")
    (tmp_path / "leesmij.html").write_text(
        "<html><head><meta charset='utf-8'><title>Demo</title></head><body>"
        "<p>De screensaver is beschikbaar voor Windows (2000/XP) en OS X.</p>"
        "<p>OS X: dubbelklik op Demo Drift.saver, de screensaver wordt dan ge&iuml;nstalleerd;</p>"
        "<script>var x = 'double-click Demo Drift.scr';</script></body></html>",
        encoding="utf-8",
    )
    d = _docs(tmp_path)["leesmij.html"]
    assert d["language"] == "nl" and "script" not in d["excerpt"]
    hint = next(h for h in d["launch"] if "dubbelklik" in h["verbs"])
    assert hint["members"] == ["osx/Demo Drift.saver"]  # the longer name wins over "demo drift"
    win = [o for r in d["requirements"] for o in r["os"] if o["family"] == "windows"]
    assert win == [{"family": "windows", "versions": ["2000", "xp"]}]


def _tika(monkeypatch: pytest.MonkeyPatch, content: str | None) -> None:
    monkeypatch.setattr(extract_meta, "_tika_base_url", lambda: "http://tika.invalid")
    monkeypatch.setattr(
        extract_meta,
        "_request_rmeta",
        lambda base, data: None if content is None else [{"X-TIKA:content": content}],
    )


_PDF_TEXT = (
    "Example Atlas a cd-rom by A. Maker\n\n"
    "To enter Example Atlas, double-click on the icon “START STACK”.\n\n"
    "SYSTEM REQUIREMENTS: Example Atlas is designed for\nMacintosh computers running OS X "
    "version 10.4.11 or later.\n\n"
    "©1997, 2008 A. Maker\n\nAll Rights Reserved\nISBN 0-000000-00-0\n"
)


def test_pdf_text_via_tika_yields_all_three_hint_kinds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tika(monkeypatch, _PDF_TEXT)
    (tmp_path / "Read Me.pdf").write_bytes(b"%PDF-1.4 synthetic")
    (tmp_path / "START STACK").write_bytes(b"\x00" * 16)
    (tmp_path / "OTHER STACK").write_bytes(b"\x00" * 16)
    [f] = authored_docs(str(tmp_path), _kb())
    assert f.kind == "authored-documentation" and f.authority is Authority.PUBLISHER
    assert _is_identity_finding(f)  # the finding cap never drops it
    d = f.detail
    assert d["format"] == "pdf" and d["text_source"] == "Tika text"
    assert d["launch"][0]["members"] == ["START STACK"]
    osx = next(o for r in d["requirements"] for o in r["os"])
    assert osx == {"family": "macosx", "versions": ["10.4.11"]}
    assert "OS X version 10.4.11" in next(r["sentence"] for r in d["requirements"] if r["os"])
    credits = d["credits"]
    assert any(c["years"] == ["1997", "2008"] for c in credits)
    assert any(c.get("isbn") == "0000000000" for c in credits)


def test_pdf_without_tika_is_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tika(monkeypatch, None)
    (tmp_path / "Read Me.pdf").write_bytes(b"%PDF-1.4 synthetic")
    d = _docs(tmp_path)["Read Me.pdf"]
    assert d["excerpt"] == "" and d["launch"] == [] and "not extracted" in d["note"]


def test_documents_inside_an_application_bundle_are_the_players_not_the_works(
    tmp_path: Path,
) -> None:
    res = tmp_path / "Player.app" / "Contents" / "Resources"
    res.mkdir(parents=True)
    (res / "ReadMe.txt").write_text("Open the player.", encoding="utf-8")
    assert _docs(tmp_path) == {}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def test_documented_stack_decides_among_undecided_candidates(tmp_path: Path) -> None:
    _write_work(tmp_path / "WORK")
    (tmp_path / "WORK" / "Read Me.txt").write_text(
        'To start, double-click the icon "HOME".', encoding="utf-8"
    )
    out = entry_point(str(tmp_path), _kb())
    assert not any(f.kind == "entry-candidates" for f in out)
    ep = EntryPoint.model_validate(
        next(f for f in out if f.kind == "entry-point").detail["entry_point"]
    )
    assert ep.path == "WORK/HOME" and ep.kind == "hyperstudio-stack"
    assert ep.authority is Authority.PUBLISHER and "Read Me.txt" in ep.evidence


def test_documentation_naming_two_candidates_goes_to_the_judge(tmp_path: Path) -> None:
    _write_work(tmp_path / "WORK")
    (tmp_path / "WORK" / "readme.txt").write_text(
        'Double-click "HOME" or open "room stack".', encoding="utf-8"
    )
    out = entry_point(str(tmp_path), _kb())
    cand = next(f for f in out if f.kind == "entry-candidates")
    assert {d["member"] for d in cand.detail["documented_launch"]} == {
        "WORK/HOME",
        "WORK/rooms/room stack",
    }


def test_documented_launch_replaces_a_missing_entry(tmp_path: Path) -> None:
    (tmp_path / "Viewer.app" / "Contents").mkdir(parents=True)  # no Info.plist: no resolver hit
    (tmp_path / "Viewer.app" / "Contents" / "PkgInfo").write_bytes(b"APPL????")
    (tmp_path / "README").write_text("Double-click Viewer.app to begin.", encoding="utf-8")
    [f] = entry_point(str(tmp_path), _kb())
    ep = f.detail["entry_point"]
    assert ep["path"] == "Viewer.app" and ep["authority"] == "publisher"


def test_a_header_entry_keeps_precedence_and_records_the_conflict(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<html>start</html>", encoding="utf-8")
    (tmp_path / "gallery.html").write_text("<html>g</html>", encoding="utf-8")
    (tmp_path / "readme.html").write_text(
        "<p>Open gallery.html in your browser.</p>", encoding="utf-8"
    )
    [f] = entry_point(str(tmp_path), _kb())
    ep = f.detail["entry_point"]
    assert ep["path"] == "index.html" and ep["authority"] == "deterministic"
    assert "CONFLICT" in ep["evidence"] and "gallery.html" in ep["evidence"]


def test_a_readme_page_is_never_the_web_entry(tmp_path: Path) -> None:
    (tmp_path / "readme.html").write_text("<p>About this disc.</p>", encoding="utf-8")
    (tmp_path / "work.html").write_text("<html>the work</html>", encoding="utf-8")
    [f] = entry_point(str(tmp_path), _kb())
    assert f.detail["entry_point"]["path"] == "work.html"


def test_a_publisher_entry_outranks_a_guess_when_folded() -> None:
    kb = _kb()

    def _ep(path: str, authority: Authority) -> Finding:
        ep = EntryPoint(path=path, kind="k", authority=authority, evidence="e")
        return Finding(
            kind="entry-point",
            layer=Layer.GUEST,
            summary=path,
            detail={"entry_point": ep.model_dump()},
            evidence="e",
            source_tool="t",
        )

    kb.findings += [_ep("guess", Authority.LLM_FALLBACK), _ep("doc", Authority.PUBLISHER)]
    _apply_entry_point_finding(kb)
    assert kb.entry_point is not None and kb.entry_point.path == "doc"


# ---------------------------------------------------------------------------
# Base VM
# ---------------------------------------------------------------------------


def _doc_finding(sentence: str, os_: list[dict]) -> Finding:
    return Finding(
        kind="authored-documentation",
        layer=Layer.GUEST,
        summary="shipped documentation Read Me.pdf",
        detail={
            "path": "Read Me.pdf",
            "format": "pdf",
            "language": "en",
            "excerpt": f"Example Atlas. {sentence}",
            "launch": [],
            "requirements": [
                {"sentence": sentence, "kinds": ["os"], "os": os_, "requirement": True}
            ],
            "credits": [],
        },
        evidence="t",
        source_tool="authored_docs",
        authority=Authority.PUBLISHER,
        target_path="Read Me.pdf",
    )


def _classic_kb() -> IntakeReport:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="stack with 68k button code",
            detail={"module_id": "hyperstudio", "base_vm": "mac-os-9", "arch": "68k"},
            evidence="t",
            source_tool="t",
        )
    )
    return kb


_OSX_REQ = "Example Atlas runs on Mac OS X version 10.4.11 or later."


def test_documented_os_x_requirement_beats_classic_code_and_records_the_conflict() -> None:
    kb = _classic_kb()
    kb.findings.append(_doc_finding(_OSX_REQ, [{"family": "macosx", "versions": ["10.4.11"]}]))
    _project_base_vm(kb)
    host = kb.layers.host
    assert host.base_os == "mac-os-x-tiger"
    assert "CONFLICT" in host.base_vm_rationale and "mac-os-9" in host.base_vm_rationale
    assert "10.4.11" in host.base_vm_rationale


def _project_full(kb: IntakeReport) -> None:
    from autopsy.domain.graph import build_run_graph, project

    kb.run_graph = build_run_graph(kb, None)
    project(kb)


def test_os_x_base_drops_the_os9_68k_caveat_and_names_an_inferred_risk() -> None:
    from autopsy.domain.runbook import base_vm_label, build_runbook

    kb = _classic_kb()
    kb.findings.append(_doc_finding(_OSX_REQ, [{"family": "macosx", "versions": ["10.4.11"]}]))
    _project_full(kb)
    host = kb.layers.host
    assert host.base_os == "mac-os-x-tiger" and "68k" in (host.arch or "")
    assert "68k emulator" not in base_vm_label(host)
    assert not any("68k emulator" in s.text for s in build_runbook(kb).steps)
    risk = next(r for r in kb.fidelity_risks if r.property.startswith("68k code not executed"))
    assert risk.basis == "inferred"


def test_bundled_nba_player_replaces_the_generic_68k_risk() -> None:
    kb = _classic_kb()
    kb.findings.append(_doc_finding(_OSX_REQ, [{"family": "macosx", "versions": ["10.4.11"]}]))
    nba = Finding(
        kind="nba-support",
        layer=Layer.GUEST,
        summary="player names NBAs",
        detail={
            "player": "P.app/Contents/MacOS/P",
            "referenced": {"Quit": 1},
            "replaced_natively": ["Quit"],
            "not_replaced": [],
        },
        evidence="t",
        source_tool="nba_support",
    )
    _project_full(kb)  # first round: no player found yet -> the generic risk
    assert any(r.property.startswith("68k code not executed") for r in kb.fidelity_risks)
    kb.findings.append(nba)
    _project_full(kb)  # the player found later retracts it
    props = [r.property for r in kb.fidelity_risks]
    assert "NBAs re-implemented natively by P.app/Contents/MacOS/P" in props
    assert not any(p.startswith("68k code not executed") for p in props)


def test_without_documentation_the_code_pick_stands() -> None:
    kb = _classic_kb()
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"


def test_agreeing_documentation_is_recorded_not_repicked() -> None:
    kb = _classic_kb()
    kb.findings.append(
        _doc_finding("Use System 7.1 or later.", [{"family": "classic-mac", "versions": ["7.1"]}])
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"
    assert "agrees" in kb.layers.host.base_vm_rationale


def test_an_unsatisfiable_documented_requirement_keeps_the_code_pick() -> None:
    kb = _classic_kb()
    kb.findings.append(
        _doc_finding("Requires Mac OS X 10.9.", [{"family": "macosx", "versions": ["10.9"]}])
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"
    assert "no catalog base satisfies it" in kb.layers.host.base_vm_rationale


def test_a_human_base_os_is_never_overridden_by_documentation() -> None:
    kb = _classic_kb()
    kb.layers.host.base_os = "windows-98"
    kb.findings.append(_doc_finding(_OSX_REQ, [{"family": "macosx", "versions": ["10.4.11"]}]))
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-98"


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------


def test_documentation_reaches_the_analyst_leads_and_the_synthesis_table() -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads

    kb = _classic_kb()
    kb.findings.append(_doc_finding(_OSX_REQ, [{"family": "macosx", "versions": ["10.4.11"]}]))
    leads = _deterministic_leads(kb)
    assert "SHIPPED DOCUMENTATION" in leads and _OSX_REQ in leads
    table = report_fact_table(kb)
    assert "SHIPPED DOCUMENTATION" in table and _OSX_REQ in table


# ---------------------------------------------------------------------------
# NBA support of a bundled player (same evidence family: what the disc itself states)
# ---------------------------------------------------------------------------


def _named_fork(rtype: bytes, names: list[str], body: bytes = b"\x60\x0a\x00\x00NB") -> bytes:
    """A raw resource fork holding one ``rtype`` resource per name (68k BRA.S bodies)."""
    data = b"".join(struct.pack(">I", len(body)) + body for _ in names)
    namelist = b"".join(bytes([len(n)]) + n.encode("mac_roman") for n in names)
    refs, name_off = b"", 0
    for i, n in enumerate(names):
        refs += struct.pack(">hHB", 128 + i, name_off, 0) + (i * (4 + len(body))).to_bytes(3, "big")
        refs += b"\x00" * 4
        name_off += 1 + len(n)
    typelist = struct.pack(">H", 0) + rtype + struct.pack(">HH", len(names) - 1, 10)
    map_body = b"\x00" * 24 + struct.pack(">HH", 28, 28 + len(typelist) + len(refs))
    rmap = map_body + typelist + refs + namelist
    return (
        struct.pack(">4I", 256, 256 + len(data), len(data), len(rmap)) + b"\x00" * 240 + data + rmap
    )


def test_player_nba_replacements_are_compared_with_the_stacks_nbas(tmp_path: Path) -> None:
    from autopsy.domain.graph.projection import _seed_nba_fidelity_risks
    from autopsy.static.tools.mac_resource import carrier_verdict
    from autopsy.static.tools.nba_support import nba_support

    for name, nbas in (("HOME", ["Quit", "HideCursor"]), ("ROOM", ["HideCursor", "Sparkle"])):
        (tmp_path / name).write_bytes(_home_stack())
        (tmp_path / f"._{name}").write_bytes(
            _build_appledouble({9: b"StakHSTU" + b"\x00" * 24, 2: _named_fork(b"NBAs", nbas)})
        )
    assert carrier_verdict(str(tmp_path / "._ROOM"))["nba_names"] == ["HideCursor", "Sparkle"]
    exe = tmp_path / "Player.app" / "Contents" / "MacOS" / "Player"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(
        b"\xfe\xed\xfa\xce"
        + b"\x00" * 60
        + b"unsupported NBA %@\x00Quit\x00HideCursor\x00Sparkles\x00"
    )
    [f] = nba_support(str(tmp_path), _kb())
    assert f.detail["referenced"] == {"Quit": 1, "HideCursor": 2, "Sparkle": 1}
    assert f.detail["replaced_natively"] == ["HideCursor", "Quit"]
    assert f.detail["not_replaced"] == ["Sparkle"]  # "Sparkles" is not the whole C string
    assert f.detail["referenced_by"]["HideCursor"] == ["HOME", "ROOM"]
    kb = _kb()
    kb.findings.append(f)
    _seed_nba_fidelity_risks(kb)
    props = {r.property: r.note for r in kb.fidelity_risks}
    assert (
        "Sparkle (1 stack(s))"
        in props["NBAs without a native replacement in Player.app/Contents/MacOS/Player"]
    )
    assert (
        "HideCursor (2 stack(s))"
        in props["NBAs re-implemented natively by Player.app/Contents/MacOS/Player"]
    )


def test_no_player_that_mentions_nbas_no_finding(tmp_path: Path) -> None:
    from autopsy.static.tools.nba_support import nba_support

    (tmp_path / "HOME").write_bytes(_home_stack())
    (tmp_path / "._HOME").write_bytes(
        _build_appledouble({9: b"StakHSTU" + b"\x00" * 24, 2: _named_fork(b"NBAs", ["Quit"])})
    )
    exe = tmp_path / "Other.app" / "Contents" / "MacOS" / "Other"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"\xfe\xed\xfa\xce" + b"\x00" * 60 + b"Quit\x00")
    assert nba_support(str(tmp_path), _kb()) == []


# ---------------------------------------------------------------------------
# Review follow-ups: negation, version-level agreement, zeroed Finder info
# ---------------------------------------------------------------------------


def test_a_prohibition_never_decides_the_entry(tmp_path: Path) -> None:
    _write_work(tmp_path / "WORK")
    (tmp_path / "WORK" / "readme.txt").write_text('Do not open "HOME" directly.', encoding="utf-8")
    out = entry_point(str(tmp_path), _kb())
    assert not any(f.kind == "entry-point" for f in out)
    assert any(f.kind == "entry-candidates" for f in out)


def test_a_negated_requirement_never_picks_the_base() -> None:
    kb = _classic_kb()
    finding = _doc_finding(
        "Does not run on Mac OS X 10.4.", [{"family": "macosx", "versions": ["10.4"]}]
    )
    finding.detail["requirements"][0]["negated"] = True
    kb.findings.append(finding)
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"


def test_same_family_but_newer_documented_version_is_a_conflict() -> None:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="native_pe",
            detail={"module_id": "native_pe", "base_vm": "windows-xp"},
            evidence="t",
            source_tool="t",
        )
    )
    kb.findings.append(
        _doc_finding("Requires Windows 7 or later.", [{"family": "windows", "versions": ["7"]}])
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-7"
    assert "CONFLICT" in kb.layers.host.base_vm_rationale


def test_zeroed_finder_info_falls_back_to_the_name(tmp_path: Path) -> None:
    doc = tmp_path / "Read Me.txt"
    doc.write_text("Use System 7.1 or later.", encoding="utf-8")
    _finder(doc, b"\x00\x00\x00\x00", b"\x00\x00\x00\x00")
    d = _docs(tmp_path)["Read Me.txt"]
    assert d["finder_type"] is None and d["requirements"]


# ---------------------------------------------------------------------------
# A publisher- or human-named entry is resolved; an LLM pick stays open
# ---------------------------------------------------------------------------


def _candidates_kb(authority: Authority | None) -> IntakeReport:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="entry-candidates",
            layer=Layer.GUEST,
            summary="2 stacks — start not resolvable from bytes",
            detail={"stacks": [{"path": "A"}, {"path": "B"}]},
            evidence="t",
            source_tool="entry_point",
        )
    )
    if authority is not None:
        kb.entry_point = EntryPoint(
            path="A", kind="hyperstudio-stack", authority=authority, evidence="e"
        )
    return kb


@pytest.mark.parametrize(
    ("authority", "resolved"),
    [
        (Authority.DETERMINISTIC, True),
        (Authority.HUMAN, True),
        (Authority.PUBLISHER, True),
        (Authority.LLM_FALLBACK, False),
        (None, False),
    ],
)
def test_entry_resolution_by_authority_across_consumers(
    authority: Authority | None, resolved: bool
) -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads
    from autopsy.ai.understand import template_understand_doc
    from autopsy.domain.phases.gates import deterministic_done_gate, entry_resolved

    kb = _candidates_kb(authority)
    assert entry_resolved(kb.entry_point) is resolved
    assert deterministic_done_gate(kb) is resolved  # nothing else open in this KB
    assert ("ENTRY UNDECIDED" in _deterministic_leads(kb)) is not resolved
    undecided = any("undecided" in q for q in template_understand_doc(kb).open_questions)
    assert undecided is not resolved
    if authority is not None:
        state = "resolved" if resolved else "UNRESOLVED"
        assert f"entry point: A ({authority.value}, {state}" in report_fact_table(kb)


def test_hyperstudio_catalog_defers_nba_risk_to_the_nba_support_finding() -> None:
    from autopsy.runtime.catalog import load_catalog

    modules, _fallback = load_catalog()
    text = str(next(m for m in modules if m.id == "hyperstudio"))
    assert "silently no-op on players that cannot load them (OS X Legacy Player" not in text
    assert "nba-support" in text


# ---------------------------------------------------------------------------
# Branch review: setup verbs never decide, requirement context, CPU-aware OS X pick
# ---------------------------------------------------------------------------


def test_a_copy_instruction_is_a_hint_not_a_launch(tmp_path: Path) -> None:
    _write_work(tmp_path / "WORK")
    (tmp_path / "WORK" / "readme.txt").write_text(
        'Copy "room stack" to your hard disk.', encoding="utf-8"
    )
    out = entry_point(str(tmp_path), _kb())
    assert not any(f.kind == "entry-point" for f in out)
    [hint] = _docs(tmp_path / "WORK")["readme.txt"]["launch"]
    assert hint["action"] == "setup" and hint["members"] == ["rooms/room stack"]


def test_a_launch_verb_in_a_setup_sentence_still_launches(tmp_path: Path) -> None:
    (tmp_path / "Viewer.app" / "Contents").mkdir(parents=True)
    (tmp_path / "Viewer.app" / "Contents" / "PkgInfo").write_bytes(b"APPL????")
    (tmp_path / "README").write_text(
        "Double-click Viewer.app and it will be installed.", encoding="utf-8"
    )
    [f] = entry_point(str(tmp_path), _kb())
    assert f.detail["entry_point"]["path"] == "Viewer.app"


def test_a_changelog_os_mention_is_not_a_requirement(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text(
        "Version 1.1\n\nFixed a crash under Windows 98.\n\nSystem requirements:\nWindows XP.\n",
        encoding="utf-8",
    )
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.txt"]["requirements"]}
    assert reqs == {"Fixed a crash under Windows 98.": False, "Windows XP.": True}


def test_a_changelog_mention_never_overrides_the_base() -> None:
    kb = _classic_kb()
    finding = _doc_finding(
        "Fixed a crash under Windows 98.", [{"family": "windows", "versions": ["98"]}]
    )
    finding.detail["requirements"][0]["requirement"] = False
    kb.findings.append(finding)
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"


def test_documented_os_x_version_never_picks_a_base_the_code_cannot_run() -> None:
    from tests.test_macosx_native import _toolchain

    kb = _kb()
    kb.findings.append(_toolchain("App", {"cpu": "ppc64", "file_type": "execute", "min_os": None}))
    kb.findings.append(
        _doc_finding("Requires Mac OS X 10.5.", [{"family": "macosx", "versions": ["10.5"]}])
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None
    assert "no catalog base satisfies it" in kb.layers.host.base_vm_rationale


def test_a_requirements_heading_covers_every_item_of_its_list(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text(
        "System requirements:\n- 64 MB RAM\n- Windows XP.\n\nFixed a crash under Windows 98.\n",
        encoding="utf-8",
    )
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.txt"]["requirements"]}
    assert reqs["- Windows XP."] is True and reqs["- 64 MB RAM"] is True
    assert reqs["Fixed a crash under Windows 98."] is False  # a new paragraph ends the section


def test_a_requirements_heading_then_a_blank_line_still_covers_the_list(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text(
        "SYSTEM REQUIREMENTS:\n\n- 8 MB RAM\n- Mac OS 8.6\n", encoding="utf-8"
    )
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.txt"]["requirements"]}
    assert reqs == {"- 8 MB RAM": True, "- Mac OS 8.6": True}


def test_html_requirements_list_is_one_section(tmp_path: Path) -> None:
    (tmp_path / "readme.html").write_text(
        "<h2>System requirements:</h2>\n\n<ul>\n<li>64 MB RAM</li>\n\n<li>Windows XP</li>\n</ul>"
        "<p>Fixed a crash under Windows 98.</p>",
        encoding="utf-8",
    )
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.html"]["requirements"]}
    assert reqs == {
        "\u2022 64 MB RAM": True,
        "\u2022 Windows XP": True,
        "Fixed a crash under Windows 98.": False,
    }


def test_a_requirements_heading_without_a_colon(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text(
        "System requirements\n- 64 MB RAM\n- Windows XP.\n", encoding="utf-8"
    )
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.txt"]["requirements"]}
    assert reqs == {"- 64 MB RAM": True, "- Windows XP.": True}


@pytest.mark.parametrize(
    "html",
    [
        "<pre>System requirements:\n- Windows XP\n\nFixed a crash under Windows 98.</pre>",
        "<h2>System requirements:</h2><p>64 MB RAM<br><br>Fixed a crash under Windows 98.</p>",
    ],
)
def test_html_paragraph_boundaries_end_a_requirements_section(tmp_path: Path, html: str) -> None:
    (tmp_path / "readme.html").write_text(html, encoding="utf-8")
    reqs = {r["sentence"]: r["requirement"] for r in _docs(tmp_path)["readme.html"]["requirements"]}
    assert reqs["Fixed a crash under Windows 98."] is False
    assert all(v for k, v in reqs.items() if "Windows 98" not in k)


def test_a_prose_sentence_is_not_a_requirements_heading(tmp_path: Path) -> None:
    (tmp_path / "readme.txt").write_text(
        "No installation required.\n\nFixed a crash under Windows 98.\n", encoding="utf-8"
    )
    [req] = _docs(tmp_path)["readme.txt"]["requirements"]
    assert req["requirement"] is False


@pytest.mark.parametrize(
    "heading", ["**System requirements**", "## System Requirements", "_Requirements_"]
)
def test_markdown_decorated_requirement_headings(tmp_path: Path, heading: str) -> None:
    (tmp_path / "readme.md").write_text(f"{heading}\n\n- Windows XP\n", encoding="utf-8")
    [req] = _docs(tmp_path)["readme.md"]["requirements"]
    assert req["requirement"] is True


# ---------------------------------------------------------------------------
# The search itself: "none shipped" stated, "present but unreadable" never reported as none
# ---------------------------------------------------------------------------


def test_no_documentation_is_stated_with_the_search_and_the_passed_over_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "Movie").write_bytes(b"\x00" * 64)
    (tmp_path / "index.html").write_text("<html><p>a page</p></html>", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("some notes", encoding="utf-8")
    typed = tmp_path / "Scene 1"
    typed.write_bytes(b"plain text, no readme name")
    _finder(typed, b"TEXT", b"ttxt")
    installer = tmp_path / "Install"
    installer.write_bytes(b"\x00" * 64)
    _finder(installer, b"APPL", b"inst")
    f = _search(tmp_path)
    assert f is not None and _is_identity_finding(f)
    d = f.detail
    assert d["status"] == "none-found" and d["scope"] == "volume" and d["unreadable"] == []
    assert d["searched"]["files"] == 5 and "read ?me" in d["searched"]["name_patterns"]
    passed = d["not_classified"]
    assert passed["count"] == 3
    assert passed["by_kind"] == {".html": 1, ".txt": 1, "Finder type TEXT": 1}
    assert set(passed["paths"]) == {"index.html", "notes.txt", "Scene 1"}
    assert d["named_not_documents"] == ["Install (Finder type APPL)"]
    assert "no shipped documentation found" in f.summary
    kb = _kb()
    kb.findings.append(f)
    table = report_fact_table(kb)
    assert "NO shipped documentation found" in table and "index.html" in table
    assert "Install (Finder type APPL)" in table


def test_no_documentation_reaches_leads_and_understand(tmp_path: Path) -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads
    from autopsy.ai.understand import _context_blocks

    (tmp_path / "Movie").write_bytes(b"\x00" * 64)
    kb = _classic_kb()
    kb.findings.extend(authored_docs(str(tmp_path), _kb()))
    for text in (_deterministic_leads(kb), _context_blocks(kb)):
        assert "NO shipped documentation found" in text and "do not ask" in text


def test_a_readable_document_emits_no_search_finding(tmp_path: Path) -> None:
    (tmp_path / "Read Me.txt").write_text("Double-click the movie.", encoding="utf-8")
    assert _search(tmp_path) is None


def test_documentation_present_but_unreadable_is_never_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tika(monkeypatch, None)  # the side-car is down
    (tmp_path / "Read Me.pdf").write_bytes(b"%PDF-1.4 synthetic")
    typed = tmp_path / "Read Me First"
    typed.write_bytes(bytes(range(32)) * 8)  # the Finder says text; the bytes are not
    _finder(typed, b"TEXT", b"ttxt")
    assert set(_docs(tmp_path)) == {"Read Me.pdf", "Read Me First"}
    f = _search(tmp_path)
    assert f is not None and f.detail["status"] == "present-unreadable"
    assert sorted(f.detail["unreadable"]) == ["Read Me First", "Read Me.pdf"]
    assert "PRESENT but UNREADABLE" in f.summary and "no shipped" not in f.summary
    kb = _kb()
    kb.findings.append(f)
    table = report_fact_table(kb)
    assert "never as absent" in table and "NO shipped documentation" not in table


def test_a_readme_named_binary_is_no_document_and_is_listed(tmp_path: Path) -> None:
    (tmp_path / "Install").write_bytes(bytes(range(32)) * 8)  # no Finder type: not text
    f = _search(tmp_path)
    assert f is not None and f.detail["status"] == "none-found"
    assert f.detail["named_not_documents"] == ["Install (no text)"]


def _nested_bundle(
    tmp_path: Path, inner: dict[str, bytes], *, disc: bytes | None = None, **limits: int
) -> IntakeReport:
    """Phase 1 over a zip whose documentation sits in a NESTED container (as on a disc image);
    ``disc`` replaces the inner container's bytes, ``limits`` go to ``phase1_static``."""
    import io
    import zipfile

    from autopsy.domain.model import Job, JobContext, JobStatus
    from autopsy.domain.phases.static import phase1_static
    from autopsy.storage.local import LocalStorage

    storage = LocalStorage(root=str(tmp_path / "state"))
    ws = Path(storage.workspace_path("job-doc"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in inner.items():
            zf.writestr(name, data)
    with zipfile.ZipFile(ws / "bundle.zip", "w") as zf:
        zf.writestr("disc.zip", buf.getvalue() if disc is None else disc)
    source = SourceInfo(key="local", filename="bundle.zip")
    job = Job(
        job_id="job-doc",
        source=source,
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )
    return phase1_static(job, IntakeReport(job_id="job-doc", source=source), storage, **limits)


def test_a_search_before_the_nested_unpack_never_survives(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Read Me.txt": b"Double-click Movie.", "Movie": b"\x00" * 8})
    assert [f.kind for f in kb.findings if "documentation" in f.kind] == ["authored-documentation"]


def _search_status(kb: IntakeReport) -> tuple[str, list[str], str]:
    [f] = [f for f in kb.findings if f.kind == "documentation-search"]
    return f.detail["status"], f.detail["unexpanded_containers"], f.summary


def test_an_unexpandable_container_makes_the_search_incomplete(tmp_path: Path) -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:  # stored, so the payload bytes sit verbatim in the zip
        zf.writestr("Read Me.txt", b"A" * 64)
    corrupt = buf.getvalue().replace(b"A" * 64, b"B" * 64)  # CRC mismatch: extraction fails
    kb = _nested_bundle(tmp_path, {}, disc=corrupt)
    status, unexpanded, summary = _search_status(kb)
    assert status == "incomplete" and unexpanded == ["disc.zip"]
    assert "disc.zip" in summary and "no shipped" not in summary
    table = report_fact_table(kb)
    assert "OPEN" in table and "disc.zip" in table and "NO shipped documentation" not in table


def test_a_spent_unpack_allowance_makes_the_search_incomplete(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Movie": b"\x00" * 50_000}, unpack_bytes=20_000)
    assert kb.budgets.unpack_exhausted
    status, unexpanded, _ = _search_status(kb)
    assert status == "incomplete" and unexpanded == ["disc.zip"]


def test_containers_left_by_the_recursion_bound_are_a_kb_fact(tmp_path: Path) -> None:
    import io
    import zipfile

    from autopsy.domain.phases.static import _recursively_unpack

    def _zip(members: dict[str, bytes]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in members.items():
                zf.writestr(name, data)
        return buf.getvalue()

    (tmp_path / "outer.zip").write_bytes(_zip({"inner.zip": _zip({"Movie": b"\x00" * 8})}))
    kb = _kb()
    _recursively_unpack(kb, tmp_path, max_rounds=1)
    [gap] = [f for f in kb.findings if f.source_tool == "unpack (nested recursion)"]
    nested = "outer.zip.unpacked/inner.zip"
    assert gap.detail["containers"] == [nested] and gap.detail["status"] == "flagged"
    f = next(f for f in authored_docs(str(tmp_path), kb) if f.kind == "documentation-search")
    assert f.detail["status"] == "incomplete" and f.detail["unexpanded_containers"] == [nested]
    # the member pass expands what the recursion left: the gap closes, the search is whole again
    from autopsy.static.tools.unpack import unpack

    unpack(str(tmp_path / nested), kb)
    f = next(f for f in authored_docs(str(tmp_path), kb) if f.kind == "documentation-search")
    assert f.detail["status"] == "none-found" and f.detail["unexpanded_containers"] == []


def test_one_search_over_the_final_tree(tmp_path: Path) -> None:
    kb = _nested_bundle(tmp_path, {"Movie": b"\x00" * 8, "notes.txt": b"some notes"})
    [f] = [f for f in kb.findings if f.kind == "documentation-search"]
    assert f.detail["status"] == "none-found" and f.detail["not_classified"]["count"] == 1


def test_an_oversized_manual_is_unread_not_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.static.tools import authored_docs as ad

    monkeypatch.setattr(ad, "_MAX_DOC_BYTES", 64)
    (tmp_path / "Manual.pdf").write_bytes(b"%PDF-1.4 " + b"x" * 100)
    f = _search(tmp_path)
    assert f is not None and f.detail["status"] == "present-unreadable"
    assert "over" in _docs(tmp_path)["Manual.pdf"]["note"]


def test_a_readme_that_cannot_be_opened_is_unread_not_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.static.tools import authored_docs as ad

    (tmp_path / "Read Me.txt").write_text("Double-click Movie.", encoding="utf-8")

    def _fail(path: Path, limit: int) -> bytes:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(ad, "read_capped", _fail)
    f = _search(tmp_path)
    assert f is not None and f.detail["status"] == "present-unreadable"
    assert f.detail["unreadable"] == ["Read Me.txt"]


def test_non_text_candidates_never_crowd_out_a_real_readme(tmp_path: Path) -> None:
    for i in range(20):
        (tmp_path / f"Install {i:02d}").write_bytes(bytes(range(32)) * 8)
    (tmp_path / "Read Me.txt").write_text("Double-click Movie.", encoding="utf-8")
    assert "Read Me.txt" in _docs(tmp_path) and _search(tmp_path) is None


def test_the_candidate_bound_makes_the_search_incomplete_not_none(tmp_path: Path) -> None:
    from autopsy.static.tools.authored_docs import _MAX_CANDIDATES

    for i in range(_MAX_CANDIDATES + 1):
        (tmp_path / f"Install {i:03d}").write_bytes(bytes(range(32)) * 8)
    f = _search(tmp_path)
    assert f is not None and f.detail["status"] == "incomplete"
    assert f.detail["candidates_not_read"] == [f"Install {_MAX_CANDIDATES:03d}"]
    kb = _kb()
    kb.findings.append(f)
    table = report_fact_table(kb)
    assert "OPEN" in table and "NO shipped documentation" not in table
