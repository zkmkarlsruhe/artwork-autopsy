"""Personal contact data found in work content never reaches a report, a KB doc or a prompt.

A conference disc ships speakers' texts that carry their private mail addresses; the artist's-hand
harvest lifted one verbatim into a PDF meant for outside readers. Personal addresses and phone
numbers are masked (``j…@example.org``) where findings are made and again where the record is
written; role addresses (``info@``), domains and URLs stay — they name a publisher, not a person.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from types import SimpleNamespace

from autopsy.ai.investigate.deps import _activity
from autopsy.ai.investigate.tools.accumulator import _attach_guidance
from autopsy.domain.artist_hand import harvest_artist_hand
from autopsy.domain.kb import build_kb
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import write_artifacts
from autopsy.textutil import mask_personal_contacts

_PERSON = "jdoe.private@example.org"
_ROLE = "info@example.org"


def test_mask_keeps_roles_urls_versions_and_masks_people() -> None:
    m = mask_personal_contacts
    assert m(f"mail {_PERSON} now") == "mail j…@example.org now"
    assert m(f"write to {_ROLE}") == f"write to {_ROLE}"
    assert m("see http://www.example.org/a.html") == "see http://www.example.org/a.html"
    assert m("icon@2x.png lodash@4.17.21") == "icon@2x.png lodash@4.17.21"
    assert m("tel: +31 - 20 - 555 0100") == "tel: +31 …"
    assert m("Phone (0721) 5550100") == "Phone …"
    assert m("call +49 721 555-0100 today") == "call +49 … today"
    assert m("frame 1234567, version 1.2.3, x = +12345678") == (
        "frame 1234567, version 1.2.3, x = +12345678"
    )
    # a filesystem path shaped like an address (a Firefox extension dir / package) stays resolvable
    assert m("/p/extensions/ext@example.org/manifest.json") == (
        "/p/extensions/ext@example.org/manifest.json"
    )
    assert m("ext@example.org.xpi") == "ext@example.org.xpi"
    assert m("work:main@home.dir (123B)") == "work:main@home.dir (123B)"
    assert m("jan.kowalski@example.pl") == "j…@example.pl"  # a country TLD, not a file suffix
    # inline formatting between the label and the number does not hide it
    assert m("Phone: `0721 5550100`") == "Phone: `…`"
    assert m("Phone: <code>0721 5550100</code>") == "Phone: <code>…</code>"
    assert m(f"mailto:{_PERSON}.") == "mailto:j…@example.org."
    # an http(s) URL is an endpoint the work calls and stays as found
    assert m(f"GET https://example.org/feed?account={_PERSON} now") == (
        f"GET https://example.org/feed?account={_PERSON} now"
    )
    assert m("Contact: +49 (0)721 555 0100") == "Contact: +49 …"
    assert m("https://example.org/q?n=+49-721-5550100 tel. 0721 555 0100") == (
        "https://example.org/q?n=+49-721-5550100 tel. …"
    )
    assert m(m(f"{_PERSON} tel. 0721 555 0100")) == m(f"{_PERSON} tel. 0721 555 0100")


def test_finding_masks_text_but_not_its_member_path() -> None:
    f = Finding(
        kind="identity-clue",
        layer=Layer.GUEST,
        summary=f"contact {_PERSON}",
        detail={
            "contacts": [{"value": _PERSON, "quote": f"email: {_PERSON}"}],
            "extension_id": "webext@example.org",  # an identifier shaped like an address
            "from": "main@home.dir",  # a member path shaped like an address
        },
        evidence=f"line: {_PERSON}",
        source_tool="t",
        target_path="Texts/speaker.txt",
    )
    assert _PERSON not in f.model_dump_json()
    assert "j…@example.org" in f.summary
    assert f.detail["contacts"][0]["quote"] == "email: j…@example.org"  # type: ignore[index]
    assert f.target_path == "Texts/speaker.txt"
    assert f.detail["extension_id"] == "webext@example.org"
    assert f.detail["from"] == "main@home.dir"


def test_artist_hand_says_an_address_is_present_without_reprinting_it(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "Texts").mkdir(parents=True)
    (ws / "Texts" / "speaker.txt").write_text(
        f"Talk transcript.\nContact the speaker: {_PERSON}\nOrders: {_ROLE}\n"
    )
    notes = harvest_artist_hand(ws)
    texts = [str(n.detail.get("text")) for n in notes if n.detail.get("note_kind") == "contact"]
    assert "contact address present (j…@example.org)" in texts
    assert _ROLE in texts
    assert not any(_PERSON in n.model_dump_json() for n in notes)


def test_record_files_and_prompts_never_carry_a_personal_address(tmp_path: Path) -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.iso"))
    kb.findings.append(
        Finding(
            kind="artist-note",
            layer=Layer.GUEST,
            summary="contact",
            detail={"note_kind": "contact", "text": _PERSON},
            evidence="harvested",
            source_tool="artist-hand",
            confidence=Confidence.MEDIUM,
        )
    )
    # LLM-written prose is not a Finding: the record write masks it too.
    understand = f"The speaker can be reached at {_PERSON} or `Phone:` 0721 555 0100."
    written = write_artifacts(
        tmp_path,
        build_kb(kb),
        build_runbook(kb),
        build_suggestions(kb),
        understand_md=understand,
        pdf=False,
    )
    assert "understand.md" in written and "report.html" in written
    for rel in written:
        text = (tmp_path / rel).read_text(encoding="utf-8")
        assert _PERSON not in text, rel
        assert "555 0100" not in text, rel
    # the live narration (the analyst quoting what it read) is masked too
    seen: list[str] = []
    _activity(SimpleNamespace(on_activity=seen.append), f"thinking: {_PERSON}")  # type: ignore[arg-type]
    assert seen and _PERSON not in seen[0]


def test_every_investigator_tool_result_is_masked() -> None:
    """read_slice / grep_sources / strings all return through ``_attach_guidance``."""
    deps = SimpleNamespace(pending_guidance=[])
    out = _attach_guidance(
        deps,  # type: ignore[arg-type]
        {"path": "Texts/speaker.txt", "text": f"reach me: {_PERSON}", "strings": [_PERSON]},
    )
    assert _PERSON not in repr(out)
    assert out["path"] == "Texts/speaker.txt"
    # tree listings / grep hits carry paths the analyst passes back: left as built
    kept = _attach_guidance(deps, {"entries": ["work:main@home.as (12B)"]})  # type: ignore[arg-type]
    assert kept["entries"] == ["work:main@home.as (12B)"]


def test_list_tool_result_does_not_kill_the_session() -> None:
    """Graph accessors (top_by_rank / neighbors) return LISTS — a list must pass through masked,
    and pending guidance must still ride along (was: AttributeError on ``list.items``)."""
    rows = [{"id": "a.exe", "detail": {"note": f"mail {_PERSON}"}}]
    deps = SimpleNamespace(pending_guidance=[])
    out = _attach_guidance(deps, rows)  # type: ignore[arg-type]
    assert isinstance(out, list) and out[0]["id"] == "a.exe" and _PERSON not in repr(out)
    deps = SimpleNamespace(pending_guidance=["look at b.dll"])
    out = _attach_guidance(deps, rows)  # type: ignore[arg-type]
    assert out["result"][0]["id"] == "a.exe" and out["researcher_guidance"] == ["look at b.dll"]
    assert not deps.pending_guidance


def test_researcher_report_masks_a_formatted_phone_number(tmp_path: Path) -> None:
    """A synthesis answer formats the label (``**Phone:** …``): the masking runs on the model text
    before markdown becomes ``<b>Phone:</b>``, and the HTML pass sees through closing tags too."""
    from autopsy.domain.model import KBBundle
    from autopsy.report.researcher import render_researcher_report_html
    from tests.test_researcher_report import _kb as _researcher_kb

    kb = _researcher_kb()
    assert kb.synthesis is not None
    kb.synthesis.answers[1].answer = "Ask the publisher.\n**Phone:** 0721 555 0100"
    assert "555 0100" not in render_researcher_report_html(KBBundle(manifest=kb), date="d")
    assert mask_personal_contacts("<b>Phone:</b> 0721 555 0100") == "<b>Phone:</b> …"
    assert mask_personal_contacts("<b>Tel</b>: 0721 555 0100") == "<b>Tel</b>: …"
    write_artifacts(tmp_path, build_kb(kb), build_runbook(kb), build_suggestions(kb), pdf=False)
    assert "555 0100" not in (tmp_path / "researcher-report.html").read_text()
    # the CLI re-export (its PDF needs WeasyPrint's native libraries; the HTML is written first)
    with contextlib.suppress(OSError, ImportError):
        from autopsy.report.pdf import export_researcher_report

        export_researcher_report(tmp_path)
    assert "555 0100" not in (tmp_path / "researcher-report.html").read_text()


def test_volume_names_and_mac_paths_are_identifiers_not_contacts(tmp_path: Path) -> None:
    """A volume called like an address stays the name the Mac paths are written against: the
    finding keeps it, the volume-name requirement is found, and the record keeps it verbatim."""
    from autopsy.domain.graph import project
    from autopsy.report.researcher import render_researcher_report_html

    vol = "art@home.org"
    m = mask_personal_contacts
    assert m(f"opens {vol}:Movies:clip.mov") == f"opens {vol}:Movies:clip.mov"
    assert m(f"mail {_PERSON}: today") == "mail j…@example.org: today"
    assert m(f"**{_PERSON}:** <b>{_PERSON}:</b>") == "**j…@example.org:** <b>j…@example.org:</b>"
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.iso"))
    kb.findings += [
        Finding(
            kind="finder-layout",
            layer=Layer.HOST,
            summary=f"Finder layer of volume {vol!r}",
            detail={"scope": "volume", "volume": vol, "items": [{"name": vol}]},
            evidence="catalog",
            source_tool="t",
        ),
        Finding(
            kind="file-reference",
            layer=Layer.GUEST,
            summary="references",
            detail={"from": "/w/HOME", "mac_paths": [f"{vol}:Movies:clip.mov"]},
            evidence="strings",
            source_tool="t",
        ),
    ]
    assert kb.findings[0].detail["volume"] == vol
    project(kb)
    req = {r.property: r.value for r in kb.layers.host.requirements}
    assert req.get("volume name") == vol
    write_artifacts(tmp_path, build_kb(kb), build_runbook(kb), build_suggestions(kb), pdf=False)
    assert f"Keep the volume name '{vol}'" in (tmp_path / "runbook.md").read_text()
    for rel in ("report.html", "researcher-report.html"):
        assert vol in (tmp_path / rel).read_text(), rel
    from autopsy.domain.model import KBBundle

    assert vol in render_researcher_report_html(KBBundle(manifest=kb), date="d")


def test_street_addresses_and_bare_numbers_are_masked_dates_are_not() -> None:
    masked = mask_personal_contacts("A. Person Hafenstraße 46/2 48153 Sampletown +4917600000000")
    assert "Hafenstraße" not in masked and "4917600000000" not in masked
    for keep in ("Spring 2001 show", "String 123 overflow", "Level 3 Ring 4", "Route 66"):
        assert mask_personal_contacts(keep) == keep
