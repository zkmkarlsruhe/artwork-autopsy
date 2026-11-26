"""Host values read from the work's own files (stage, depth, card, SIZE partition, documented
requirements, volume name) and NBA gaps limited to the entry's run path. Synthetic fixtures only."""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.evidence_when import Evidence
from autopsy.domain.graph import project
from autopsy.domain.model import Authority, EntryPoint, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.runbook import build_runbook, render_runbook_md
from autopsy.readers.director import _score_findings
from autopsy.readers.director_rifx import container_chunks, read_movie
from autopsy.static.tools.mac_resource import mac_resource
from tests.test_director_score import _D4, _container, _vwcf
from tests.test_mac_resource import _build_appledouble


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))
    kb.findings.extend(findings)
    return kb


def _f(kind: str, detail: dict, target: str | None = None, summary: str = "s") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.HOST,
        summary=summary,
        detail=detail,
        evidence="t",
        source_tool="t",
        target_path=target,
    )


def _config(w: int, h: int, depth: int) -> bytes:
    b = bytearray(_vwcf(_D4, 60))
    struct.pack_into(">4h", b, 4, 0, 0, h, w)  # movieTop, movieLeft, movieBottom, movieRight
    struct.pack_into(">h", b, 28, depth)
    return bytes(b)


def test_movie_config_gives_stage_and_depth() -> None:
    m = read_movie(container_chunks(_container([(b"VWCF", _config(640, 480, 8))])))
    assert (m.stage_width, m.stage_height, m.color_depth) == (640, 480, 8)
    meta = next(f for f in _score_findings("/w/MOVIE.DIR", m) if f.kind == "metadata")
    assert meta.detail["stage_width"] == 640 and meta.detail["color_depth"] == 8
    assert "stage 640x480 at 8-bit" in meta.summary


def _rsrc_fork(res: list[tuple[bytes, int, bytes]]) -> bytes:
    """A raw resource fork with the given ``(type, id, body)`` resources, all of ONE type."""
    data = b"".join(struct.pack(">I", len(body)) + body for _t, _i, body in res)
    refs, off = b"", 0
    for _t, rid, body in res:
        refs += struct.pack(">hHB", rid, 0xFFFF, 0) + off.to_bytes(3, "big") + b"\x00" * 4
        off += 4 + len(body)
    typelist = struct.pack(">H", 0) + res[0][0] + struct.pack(">HH", len(res) - 1, 10)
    rmap = b"\x00" * 24 + struct.pack(">HH", 28, 28 + len(typelist) + len(refs)) + typelist + refs
    return (
        struct.pack(">4I", 256, 256 + len(data), len(data), len(rmap)) + b"\x00" * 240 + data + rmap
    )


def test_size_resource_gives_the_partition(tmp_path: Path) -> None:
    def size(pref_kb: int, min_kb: int) -> bytes:
        return struct.pack(">HII", 0x5880, pref_kb * 1024, min_kb * 1024)

    fork = _rsrc_fork([(b"SIZE", -1, size(4096, 1024)), (b"SIZE", 0, size(2500, 1024))])
    (tmp_path / "App").write_bytes(b"")
    (tmp_path / "._App").write_bytes(_build_appledouble({9: b"APPLPJ93" + b"\x00" * 24, 2: fork}))
    rt = next(f for f in mac_resource(str(tmp_path / "._App"), _kb()) if f.kind == "runtime")
    # the Finder uses SIZE 0 (the user-set partition) over SIZE -1
    assert rt.detail["memory_kb"] == {"preferred": 2500, "minimum": 1024, "resource": "SIZE 0"}


def _movie_meta(name: str, w: int, h: int, depth: int) -> Finding:
    return _f("metadata", {"from": name, "stage_width": w, "stage_height": h, "color_depth": depth})


def _finder_volume(volume: str, fit: str, dominate: bool) -> Finding:
    return _f(
        "finder-layout",
        {
            "scope": "volume",
            "volume": volume,
            "screen": {"extent": [700, 900], "smallest_standard_fit": fit},
            "custom_icons": {"dominate": dominate, "by_design": []},
        },
    )


def test_host_requirements_carry_value_and_source() -> None:
    kb = _kb(
        *[_movie_meta(f"m{i}.dir", 640, 480, 8) for i in range(3)],
        _movie_meta("print.dir", 640, 780, 8),
        _finder_volume("Disc", "1024x768", dominate=False),  # a generic layout says nothing
        _f(
            "runtime",
            {
                "module_id": "classic_mac",
                "kind": "application",
                "memory_kb": {"preferred": 2500, "minimum": 1024, "resource": "SIZE 0"},
            },
            target="disc/Start",
        ),
        _f(
            "runtime",
            {
                "module_id": "classic_mac",
                "kind": "application",
                "memory_kb": {"preferred": 4096, "minimum": 1024, "resource": "SIZE -1"},
            },
            target="disc/._Start Big",  # a fork-only application keeps its carrier path
        ),
        _f(
            "authored-documentation",
            {
                "path": "disc/Read Me",
                "requirements": [
                    {
                        "sentence": "Use System 7.1 or later.",
                        "kinds": ["os"],
                        "os": [{"family": "classic-mac", "versions": ["7.1"]}],
                        "requirement": True,
                    },
                    {
                        "sentence": "Have at least 4 MB of RAM.",
                        "kinds": ["ram"],
                        "os": [],
                        "requirement": True,
                    },
                    {
                        "sentence": "Runs on Windows and Mac.",
                        "kinds": ["os"],
                        "os": [{"family": "windows", "versions": []}],
                        "requirement": False,
                    },
                    {"sentence": "No printer needed.", "kinds": ["software"], "negated": True},
                    {
                        "sentence": "Install Player 1.6.1 and Sound 3.0 first.",
                        "kinds": ["software"],
                    },
                    {
                        "sentence": "The folder holds Player 1.6.1 and Sound 3.0.",
                        "kinds": ["software"],
                    },
                    {"sentence": "Install Mixer 3.0 too.", "kinds": ["software"]},
                ],
            },
        ),
    )
    kb.entry_point = EntryPoint(
        path="disc/Start", kind="classic-mac-app", authority=Authority.DETERMINISTIC, evidence="t"
    )
    project(kb)
    req = {r.property: r for r in kb.layers.host.requirements}
    assert req["resolution"].value == "640x480"  # the dominant stage, not the print layout
    assert "3 of 4 movies" in req["resolution"].source and "640x780" in req["resolution"].source
    assert req["colour depth"].value == "8-bit (256 colours)"
    assert req["memory"].value == "2500 KB partition (1024 KB minimum)"  # the entry's own SIZE
    assert "Start Big: 4096 KB" in req["memory"].source and "._" not in req["memory"].source
    docs = [
        r.value
        for r in kb.layers.host.requirements
        if r.source == "shipped documentation disc/Read Me"
    ]
    # the second software line restates the same versions -> said once
    assert docs == [
        "Use System 7.1 or later.",
        "Have at least 4 MB of RAM.",
        "Install Player 1.6.1 and Sound 3.0 first.",
        "Install Mixer 3.0 too.",  # same version, another package: kept
    ]
    assert (kb.layers.host.resolution, kb.layers.host.display) == ("640x480", "8-bit (256 colours)")
    md = render_runbook_md(build_runbook(kb))
    assert "Screen resolution: 640x480" in md and "Memory partition for the application" in md
    assert "volume name" not in md.lower()


def test_card_size_finder_layout_and_volume_name() -> None:
    kb = _kb(
        _f("runtime", {"module_id": "hyperstudio", "card_width": 640, "card_height": 480}),
        _f("runtime", {"module_id": "hyperstudio", "card_width": 512, "card_height": 342}),
        _finder_volume("VOL", "1024x768", dominate=True),
        _f(
            "file-reference",
            {"from": "/w/VOL/HOME", "mac_paths": ["VOL:photo:A"], "references": ["photo/A"]},
        ),
    )
    project(kb)
    req = {r.property: r for r in kb.layers.host.requirements}
    # the authored Finder layout needs the larger screen; the card size is named alongside
    assert (
        req["resolution"].value == "1024x768"
        and "640x480 (HyperStudio card size)" in req["resolution"].source
    )
    assert req["volume name"].value == "VOL"
    md = render_runbook_md(build_runbook(kb))
    assert "Keep the volume name 'VOL'" in md


def test_unknown_display_stays_unknown() -> None:
    kb = _kb()
    project(kb)
    assert kb.layers.host.requirements == [] and kb.layers.host.resolution is None


def test_nba_gaps_only_on_the_entry_run_path() -> None:
    nba = _f(
        "nba-support",
        {
            "player": "Player.app/Contents/MacOS/Player",
            "referenced": {"HideCursor": 2, "CDPlay": 1},
            "referenced_by": {
                "HideCursor": ["disc/HOME", "disc/Library"],
                "CDPlay": ["disc/Library"],
            },
            "replaced_natively": ["HideCursor"],
            "not_replaced": ["CDPlay"],
        },
    )
    nav = _f("file-reference", {"from": "/job/disc/HOME", "navigates": ["ROOM"]})
    kb = _kb(nba, nav)
    kb.entry_point = EntryPoint(
        path="disc/HOME", kind="hyperstudio-stack", authority=Authority.PUBLISHER, evidence="t"
    )
    project(kb)
    props = {r.property: r.note for r in kb.fidelity_risks}
    assert not any("without a native replacement" in p for p in props)  # CDPlay: only the library
    assert (
        "HideCursor (1 stack(s))"
        in props["NBAs re-implemented natively by Player.app/Contents/MacOS/Player"]
    )
    assert any("CDPlay (disc/Library)" in r.note for r in kb.generic_risks)
    # no entry -> no reachability, nothing filtered
    kb.entry_point = None
    project(kb)
    assert any("without a native replacement" in r.property for r in kb.fidelity_risks)


def test_when_clauses() -> None:
    kb = _kb(
        _movie_meta("a.dir", 640, 480, 8),
        _f(
            "dependency",
            {"from": "a.exe", "needs": ["WINMM.dll"], "imports": {"WINMM.dll": ["timeGetTime"]}},
        ),
    )
    ev = Evidence(kb)
    assert ev.holds({"imports": ["timeGetTime"]}) == "imports timeGetTime"
    assert ev.holds({"display": {"full_screen": True, "max_width": 640, "max_depth": 8}})
    assert ev.holds({"display": {"max_depth": 1}}) is None
    assert ev.holds(
        [
            {"imports": ["ddraw.dll"]},
            {"finding": {"kind": "dependency", "detail": {"from": "a.exe"}}},
        ]
    )
    assert (
        ev.holds({"imports": ["timeGetTime"], "nonsense": 1}) is None
    )  # an unknown key never holds
    assert ev.holds(None) is None and ev.holds({}) is None


def _flag(text: str) -> Finding:
    return Finding(
        kind="fidelity_risk",
        layer=Layer.GUEST,
        summary=text,
        detail={"risk": text, "via": "investigator"},
        evidence="agentic",
        source_tool="investigate/m",
    )


def test_analyst_screen_size_against_the_read_one_is_dropped() -> None:
    kb = _kb(_movie_meta("a.dir", 640, 480, 8), _flag("needs 1024x768 for the layout"))
    kb.findings.append(_flag("keep 640x480 unscaled"))
    project(kb)
    notes = [r.note for r in kb.fidelity_risks]
    assert "keep 640x480 unscaled" in notes and not any("1024x768" in n for n in notes)


def test_distinct_loop_conditions_listed_most_frequent_first() -> None:
    kb = _kb()
    for cond in ("n < 5", "the mouseH > 590", "the mouseH > 590", "x < 3"):
        kb.findings.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=f"untimed loop: repeat while {cond}",
                detail={"behavior": "cpu-paced-loop", "basis": "inferred"},
                evidence="repeat loop",
                source_tool="codesem",
            )
        )
    project(kb)
    [risk] = kb.fidelity_risks
    assert risk.note == "untimed loop: repeat while the mouseH > 590; n < 5; x < 3 — 4 sites"


def test_topic_terms_match_whole_words_and_observation_beats_its_echo() -> None:
    from autopsy.runtime.catalog import load_catalog
    from autopsy.runtime.dispatch import _module_findings

    native_pe = next(m for m in load_catalog(None)[0] if m.id == "native_pe")
    reader = Finding(
        kind="fidelity_risk",
        layer=Layer.GUEST,
        summary="interlaced output",
        detail={"risk": "interlaced output"},
        evidence="stream header",
        source_tool="a-reader",
    )
    kb = _kb(
        *_module_findings(native_pe, None),
        _flag("MSVCRT.dll is missing and the application fails to launch"),  # not the CRT topic
        _flag("CRT vs LCD look matters"),  # restates the untriggered CRT note
        _flag("interlaced output"),
        reader,
    )
    project(kb)
    notes = {r.note: r for r in kb.fidelity_risks}
    assert "MSVCRT.dll is missing and the application fails to launch" in notes
    assert "CRT vs LCD look matters" not in notes
    assert notes["interlaced output"].basis == "observed"
    assert notes["interlaced output"].evidence == "stream header"


def test_hypercard_reader_module_id_is_evidence() -> None:
    from autopsy.runtime.catalog import load_catalog
    from autopsy.runtime.dispatch import _module_findings

    hypercard = next(m for m in load_catalog(None)[0] if m.id == "hypercard")
    stack = _f("runtime", {"module_id": "hypercard", "card_count": 3})
    kb = _kb(*[f for f in _module_findings(hypercard, None) if f.kind == "fidelity_risk"], stack)
    project(kb)
    assert any("HyperTalk timing" in r.note for r in kb.fidelity_risks)
