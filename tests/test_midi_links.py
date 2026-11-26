"""MIDI between machines: Max output channels traced to their settings file, an Orpheus control file's
listener, and the link projected from both."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph.projection import midi_links
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.static.tools.max_semantics import (
    build_tree,
    channel_values,
    midi_out,
    mxt_statements,
    parse_coll,
)
from autopsy.static.tools.orpheus_control import orpheus_control, parse

CONTROL = """ 01 001 001 004 001 005 050 001 mid
 01 001 001 002 004 000 050 001 mlt
 00 001 001 000 000 000 000 000 act
999 005 034 000 000 000 000 001 mvf
 00 002 002 001 001 001 000 000 act
999 035 055 001 035 055 050 001 mlf
000 003 003 002 002 002 050 000 act
999 056 059 500 010 010 050 001 mvb
"""

# top: coll settings -> unpack -> number box "chan" -> p out (inlet 0); p out: inlet -> noteout 1 (channel)
PATCH = """max v2;
#N vpatcher 0 0 400 400;
#N vpatcher 0 0 200 200;
#P inlet 10 10 15 0;
#P newex 10 50 50 196617 noteout 1;
#P connect 1 0 0 2;
#P pop;
#P newobj 10 200 40 196617 p out;
#P number 10 150 35 9 0 0 0 3;
#P newex 10 100 60 196617 unpack i i;
#P newobj 10 50 60 196617 coll settings;
#P connect 0 0 1 0;
#P connect 1 1 2 0;
#P connect 2 0 3 0;
#P pop;
"""


def test_orpheus_control_file():
    d = parse(CONTROL)
    assert d is not None and d["channel"] == 4 and d["notes"] == [1, 5]
    assert d["lists"][1]["moves"] == [{"op": "mlf", "mode": "loop while held", "frames": [35, 55]}]


def test_channel_traced_through_subpatcher_into_the_settings_coll():
    root = build_tree(mxt_statements(PATCH))
    [o] = midi_out(root, {"settings": parse_coll("1, 9 4;")})
    assert o["channel_from"] == ["4 (value 2 of coll 'settings')"]
    assert channel_values(o["channel_from"]) == [4]
    assert channel_values(["(3 (value 3 of coll 's')) + 4", "(constant 1) + 4"]) == [5, 7]


def test_link_is_projected_from_both_sides(tmp_path: Path):
    ctl = tmp_path / "show.c"
    ctl.write_text(CONTROL)
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += orpheus_control(str(ctl), kb)
    kb.findings.append(
        Finding(
            kind="midi-emit",
            layer=Layer.GUEST,
            summary="patch sends",
            detail={
                "from": "patch",
                "outputs": [{"patcher": "/out", "object": "noteout 1", "channels": [4]}],
            },
            evidence="e",
            source_tool="t",
            confidence=Confidence.HIGH,
        )
    )
    [link] = midi_links(kb)
    assert link["channel"] == 4 and link["listener"] == "show.c"
    assert str(link["text"]).startswith("MIDI link on channel 4: patch /out 'noteout 1'")


def test_editor_templates_are_not_listeners(tmp_path: Path):
    t = tmp_path / "newctl-mlt-8.c"
    t.write_text(CONTROL)
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert orpheus_control(str(t), kb) == []


def test_sent_notes_come_from_message_boxes_and_coll_columns():
    patch = """max v2;
#N vpatcher 0 0 400 400;
#P message 10 10 20 196617 47;
#P newobj 50 10 60 196617 coll notes;
#P newex 50 50 60 196617 unpack i i;
#P newex 10 100 50 196617 noteout 2;
#P connect 3 0 0 0;
#P connect 2 0 1 0;
#P connect 1 1 0 0;
#P pop;
"""
    # boxes count from the last one written: noteout 0, unpack 1, coll 2, message 3
    [o] = midi_out(build_tree(mxt_statements(patch)), {"notes": parse_coll("1, 0 90; 2, 0 57;")})
    assert o["notes"] == [47, 57, 90]
