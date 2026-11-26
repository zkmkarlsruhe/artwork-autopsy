"""System graph: machines from per-file platform evidence, devices, firmware, MIDI links, gaps dashed."""

from __future__ import annotations

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.system_graph import build_system_graph, system_graph_dot


def _f(kind: str, tool: str, path: str, detail: dict) -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.HOST,
        summary="s",
        detail=detail,
        evidence="e",
        source_tool=tool,
        confidence=Confidence.HIGH,
        target_path=path,
    )


def test_two_machines_device_firmware_and_midi():
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [
        _f(
            "hardware",
            "hardware_bus (python)",
            "/b/mac/drv.rsrc",
            {"target": "drv", "bus": "scsi", "bus_label": "SCSI", "device_labels": []},
        ),
        _f(
            "embedded-firmware", "mac_code (capstone m68k)", "/b/mac/drv.rsrc", {"label": "BOX 1.0"}
        ),
        _f(
            "content-type",
            "max_patch (python json-walker)",
            "/b/mac/patch",
            {"container": "max-patch-binary"},
        ),
        _f(
            "midi-emit",
            "max_patch (python json-walker)",
            "/b/mac/patch",
            {
                "from": "patch",
                "outputs": [
                    {
                        "patcher": "/a",
                        "object": "noteout 1",
                        "channels": [4],
                        "configured_channels": [4],
                        "note_from": ["$1 64"],
                    },
                    {
                        "patcher": "/b",
                        "object": "noteout 5",
                        "channels": [8],
                        "configured_channels": [8],
                        "note_from": ["$1 128"],
                    },
                ],
            },
        ),
        _f(
            "midi-listen",
            "orpheus_control (python)",
            "/b/amiga/show.c",
            {"from": "show.c", "player": "Orpheus (Amiga)", "channel": 4, "notes": [1, 5]},
        ),
    ]
    g = build_system_graph(kb)
    assert {"m:mac", "m:amiga"} <= set(g.nodes)
    edges = {(a, b, label) for a, b, label, _d in g.edges}
    assert ("m:mac", "d:SCSI:", "SCSI (drv)") in edges
    assert ("f:BOX 1.0", "d:SCSI:", "downloaded at start") in edges
    assert ("m:mac", "m:amiga", "MIDI ch 4") in edges
    assert any(b.startswith("x:MIDI receiver(s) on channel(s) 8") for _a, b, _l, d in g.edges if d)
    assert system_graph_dot(kb).startswith("digraph system {")


def test_plain_work_has_no_system_graph():
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert system_graph_dot(kb) == ""
