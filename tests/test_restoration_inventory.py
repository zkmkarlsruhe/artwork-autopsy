"""Restoration inventory: machines, device unit counts, firmware, MIDI links and receivers not in the bundle."""

from __future__ import annotations

from autopsy.domain.inventory import restoration_inventory
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo


def _f(kind: str, detail: dict, path: str = "/b/x") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.HOST,
        summary="s",
        detail=detail,
        evidence="e",
        source_tool="t",
        confidence=Confidence.HIGH,
        target_path=path,
    )


def test_inventory_from_findings():
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.layers.guest.runtime = ["AmigaOS program or media (Workbench, m68k)"]
    kb.findings += [
        _f("content-type", {"container": "max-patch-binary"}),
        _f("patch-structure", {"instances": {"camhead": 2, "boxdrv": 1}}),
        _f(
            "hardware",
            {"target": "camhead", "bus": "scsi", "bus_label": "SCSI", "device_labels": []},
            "/b/camhead.rsrc",
        ),
        _f(
            "hardware",
            {"target": "boxdrv", "bus": "scsi", "bus_label": "SCSI", "device_labels": []},
            "/b/boxdrv.rsrc",
        ),
        _f("embedded-firmware", {"label": "BOX 1.0", "from": "boxdrv", "resource": "FWim 1"}),
        _f(
            "midi-listen",
            {"from": "show.c", "player": "Orpheus (Amiga)", "channel": 4, "notes": [1, 5]},
        ),
        _f(
            "midi-emit",
            {
                "from": "patch",
                "outputs": [
                    {
                        "patcher": "/a",
                        "object": "noteout 1",
                        "channels": [1, 3],
                        "configured_channels": [3],
                        "note_from": ["$1 64"],
                    },
                    {
                        "patcher": "/b",
                        "object": "noteout 1",
                        "channels": [2, 4],
                        "configured_channels": [4],
                        "note_from": ["$1 64"],
                    },
                    {
                        "patcher": "/m",
                        "object": "noteout 7",
                        "channels": [7],
                        "configured_channels": [],
                        "note_from": ["notein 7"],
                    },
                ],
            },
        ),
    ]
    items = {i["item"]: i for i in restoration_inventory(kb)}
    assert "Amiga computer (m68k, AmigaOS)" in items and "classic Macintosh (Mac OS)" in items
    assert items["SCSI device"]["quantity"] == "boxdrv x1, camhead x2"
    assert items["device firmware 'BOX 1.0'"]["status"] == "preserved in bundle"
    assert "MIDI connection, channel 4" in items
    assert items["MIDI receiver(s) on channel(s) 3"]["status"] == "not in bundle"
    assert "another machine sending MIDI on channel(s) 7" in items
