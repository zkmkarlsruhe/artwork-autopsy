"""``hardware_bus``: the bus a work's code reaches its hardware through, and where it lands.

A Max installation can reach a custom camera box over SCSI from its own Max externals;
the report said nothing about it because no tool looked at what the code calls.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.static.tools.amiga import _hardware_findings as amiga_hardware
from autopsy.static.tools.hardware_bus import hardware_bus

_SCSI = b"\xa8\x15"  # _SCSIDispatch
_LINK = b"\x4e\x56\x00\x00"  # LINK A6,#0 — any 68k prologue


def _fork(res: tuple[tuple[bytes, bytes], ...]) -> bytes:
    """A raw resource fork, one resource (ID 128) per distinct type."""
    data = b"".join(struct.pack(">I", len(body)) + body for _t, body in res)
    n = len(res)
    types = struct.pack(">H", n - 1)
    refs = b""
    off = 0
    for i, (t, body) in enumerate(res):
        types += struct.pack(">4sHH", t, 0, 2 + n * 8 + 12 * i)
        refs += struct.pack(">hhB", 128, -1, 0) + off.to_bytes(3, "big") + b"\0" * 4
        off += 4 + len(body)
    rmap = b"\0" * 24 + struct.pack(">HH", 28, 28 + len(types) + len(refs)) + types + refs
    return (
        struct.pack(">4I", 256, 256 + len(data), len(data), len(rmap)) + b"\0" * 240 + data + rmap
    )


def _rsrc(tmp_path: Path, name: str, *res: tuple[bytes, bytes]) -> str:
    path = tmp_path / f"{name}.rsrc"
    path.write_bytes(_fork(res))
    return str(path)


def test_scsi_trap_in_max_external_code_is_a_scsi_device(tmp_path: Path) -> None:
    code = _LINK + _SCSI + b"\x4e\x75" + _SCSI + b"\x20No camera box at this SCSI ID\x00"
    [f] = hardware_bus(_rsrc(tmp_path, "ext_a", (b"mAxL", code)), None)  # type: ignore[arg-type]
    assert f.kind == "hardware" and f.layer is Layer.HOST
    assert f.detail["bus"] == "scsi" and f.detail["traps"] == 2
    assert f.detail["devices"] == [] and f.confidence is Confidence.HIGH
    assert f.detail["device_strings"] == ["No camera box at this SCSI ID"]
    assert f.summary == "ext_a: talks to a SCSI"


def test_trap_word_outside_code_or_off_alignment_does_not_count(tmp_path: Path) -> None:
    odd = _LINK + b"\x00" + _SCSI + b"\x00"  # A815 at an odd offset is not an instruction
    path = _rsrc(tmp_path, "x", (b"CODE", odd), (b"PICT", _SCSI * 8))
    assert hardware_bus(path, None) == []  # type: ignore[arg-type]


def test_single_trap_is_medium_confidence(tmp_path: Path) -> None:
    [f] = hardware_bus(_rsrc(tmp_path, "x", (b"CODE", _LINK + _SCSI)), None)  # type: ignore[arg-type]
    assert f.confidence is Confidence.MEDIUM and f.detail["devices"] == []


def test_serial_driver_name_in_code_is_the_serial_port(tmp_path: Path) -> None:
    code = _LINK + b"\x05.AOut\x04.AIn"
    [f] = hardware_bus(_rsrc(tmp_path, "midi", (b"CODE", code)), None)  # type: ignore[arg-type]
    assert f.detail["bus"] == "serial" and f.detail["driver_names"] == [".AIn", ".AOut"]


def test_amiga_serial_device_is_the_serial_port() -> None:
    [f] = amiga_hardware("/b/midi_mod", "midi_mod", ["serial.device", "timer.device"])
    assert f.detail["bus"] == "serial" and f.detail["platform"] == "amiga"


def _hw(target: str, path: str, bus: str, labels: list[str]) -> Finding:
    return Finding(
        kind="hardware",
        layer=Layer.HOST,
        summary="x",
        detail={"target": target, "bus": bus, "bus_label": bus.upper(), "device_labels": labels},
        evidence="e",
        source_tool="t",
        target_path=path,
    )


def test_peripherals_group_by_device_and_leave_the_os_out() -> None:
    from autopsy.domain.graph.projection import _peripherals_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [
        _hw("ext_a", "/b/bp/ext_a.rsrc", "scsi", ["Camera box"]),
        _hw("ext_b", "/b/bp/ext_b.rsrc", "scsi", ["Camera box"]),
        _hw("ext_a", "/b/bp copy/ext_a.rsrc", "scsi", ["Camera box"]),
        _hw("Apple CD-ROM", "/b/System Folder/Extensions/Apple CD-ROM.rsrc", "scsi", []),
        _hw("midi_mod", "/b/amiga/midi_mod", "serial", []),
    ]
    assert _peripherals_from_findings(kb) == [
        "SCSI device: Camera box (used by ext_a, ext_b)",
        "SERIAL (used by midi_mod)",
    ]


#: The real installation's externals folder, when present on the machine (never named in the repo).
_BP = Path(os.environ.get("AUTOPSY_HW_EXTERNALS_DIR", "/nonexistent"))


@pytest.mark.skipif(not _BP.is_dir(), reason="AUTOPSY_HW_EXTERNALS_DIR not set")
def test_real_installation_externals() -> None:
    """Regression on a real installation: two externals call the SCSI Manager, a third has no IO."""
    found = {
        f.detail["target"]: (f.detail["bus"], f.detail["traps"], f.detail["devices"])
        for p in sorted(_BP.glob("*.rsrc"))
        for f in hardware_bus(str(p), None)  # type: ignore[arg-type]
    }
    assert sorted(found.values()) == [("scsi", 7, []), ("scsi", 7, [])]


def test_runbook_names_the_hardware_and_flags_a_bus_that_says_so() -> None:
    from autopsy.domain.runbook import build_runbook

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    box = _hw("ext_a", "/b/bp/ext_a.rsrc", "scsi", ["Camera box"])
    box.detail.update(emulation="Needs a SCSI target model.", flag="Custom device.")
    kb.findings += [box, _hw("midi_mod", "/b/amiga/midi_mod", "serial", [])]
    rb = build_runbook(kb)
    host = [s.text for s in rb.steps if s.text.startswith("Hardware:")]
    assert host == [
        "Hardware: SCSI device Camera box (used by ext_a). Needs a SCSI target model.",
        "Hardware: SERIAL (used by midi_mod).",
    ]
    assert [f.text for f in rb.flags if f.layer is Layer.HOST] == [
        "Camera box on SCSI (used by ext_a): Custom device."
    ]


def test_report_has_a_hardware_section_with_evidence_per_file() -> None:
    from autopsy.report.report_html import _hardware_html

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    box = _hw("ext_a", "/b/bp/ext_a.rsrc", "scsi", ["Camera box"])
    box.detail.update(emulation="Needs a SCSI target model.", device_notes=["Bespoke box."])
    copy = _hw("ext_a", "/b/bp copy/ext_a.rsrc", "scsi", ["Camera box"])
    kb.findings += [box, copy]
    out = _hardware_html(kb)
    assert "<h3>Hardware</h3>" in out and "<h4>Camera box (SCSI)</h4>" in out
    assert "Bespoke box." in out and "Needs a SCSI target model." in out
    assert out.count("<code>ext_a</code>") == 1  # identical copies render once
    assert _hardware_html(IntakeReport(job_id="j", source=kb.source)) == ""


def test_amiga_midi_module_on_serial_is_a_midi_interface() -> None:
    payload = b"MIDI Module V1.91\x00serial.device\x00"
    [f] = amiga_hardware("/b/midi_mod", "midi_mod", ["serial.device"], payload)
    assert f.detail["devices"] == ["midi-interface"]


def test_max_midi_objects_name_a_midi_interface() -> None:
    from autopsy.static.tools.max_patch import _hardware_findings as max_hardware

    state = {"classes": ["noteout", "notein", "metro"], "capability_objs": []}
    found = {(f.detail["bus"], tuple(f.detail["devices"])) for f in max_hardware("/p", "p", state)}
    assert found == {("serial", ("midi-interface",))}
    [plain] = max_hardware("/p", "p", {"classes": ["serial"], "capability_objs": []})
    assert plain.detail["bus"] == "serial" and plain.detail["devices"] == []


def test_observed_hardware_risk_replaces_the_analysts_echo() -> None:
    from autopsy.domain.graph.projection import project

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    box = _hw("ext_a", "/b/bp/ext_a.rsrc", "scsi", [])
    box.detail["fidelity"] = "Custom hardware."
    echo = Finding(
        kind="fidelity_risk",
        layer=Layer.GUEST,
        summary="Hardware-dependent: requires the SCSI camera box",
        detail={"risk": "Hardware-dependent: requires the SCSI camera box", "via": "investigator"},
        evidence="agentic investigation",
        source_tool="investigator",
    )
    timing = echo.model_copy(
        update={
            "summary": "MIDI timing over serial",
            "detail": {"risk": "MIDI timing over serial", "via": "investigator"},
        }
    )
    kb.findings += [box, echo, timing]
    project(kb)
    notes = {r.note: r.basis for r in kb.fidelity_risks}
    assert notes.get("SCSI, used by ext_a: Custom hardware.") == "observed"
    assert "Hardware-dependent: requires the SCSI camera box" not in notes
    assert notes.get("MIDI timing over serial") == "inferred"  # not a hardware restatement


def test_connects_never_ends_at_a_member_of_the_work() -> None:
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    g = RunGraph()
    g.upsert("mac/patch", NodeRole.BINARY)
    g.upsert("amiga/midi_mod", NodeRole.BINARY)
    g.upsert("example.org", NodeRole.NETWORK)
    g.link("mac/patch", "amiga/midi_mod", EdgeRelation.CONNECTS)
    g.link("mac/patch", "example.org", EdgeRelation.CONNECTS)
    assert [(e.dst, str(e.relation)) for e in g.edges] == [("example.org", "connects")]
