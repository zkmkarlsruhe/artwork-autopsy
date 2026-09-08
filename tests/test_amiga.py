"""Tests for the Amiga readers: ``amiga_iff`` / ``amiga_hunk`` / ``amiga_icon``.

Covers self-registration, magic-based dispatch (AmigaDOS files carry no extension), ILBM geometry +
CAMG display mode, 8SVX sample rate, the AIFF non-claim, the HUNK block walk with resident
libraries, the DiskObject default-tool/tooltype walk past the icon bitmaps, and the degraded paths.
All fixtures are synthetic bytes built with ``struct`` — no fixture files on disk.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, IntakeReport, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.amiga import amiga_hunk, amiga_icon, amiga_iff


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="job-test", source=SourceInfo(key="local", filename="artwork.zip"))


# --------------------------------------------------------------------------- builders


def _chunk(cid: bytes, payload: bytes) -> bytes:
    out = cid + struct.pack(">I", len(payload)) + payload
    return out + (b"\x00" if len(payload) & 1 else b"")


def _ilbm(*, w: int = 736, h: int = 482, planes: int = 2, camg: int = 0x8004) -> bytes:
    bmhd = struct.pack(">HHhhBBBBHBBhh", w, h, 0, 0, planes, 0, 1, 0, 0, 10, 11, w, h)
    body = _chunk(b"BMHD", bmhd) + _chunk(b"CMAP", b"\x00" * (3 * (1 << planes)))
    body += _chunk(b"CAMG", struct.pack(">I", camg)) + _chunk(b"BODY", b"\x00\x01\x02")
    return b"FORM" + struct.pack(">I", 4 + len(body)) + b"ILBM" + body


def _hunk_exe(
    *,
    libs: tuple[str, ...] = (),
    code: int = 8,
    data: int = 4,
    bss: int = 1,
    data_payload: bytes = b"",
) -> bytes:
    out = struct.pack(">I", 0x3F3)
    for lib in libs:  # length-prefixed in LONGWORDS, zero-terminated list
        padded = lib.encode() + b"\x00" * ((-len(lib)) % 4)
        out += struct.pack(">I", len(padded) // 4) + padded
    out += struct.pack(">I", 0)  # end of library list
    out += struct.pack(">III", 3, 0, 2)  # table_size, first, last
    out += struct.pack(">III", code, data, bss)  # hunk sizes in longwords
    out += struct.pack(">I", 0x3E9) + struct.pack(">I", code) + b"\x00" * (code * 4)  # CODE
    out += struct.pack(">I", 0x3F2)  # END
    body = (
        data_payload.ljust(data * 4, b"\x00")[: data * 4] if data_payload else b"\x00" * (data * 4)
    )
    out += struct.pack(">I", 0x3EA) + struct.pack(">I", data) + body  # DATA
    out += struct.pack(">I", 0x3F2)
    out += struct.pack(">I", 0x3EB) + struct.pack(">I", bss)  # BSS carries a size, no payload
    out += struct.pack(">I", 0x3F2)
    return out


def _bstr(text: str) -> bytes:
    raw = text.encode() + b"\x00"
    return struct.pack(">I", len(raw)) + raw


def _icon(
    *, obj_type: int = 4, default_tool: str | None = None, tooltypes: tuple[str, ...] = ()
) -> bytes:
    gadget = b"\x00" * 44
    out = b"\xe3\x10" + struct.pack(">H", 1) + gadget
    out += bytes([obj_type]) + b"\x00"
    out += struct.pack(">I", 0x1234 if default_tool else 0)  # DefaultTool pointer (in-core)
    out += struct.pack(">I", 0x5678 if tooltypes else 0)  # ToolTypes pointer
    out += struct.pack(">IIII", 0, 0, 0, 0)  # currentX/Y, drawerData, toolWindow
    out += struct.pack(">I", 4000)  # stackSize  -> 78 bytes so far
    w, h, depth = 25, 21, 2
    row = ((w + 15) // 16) * 2
    out += struct.pack(">HHHHH", 0, 0, w, h, depth) + struct.pack(">I", 0) + b"\x00\x00"
    out += struct.pack(">I", 0)  # NextImage = none
    out += b"\x00" * (row * h * depth)
    if default_tool:
        out += _bstr(default_tool)
    if tooltypes:
        out += struct.pack(">I", (len(tooltypes) + 1) * 4)
        for t in tooltypes:
            out += _bstr(t)
    return out


# --------------------------------------------------------------------------- registration


def test_amiga_tools_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert {"amiga_iff", "amiga_hunk", "amiga_icon"} <= names
    # AmigaDOS files have no extension — magic routing is the only way they reach a tool
    assert REGISTRY.get("amiga_hunk").handles_magic
    assert REGISTRY.get("amiga_iff").handles_magic
    assert REGISTRY.get("amiga_icon").handles_magic


def test_catalog_amiga_extensions_reach_a_tool() -> None:
    """Every extension the amiga catalog module advertises must be handled by one of the readers."""
    from autopsy.runtime.catalog import load_catalog

    mod = next(m for m in load_catalog()[0] if m.id == "amiga")
    handled: set[str] = set()
    for name in ("amiga_iff", "amiga_hunk", "amiga_icon"):
        handled |= set(REGISTRY.get(name).handles_ext)
    unhandled = set(mod.extensions) - handled - {".adf"}  # .adf is a disk image, not a member file
    assert not unhandled, f"catalog advertises {unhandled} no reader runs on"


# --------------------------------------------------------------------------- IFF


def test_ilbm_geometry_and_display_mode(tmp_path: Path, kb: IntakeReport) -> None:
    """CAMG is identity-defining: hires+lace at 736x482 is NTSC overscan, not a cosmetic detail."""
    f = tmp_path / "p001"  # no extension, as on the real disk
    f.write_bytes(_ilbm(camg=0x8004))

    out = amiga_iff(str(f), kb)
    assert len(out) == 1
    d = out[0].detail
    assert (d["width"], d["height"], d["planes"], d["colors"]) == (736, 482, 2, 4)
    assert d["compression"] == "byterun1"
    assert d["display_modes"] == ["hires", "lace"]
    assert d["palette_entries"] == 4


def test_ilbm_ham_mode_is_reported(tmp_path: Path, kb: IntakeReport) -> None:
    f = tmp_path / "ham"
    f.write_bytes(_ilbm(planes=6, camg=0x0804))
    d = amiga_iff(str(f), kb)[0].detail
    assert "HAM" in d["display_modes"] and "lace" in d["display_modes"]


def test_8svx_sample_rate(tmp_path: Path, kb: IntakeReport) -> None:
    vhdr = struct.pack(">IIIHBBI", 0, 0, 0, 8363, 1, 0, 0x10000)
    body = _chunk(b"VHDR", vhdr) + _chunk(b"BODY", b"\x00\x01")
    f = tmp_path / "amisound-1"
    f.write_bytes(b"FORM" + struct.pack(">I", 4 + len(body)) + b"8SVX" + body)

    out = amiga_iff(str(f), kb)
    assert out[0].detail["sample_rate_hz"] == 8363


def test_aiff_is_not_claimed(tmp_path: Path, kb: IntakeReport) -> None:
    """AIFF is IFF too but belongs to the media tools — claiming it would double-report the file."""
    f = tmp_path / "sound.aiff"
    f.write_bytes(b"FORM" + struct.pack(">I", 4) + b"AIFF")
    assert amiga_iff(str(f), kb) == []


# --------------------------------------------------------------------------- HUNK


def test_hunk_executable_inventory(tmp_path: Path, kb: IntakeReport) -> None:
    """The container is parsed by amitools; this pins what we ASK of it."""
    f = tmp_path / "proj2"
    f.write_bytes(_hunk_exe(code=8, data=4, bss=1))

    out = amiga_hunk(str(f), kb)
    d = out[0].detail
    assert d["hunk_kind"] == "executable" and d["arch"] == "m68k"
    assert d["via"] == "amitools-hunkreader"
    assert "HUNK_CODE" in d["blocks"] and "HUNK_BSS" in d["blocks"]
    assert out[0].confidence == Confidence.HIGH


def test_hunk_opened_libraries_become_a_dependency(tmp_path: Path, kb: IntakeReport) -> None:
    """OpenLibrary names live in the payload, not the header — and a *.device names the port."""
    payload = b"\x00\x00intuition.library\x00serial.device\x00"
    f = tmp_path / "midi_mod"
    f.write_bytes(_hunk_exe(code=8, data=16, bss=1, data_payload=payload))

    dep = next(x for x in amiga_hunk(str(f), kb) if x.kind == "dependency")
    assert "serial.device" in dep.detail["libraries"]
    assert dep.detail["devices"] == ["serial.device"]
    assert "intuition.library" in dep.detail["libraries"]


def test_hunk_library_name_is_trimmed_to_the_documented_base(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """Regression: machine code in front of the string donated its trailing letters.

    ``serial.device`` sits behind the bytes ``XON]Nu`` in a real module; a bare regex reads that
    back as ``userial.device``, a device that does not exist.
    """
    payload = b"XON]Nuserial.device\x00"
    f = tmp_path / "wedged"
    f.write_bytes(_hunk_exe(code=8, data=16, bss=1, data_payload=payload))

    dep = next(x for x in amiga_hunk(str(f), kb) if x.kind == "dependency")
    assert dep.detail["devices"] == ["serial.device"], dep.detail["libraries"]


def test_non_hunk_binary_is_not_claimed(tmp_path: Path, kb: IntakeReport) -> None:
    f = tmp_path / "Orpheus6"
    f.write_bytes(b"FILM" + b"\x00" * 32)  # the Orpheus document format, not a hunk
    assert amiga_hunk(str(f), kb) == []


# --------------------------------------------------------------------------- .info


def test_icon_default_tool_and_tooltypes(tmp_path: Path, kb: IntakeReport) -> None:
    """The strings sit AFTER the icon bitmap — the walk must measure the image, not scan for text."""
    f = tmp_path / "Orpheus6.info"
    f.write_bytes(_icon(default_tool="oc/proj2", tooltypes=("ACTIVATE=0", "DONOTWAIT")))

    out = amiga_icon(str(f), kb)
    d = out[0].detail
    assert d["icon_type"] == "project"
    assert d["default_tool"] == "oc/proj2"
    assert d["tooltypes"] == ["ACTIVATE=0", "DONOTWAIT"]
    assert d["stack_size"] == 4000
    ref = next(x for x in out if x.kind == "file-reference")
    assert ref.detail["references"] == ["oc/proj2"]


def test_icon_without_default_tool_emits_no_reference(tmp_path: Path, kb: IntakeReport) -> None:
    f = tmp_path / "Prefs.info"
    f.write_bytes(_icon(obj_type=2, default_tool=None))
    out = amiga_icon(str(f), kb)
    assert out[0].detail["icon_type"] == "drawer"
    assert not [x for x in out if x.kind == "file-reference"]


def test_truncated_icon_degrades(tmp_path: Path, kb: IntakeReport) -> None:
    f = tmp_path / "cut.info"
    f.write_bytes(b"\xe3\x10\x00\x01" + b"\x00" * 10)
    assert amiga_icon(str(f), kb) == []
