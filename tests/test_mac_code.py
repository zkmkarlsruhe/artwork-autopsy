"""``mac_code``: classic-Mac 68k code resources become named functions with traps and strings."""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.static.tools.mac_code import mac_code, macsbug_symbols, split_functions, trap_name

# link a6,#0 ; _SCSIDispatch ; unlk a6 ; rts ; MacsBug name "DoScsi" ; 8 bytes literal data
FUNC = (
    bytes.fromhex("4e560000a8154e5e4e75")
    + b"\x86DoScsi"
    + b"\x00"  # pad to even
    + struct.pack(">H", 8)
    + b"no VNS\x00\x00"
)


def _fork(res: tuple[tuple[bytes, bytes], ...]) -> bytes:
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


def test_macsbug_symbol_splits_the_function():
    [(ret, ret_end, name, data_end, _lit)] = macsbug_symbols(FUNC)
    assert (ret, ret_end, name) == (8, 10, "DoScsi")
    assert data_end == len(FUNC)
    [f] = split_functions(FUNC)
    assert f.name == "DoScsi" and f.start == 0 and f.end == 10


def test_trap_names_normalise_flags():
    assert trap_name(0xA815) == "_SCSIDispatch"
    assert trap_name(0xA122) == "_NewHandle"  # OS trap with the SYS flag set
    assert trap_name(0xAC15) == "_SCSIDispatch"  # auto-pop bit removed
    assert trap_name(0xA123) == "_DisposeHandle"
    assert trap_name(0xA9AB).startswith("trap_")


def test_tool_writes_listing_and_names_traps(tmp_path: Path):
    rsrc = tmp_path / "ext.rsrc"
    rsrc.write_bytes(_fork(((b"mAxL", FUNC),)))
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    found = mac_code(str(rsrc), kb)
    cmap = next(f for f in found if f.kind == "code-map")
    assert cmap.detail["functions"] == ["DoScsi"]
    assert cmap.detail["traps"] == {"_SCSIDispatch": 1}
    assert cmap.detail["strings_by_function"] == {"DoScsi": ["no VNS"]}
    listing = Path(cmap.detail["listing"]).read_text()
    assert "; ---- DoScsi" in listing and "_SCSIDispatch" in listing and '"no VNS"' in listing
    assert any(f.kind == "decompile" for f in found)


_EXT = Path(os.environ.get("AUTOPSY_MAC_CODE_SAMPLE", "/nonexistent"))


@pytest.mark.skipif(not _EXT.is_file(), reason="AUTOPSY_MAC_CODE_SAMPLE not set")
def test_real_max_external(tmp_path: Path):
    """A real Max external (raw .rsrc): every MacsBug-named function recovered, strings attached."""
    dst = tmp_path / _EXT.name
    dst.write_bytes(_EXT.read_bytes())
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    cmap = next(f for f in mac_code(str(dst), kb) if f.kind == "code-map")
    assert cmap.detail["function_count"] >= 10
    assert len(cmap.detail["functions"]) >= 10


def _image(name: bytes = b"DEVICEFW") -> bytes:
    """name + version header, then a CPU32 image: SSP, PC=0x400, 30 vectors into the image, code."""
    head = name.ljust(16, b" ") + b"1.00"
    vec = struct.pack(">II", 0x0004FFFE, 0x400) + struct.pack(">30I", *([0x500] * 30))
    body = bytearray(vec.ljust(0x400, b"\0"))
    body += bytes.fromhex("4e714e75") * 256  # nop; rts
    return head + bytes(body).ljust(8192, b"\0")


def test_embedded_firmware_is_found_and_named(tmp_path: Path):
    from autopsy.static.tools.mac_code import firmware_image

    img = firmware_image(_image())
    assert img is not None and img["label"] == "DEVICEFW 1.00" and img["pc"] == 0x400
    rsrc = tmp_path / "host.rsrc"
    rsrc.write_bytes(_fork(((b"FWim", _image()),)))
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    [fw] = [f for f in mac_code(str(rsrc), kb) if f.kind == "embedded-firmware"]
    assert fw.detail["resource"] == "FWim 128" and fw.detail["reset_pc"] == "0x00000400"


def test_pattern_data_is_not_firmware():
    from autopsy.static.tools.mac_code import firmware_image

    rnd = bytes((i * 7919 + 13) & 0xFF for i in range(8192))
    assert firmware_image(rnd) is None
