"""Fixture-based tests for ``mac_resource`` — classic Mac resource-fork / MacBinary / AppleDouble parse.

Every fixture is built with ``struct`` in this file so the byte offsets exactly match what
``mac_resource`` reads (the fiddly part: writer and reader must agree on dataOffset/mapOffset/
typeListOffset arithmetic).
"""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.mac_resource import mac_resource

# ---------------------------------------------------------------------------
# Raw resource-fork fixture builder.
# ---------------------------------------------------------------------------


def _build_resource_fork(types: list[bytes]) -> bytes:
    """A minimal raw resource fork containing one entry per resource type in ``types``.

    Layout (all offsets big-endian, matching ``_parse_resource_fork``):
      header (16B): dataOffset=16, mapOffset=16, dataLength=0, mapLength=len(map)
      map: 28-byte fixed block (16 reserved + 4 next-handle + 2 fileRefNum + 2 attrs +
           u16 typeListOffset=28 + u16 nameListOffset=30) then the type list:
           u16 (count-1), then per type [4cc][u16 count-1][u16 refListOffset].
    """
    data_offset = 16
    data = b""
    map_offset = data_offset + len(data)

    type_list_offset = 28
    name_list_offset = 30  # unused by the parser — just needs to be present
    type_list = struct.pack(">H", len(types) - 1)
    ref_list_dummy = 2 + len(types) * 8
    for t in types:
        assert len(t) == 4
        type_list += struct.pack(">4sHH", t, 0, ref_list_dummy)

    map_bytes = (
        b"\x00" * 16  # reserved header copy
        + b"\x00" * 4  # next resource map handle
        + b"\x00" * 2  # file ref num
        + b"\x00" * 2  # attributes
        + struct.pack(">HH", type_list_offset, name_list_offset)
        + type_list
    )
    header = struct.pack(">IIII", data_offset, map_offset, len(data), len(map_bytes))
    return header + data + map_bytes


def _build_appledouble(entries: dict[int, bytes]) -> bytes:
    """A minimal AppleDouble header wrapping ``entries`` (entryID -> payload bytes)."""
    magic = b"\x00\x05\x16\x07"
    version = b"\x00\x02\x00\x00"
    filler = b"\x00" * 16
    header = magic + version + filler + struct.pack(">H", len(entries))

    body = b""
    descriptors = b""
    cursor = len(header) + 12 * len(entries)
    for entry_id, payload in entries.items():
        descriptors += struct.pack(">III", entry_id, cursor, len(payload))
        body += payload
        cursor += len(payload)
    return header + descriptors + body


def _build_macbinary(type_code: bytes, creator_code: bytes) -> bytes:
    """A 128-byte MacBinary header (no forks — just the type/creator identification fields)."""
    header = bytearray(128)
    header[0] = 0x00
    fname = b"TESTFILE"
    header[1] = len(fname)
    header[2 : 2 + len(fname)] = fname
    header[65:69] = type_code
    header[69:73] = creator_code
    header[74] = 0x00
    struct.pack_into(">I", header, 83, 0)  # data-fork length
    struct.pack_into(">I", header, 87, 0)  # resource-fork length
    header[122] = 0x81  # MacBinary II marker
    return bytes(header)


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------


def test_mac_resource_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "mac_resource" in names
    spec = REGISTRY.get("mac_resource")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".rsrc" in spec.handles_ext


def test_appledouble_sidecar_with_code_resource(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A ``._thing`` AppleDouble sidecar carrying a CODE resource -> 68k application."""
    fork = _build_resource_fork([b"CODE"])
    appledouble = _build_appledouble({2: fork})
    target = tmp_path / "._thing"
    target.write_bytes(appledouble)

    findings = mac_resource(str(target), empty_kb)
    runtime = [f for f in findings if f.kind == "runtime"]
    assert len(runtime) == 1
    assert runtime[0].layer is Layer.HOST
    assert runtime[0].detail["module_id"] == "classic_mac"
    assert runtime[0].detail["carrier"] == "appledouble"
    assert runtime[0].detail["arch"] == "68k"
    assert "CODE" in runtime[0].detail["resource_types"]

    carriers = [f for f in findings if f.kind == "fork-carrier"]
    assert len(carriers) == 1
    assert "PRESERVE" in carriers[0].summary
    assert carriers[0].layer is Layer.HOST


def test_raw_rsrc_with_cfrg_is_ppc(tmp_path: Path, empty_kb: IntakeReport) -> None:
    fork = _build_resource_fork([b"cfrg"])
    target = tmp_path / "app.rsrc"
    target.write_bytes(fork)

    findings = mac_resource(str(target), empty_kb)
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["carrier"] == "rsrc"
    assert runtime.detail["arch"] == "ppc"


def test_raw_rsrc_with_stak_is_hypercard(tmp_path: Path, empty_kb: IntakeReport) -> None:
    fork = _build_resource_fork([b"STAK"])
    target = tmp_path / "stack.rsrc"
    target.write_bytes(fork)

    findings = mac_resource(str(target), empty_kb)
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["kind"] == "hypercard"


def test_macbinary_type_creator(tmp_path: Path, empty_kb: IntakeReport) -> None:
    header = _build_macbinary(b"APPL", b"WILD")
    target = tmp_path / "app.bin"
    target.write_bytes(header)

    findings = mac_resource(str(target), empty_kb)
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["carrier"] == "macbinary"
    assert runtime.detail["type_code"] == "APPL"
    assert runtime.detail["creator_code"] == "WILD"


def test_binhex_emits_note_no_raise(tmp_path: Path, empty_kb: IntakeReport) -> None:
    text = (
        b"(This file must be converted with BinHex 4.0)\n"
        b":some#fake$binhex%payload!not-real-encoding:\n"
    )
    target = tmp_path / "artwork.hqx"
    target.write_bytes(text)

    findings = mac_resource(str(target), empty_kb)
    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert "binhex" in findings[0].detail["carrier"]
    assert "unar" in findings[0].summary.lower() or "binhex" in findings[0].summary.lower()


def test_garbage_file_degrades_gracefully(tmp_path: Path, empty_kb: IntakeReport) -> None:
    target = tmp_path / "noise.bin"
    target.write_bytes(b"\xde\xad\xbe\xef" * 40)

    findings = mac_resource(str(target), empty_kb)
    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert findings[0].confidence.value == "low"


def test_missing_file_returns_empty(tmp_path: Path, empty_kb: IntakeReport) -> None:
    target = tmp_path / "does-not-exist.rsrc"
    assert mac_resource(str(target), empty_kb) == []


def test_via_registry_spec(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    fork = _build_resource_fork([b"CODE"])
    target = tmp_path / "app.rsrc"
    target.write_bytes(fork)

    spec = REGISTRY.get("mac_resource")
    findings = spec(str(target), empty_kb)
    assert any(f.kind == "runtime" for f in findings)


def _fork_with(res_type: bytes, body: bytes) -> bytes:
    """A minimal resource fork holding ONE resource of ``res_type`` with ``body`` as its data."""
    import struct as _s

    data = _s.pack(">I", len(body)) + body
    data_offset = 256
    map_offset = data_offset + len(data)
    out = bytearray(map_offset + 64)
    _s.pack_into(">4I", out, 0, data_offset, map_offset, len(data), 64)
    out[data_offset : data_offset + len(data)] = data
    _s.pack_into(">HH", out, map_offset + 24, 28, 60)  # typeListOffset, nameListOffset
    type_list = map_offset + 28
    _s.pack_into(">H", out, type_list, 0)  # one type (count - 1)
    out[type_list + 2 : type_list + 6] = res_type
    _s.pack_into(">HH", out, type_list + 6, 0, 10)  # one resource, refList at +10
    ref = type_list + 10
    _s.pack_into(">hH", out, ref, -5000, 0xFFFF)  # id, no name
    out[ref + 4] = 0
    _s.pack_into(">BH", out, ref + 5, 0, 0)  # dataOffset = 0 (relative to data_offset)
    return bytes(out)


def test_max_external_architecture_is_read_from_the_opcode_not_the_era(tmp_path: Path) -> None:
    """A `mAxL`-only external carries its architecture in the first instruction, nowhere else.

    `60 xx` is BRA.S — the short branch an external uses to jump over its own ASCII signature into
    its entry code. 78 of 80 carriers in one artwork reported arch=unknown because the parser read
    the type list and stopped there. Max 2.x ran only on 68k, but that is an inference about the
    era; this is a fact in the bytes.
    """
    from autopsy.static.tools.mac_resource import carrier_verdict

    f = tmp_path / "myexternal.rsrc"
    f.write_bytes(_fork_with(b"mAxL", b"\x60\x0e\x00\x00mAxL" + b"\x00" * 32))
    verdict = carrier_verdict(str(f))
    assert verdict is not None
    assert verdict["arch"] == "68k"
    assert verdict["kind"] == "max-external"


def test_a_maxl_resource_without_68k_code_stays_unknown(tmp_path: Path) -> None:
    """No opcode, no claim — an external built for another processor must not be called 68k."""
    from autopsy.static.tools.mac_resource import carrier_verdict

    f = tmp_path / "future.rsrc"
    f.write_bytes(_fork_with(b"mAxL", b"\x7f\x45\x4c\x46" + b"\x00" * 32))  # not 68k
    verdict = carrier_verdict(str(f))
    assert verdict is not None
    assert verdict["arch"] == "unknown"
    assert verdict["kind"] == "max-external"


def test_resource_id_lookup_walks_past_the_list_limit() -> None:
    """The ID is matched on the reference entry, so 4096+ resources of the same type ahead of it
    (the ``resources()`` limit) never hide it."""
    import struct as _s

    from autopsy.static.tools.mac_resource import _resource_body

    ids = [*range(4097), -16455]
    data = b"".join(_s.pack(">I", 2) + _s.pack(">h", i) for i in ids)  # body = its own ID
    data_offset = 256
    map_offset = data_offset + len(data)
    refs = b"".join(
        _s.pack(">hHB", i, 0xFFFF, 0) + (6 * k).to_bytes(3, "big") + b"\0" * 4
        for k, i in enumerate(ids)
    )
    type_list = _s.pack(">H4sHH", 0, b"ics#", len(ids) - 1, 10)
    rmap = bytearray(28) + type_list + refs
    _s.pack_into(">HH", rmap, 24, 28, len(rmap))
    fork = _s.pack(">4I", data_offset, map_offset, len(data), len(rmap))
    fork = fork.ljust(data_offset, b"\0") + data + bytes(rmap)
    assert _resource_body(fork, "ics#", 16, rid=-16455) == _s.pack(">h", -16455)
    assert _resource_body(fork, "ics#", 16, rid=7) == _s.pack(">h", 7)
    assert _resource_body(fork, "ics#", 16, rid=-1) == b""


def test_hostile_repeated_type_entries_do_not_multiply_the_reference_walk() -> None:
    """4096 type entries all naming one 65536-entry reference list whose bodies lie outside the
    fork: nothing matches, and the walk stops at the references the fork can hold."""
    import struct as _s
    import time

    from autopsy.static.tools.mac_resource import resources

    n_types, n_refs = 4096, 0x10000
    type_list = (
        _s.pack(">H", n_types - 1)
        + _s.pack(">4sHH", b"ics#", n_refs - 1, 2 + 8 * n_types) * n_types
    )
    refs = _s.pack(">hHB", 1, 0xFFFF, 0) + b"\xff\xff\xff" + b"\0" * 4
    rmap = bytearray(28) + type_list + refs * n_refs
    _s.pack_into(">HH", rmap, 24, 28, 0)  # typeListOffset; no name list
    fork = _s.pack(">4I", 16, 16, 0, len(rmap)) + bytes(rmap)
    start = time.monotonic()
    assert resources(fork, "ics#", rid=-16455) == []
    assert time.monotonic() - start < 5  # uncapped: 4096 x 65536 reference visits
