"""Fixture-based tests for the ``HyperCardDeepReader`` — pure-Python STAK/HyperTalk parse.

Every fixture is a SYNTHETIC minimal stack built with ``struct`` in this file (no real copyrighted
stack): a STAK block header at offset 0, a few CARD/BKGD blocks each carrying an embedded HyperTalk
script, and a terminating TAIL block — byte offsets chosen to match exactly what ``hypercard`` reads.
"""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer, SourceInfo
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.hypercard import (
    HyperCardDeepReader,
    build_hypercard_deep_reader,
    looks_like_hypercard_stack,
)
from autopsy.readers.routing import build_routing_deep_reader

# ---------------------------------------------------------------------------
# Synthetic stack builders.
# ---------------------------------------------------------------------------

#: STAK-header field offsets (must match hypercard._OFF_*).
_OFF_FORMAT = 0x10
_OFF_TOTAL_SIZE = 0x14
_OFF_BKGND_COUNT = 0x24
_OFF_CARD_COUNT = 0x2C
_OFF_PASSWORD_HASH = 0x44
_STAK_HEADER_END = 0x48  # first free byte after the fields we set


def _build_stak(fmt: int, cards: int, bgs: int, *, password: int = 0, script: bytes = b"") -> bytes:
    """A STAK block: 16-byte block header + the header fields we parse + an optional stack script."""
    size = _STAK_HEADER_END + len(script)
    b = bytearray(size)
    b[4:8] = b"STAK"
    struct.pack_into(">i", b, 8, -1)  # block id (STAK is always -1)
    struct.pack_into(">I", b, _OFF_FORMAT, fmt)
    struct.pack_into(">I", b, _OFF_TOTAL_SIZE, size)
    struct.pack_into(">I", b, _OFF_BKGND_COUNT, bgs)
    struct.pack_into(">I", b, _OFF_CARD_COUNT, cards)
    struct.pack_into(">I", b, _OFF_PASSWORD_HASH, password)
    b[_STAK_HEADER_END : _STAK_HEADER_END + len(script)] = script
    struct.pack_into(">I", b, 0, size)  # block size (incl. header)
    return bytes(b)


def _build_block(btype: bytes, block_id: int, payload: bytes) -> bytes:
    """A generic typed block: 16-byte header (size, 4CC, id, filler) + payload."""
    size = 16 + len(payload)
    b = bytearray(size)
    b[4:8] = btype
    struct.pack_into(">i", b, 8, block_id)
    b[16 : 16 + len(payload)] = payload
    struct.pack_into(">I", b, 0, size)
    return bytes(b)


def _stack(*blocks: bytes) -> bytes:
    """Concatenate blocks + a TAIL terminator into a stack data fork."""
    return b"".join(blocks) + _build_block(b"TAIL", 0, b"\x00" * 4)


def _build_macbinary(data_fork: bytes) -> bytes:
    """Wrap ``data_fork`` in a minimal MacBinary I header (type STAK / creator WILD)."""
    header = bytearray(128)
    header[0] = 0x00
    fname = b"MyStack"
    header[1] = len(fname)
    header[2 : 2 + len(fname)] = fname
    header[65:69] = b"STAK"
    header[69:73] = b"WILD"
    header[74] = 0x00
    struct.pack_into(">I", header, 83, len(data_fork))  # data-fork length
    struct.pack_into(">I", header, 87, 0)  # resource-fork length
    return bytes(header) + data_fork


# A card script that navigates + shows a visual effect; a stack script that opens a net URL via an
# XCMD; the URL + the XCMD name appear so the net-capability / dead-link scans fire.
_CARD_SCRIPT = b"on mouseUp\r  go to card 2\r  visual effect dissolve\rend mouseUp\r"
_NET_SCRIPT = (
    b'on openStack\r  URLDownLoad "http://dead.example.org/feed.txt"\r'
    b'  open url "http://net.art.example/live"\rend openStack\r'
)


def _sample_stack() -> bytes:
    return _stack(
        _build_stak(9, cards=2, bgs=1, script=_NET_SCRIPT),
        _build_block(b"BKGD", 1, b"\x00" * 8 + _CARD_SCRIPT),
        _build_block(b"CARD", 2, b"\x00" * 8 + _CARD_SCRIPT),
        _build_block(b"CARD", 3, b"\x00" * 8 + b"on idle\r  beep\rend idle\r"),
        _build_block(b"BMAP", 4, b"\x00" * 32),
    )


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------


async def test_parses_stak_header_and_blocks(tmp_path: Path) -> None:
    target = tmp_path / "MyStack"  # NOTE: no extension — detection is by magic, not name
    target.write_bytes(_sample_stack())

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["module_id"] == "hypercard"
    assert runtime.layer is Layer.GUEST
    assert runtime.detail["format"] == 9
    assert "2.2" in runtime.detail["version_label"]
    assert runtime.detail["card_count"] == 2
    assert runtime.detail["background_count"] == 1
    assert runtime.detail["carrier"] == "raw"
    # block walk cross-checks the header
    counts = runtime.detail["block_counts"]
    assert counts["CARD"] == 2
    assert counts["BKGD"] == 1
    assert counts["STAK"] == 1
    assert counts["TAIL"] == 1


async def test_extracts_hypertalk_scripts_and_handlers(tmp_path: Path) -> None:
    target = tmp_path / "MyStack"
    target.write_bytes(_sample_stack())

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())
    scripts = [f for f in findings if f.kind == "script"]
    assert scripts, "expected HyperTalk script findings"
    assert all(f.detail["language"] == "HyperTalk" for f in scripts)
    all_handlers = {h for f in scripts for h in f.detail["handlers"]}
    assert {"mouseUp", "openStack", "idle"} <= all_handlers

    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["script_count"] == len(scripts)
    assert "mouseUp" in runtime.detail["handlers"]


async def test_network_capability_and_xcmd_and_deadlinks(tmp_path: Path) -> None:
    target = tmp_path / "MyStack"
    target.write_bytes(_sample_stack())

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())

    cap = next(f for f in findings if f.kind == "capability")
    assert cap.layer is Layer.NETWORK
    assert cap.detail["capability"] == "network"
    assert "urldownload" in cap.detail["signals"]

    dep = next(f for f in findings if f.kind == "dependency")
    assert dep.detail["kind"] == "xcmd-xfcn"

    links = {f.detail["url"] for f in findings if f.kind == "dead-link"}
    assert "http://dead.example.org/feed.txt" in links
    assert "http://net.art.example/live" in links


async def test_emits_behavior_map(tmp_path: Path) -> None:
    target = tmp_path / "MyStack"
    target.write_bytes(_sample_stack())

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())
    runtime = next(f for f in findings if f.kind == "runtime")
    bmap = runtime.detail["map"]
    node_kinds = {n["kind"] for n in bmap["nodes"]}
    assert "component" in node_kinds
    assert "network-endpoint" in node_kinds
    assert any(e["relation"] == "talks-to" for e in bmap["edges"])


async def test_macbinary_carrier_unwrap(tmp_path: Path) -> None:
    """A stack inside a MacBinary carrier is unwrapped to its DATA fork before the STAK parse."""
    target = tmp_path / "MyStack.bin"
    target.write_bytes(_build_macbinary(_sample_stack()))

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["carrier"] == "macbinary"
    assert runtime.detail["card_count"] == 2


def test_detection_is_by_magic_not_extension(tmp_path: Path) -> None:
    stack = tmp_path / "NoExtensionStack"
    stack.write_bytes(_sample_stack())
    assert looks_like_hypercard_stack(str(stack)) is True

    mb = tmp_path / "wrapped.bin"
    mb.write_bytes(_build_macbinary(_sample_stack()))
    assert looks_like_hypercard_stack(str(mb)) is True

    not_a_stack = tmp_path / "random.bin"
    not_a_stack.write_bytes(b"\xde\xad\xbe\xef" * 64)
    assert looks_like_hypercard_stack(str(not_a_stack)) is False


async def test_non_stack_degrades_to_flag(tmp_path: Path) -> None:
    target = tmp_path / "noise.bin"
    target.write_bytes(b"\x01\x02\x03\x04not a stack at all" * 8)

    findings = await build_hypercard_deep_reader().deep_read_binary(str(target), _kb())
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert findings[0].confidence.value == "low"


async def test_missing_and_empty_never_crash(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"
    out = await build_hypercard_deep_reader().deep_read_binary(str(missing), _kb())
    assert out and out[0].kind == "re-deep-read"

    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert await build_hypercard_deep_reader().deep_read_binary(str(empty), _kb()) == []


async def test_available_always_true() -> None:
    assert HyperCardDeepReader().available is True


async def test_router_routes_untagged_stack_by_magic(tmp_path: Path) -> None:
    """An untagged, extension-less STAK file routes to the wired hypercard sub-reader on magic."""
    target = tmp_path / "UntaggedStack"
    target.write_bytes(_sample_stack())

    reader = build_routing_deep_reader(
        NullDeepReader(), subreaders={"hypercard": build_hypercard_deep_reader()}
    )
    out = await reader.deep_read_binary(str(target), _kb())
    assert any(f.kind == "runtime" and f.detail.get("module_id") == "hypercard" for f in out)


# ---------------------------------------------------------------------------
# Script persistence — the FULL HyperTalk on disk (analysis/hypercard/<artifact>/scripts/)
# ---------------------------------------------------------------------------

import json  # noqa: E402

from autopsy.readers._analysis_root import analysis_root  # noqa: E402


async def test_scripts_persisted_untruncated(tmp_path: Path) -> None:
    """EVERY script lands untruncated as scripts/<NNN>-<safe-name>.txt + index.json — the Finding
    preview stays bounded (4000 chars) but the disk copy is the analyst's full read surface."""
    long_body = "  put line into card field 1\r" * 300  # >> the 4000-char Finding preview cap
    script = ("on mouseUp\r" + long_body + "end mouseUp\r").encode("mac_roman")
    f = tmp_path / "bigstack"
    f.write_bytes(_stack(_build_stak(9, cards=1, bgs=1, script=script)))

    reader = HyperCardDeepReader()
    out = await reader.deep_read_binary(str(f), _kb())

    outdir = analysis_root(str(f), "hypercard") / "scripts"
    dec = next(x for x in out if x.kind == "decompile")
    assert dec.detail["outdir"] == str(outdir)
    assert dec.detail["scripts"] == 1 and dec.detail["via"] == "stak-script-dump"

    files = sorted(p for p in outdir.glob("*.txt"))
    assert len(files) == 1 and files[0].name == "001-mouseUp.txt"
    text = files[0].read_text()
    assert len(text) > 4000 and "truncated" not in text  # FULL script, no preview cap
    assert text.count("put line into card field 1") == 300

    # the in-Finding preview is still bounded (existing behavior kept as-is)
    sf = next(x for x in out if x.kind == "script")
    assert "… (truncated)" in str(sf.detail["script"])

    index = json.loads((outdir / "index.json").read_text())
    assert index[0]["file"] == "001-mouseUp.txt"
    assert "mouseUp" in index[0]["handlers"] and index[0]["chars"] > 4000


async def test_scripts_persist_rerun_clears_stale(tmp_path: Path) -> None:
    """A rerun clears the prior scripts/ tree — no stale script files survive."""
    f = tmp_path / "stack"
    f.write_bytes(_sample_stack())
    outdir = analysis_root(str(f), "hypercard") / "scripts"
    outdir.mkdir(parents=True)
    (outdir / "999-stale.txt").write_text("on stale\nend stale\n")

    reader = HyperCardDeepReader()
    out = await reader.deep_read_binary(str(f), _kb())
    assert not (outdir / "999-stale.txt").exists()
    dec = next(x for x in out if x.kind == "decompile")
    n = int(str(dec.detail["scripts"]))
    assert n >= 3  # the sample stack's scripts all landed
    assert len(list(outdir.glob("*.txt"))) == n
    assert (outdir / "index.json").is_file()
