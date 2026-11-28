"""Tests for the Amiga m68k DECOMPILE path (``readers.amiga``).

Covers the two things that make Ghidra usable on an AmigaDOS binary at all — the RELOCATED memory
image (the bytes on disk are not the bytes that run) and the ELF32-BE ``EM_68K`` wrapper (Ghidra
ships no HUNK loader) — plus the batching/caps of the decompile loop, the source-inventory contract
(``kb.decompile_results`` + a ``.c`` extension the causal pass accepts) and every degraded path.
All fixtures are synthetic bytes built with ``struct`` — no fixture files on disk.

The side-car is never contacted: the MCP seam is a fake, so what is pinned here is the tool contract
and the bounds, not Ghidra's output.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.config import Settings
from autopsy.domain.graph.build import build_run_graph
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.phases.causal import _CAUSAL_EXTS
from autopsy.domain.runtime_graph import NodeRole
from autopsy.readers.amiga import AmigaDeepReader, _elf32_be_m68k, build_amiga_deep_reader
from autopsy.readers.ghidra import _tool_rows
from autopsy.static.tools.amiga import HUNK_LOAD_BASE, hunk_kind, hunk_relocated_image


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="job-test", source=SourceInfo(key="local", filename="artwork.zip"))


# --------------------------------------------------------------------------- builders


def _u32(*values: int) -> bytes:
    return b"".join(struct.pack(">I", v) for v in values)


def _hunk_exe(code: bytes, data: bytes = b"", reloc_offsets: tuple[int, ...] = ()) -> bytes:
    """A minimal HUNK_HEADER executable: one CODE hunk, optionally one DATA hunk it points into.

    ``reloc_offsets`` are byte offsets inside CODE holding a longword that AmigaDOS must fix up to
    the DATA hunk's load address — the RELOC32 mechanism the relocated-image path exists for.
    """
    code = code + b"\x00" * (-len(code) % 4)
    data = data + b"\x00" * (-len(data) % 4)
    hunks: list[tuple[int, bytes]] = [(0x3E9, code)] + ([(0x3EA, data)] if data else [])
    out = _u32(0x3F3, 0)  # HUNK_HEADER + an empty resident-library list
    out += _u32(len(hunks), 0, len(hunks) - 1)  # table size, first hunk, last hunk
    out += _u32(*[len(payload) // 4 for _t, payload in hunks])
    for i, (block, payload) in enumerate(hunks):
        out += _u32(block, len(payload) // 4) + payload
        if reloc_offsets and i == 0:
            out += _u32(0x3EC, len(reloc_offsets), 1, *reloc_offsets, 0)  # RELOC32 -> hunk #1
        out += _u32(0x3F2)  # HUNK_END
    return out


def _reader(url: str | None = "http://pyghidra-mcp:8000") -> AmigaDeepReader:
    settings = Settings()
    settings.sidecars.pyghidra_mcp_url = url
    return AmigaDeepReader(settings)


class _FakeResult:
    """An MCP ``CallToolResult`` stand-in: content items exposing ``.text`` (all the readers use)."""

    def __init__(self, *texts: str) -> None:
        self.content = [type("Item", (), {"text": t})() for t in texts]


# --------------------------------------------------------------------------- container -> image


def test_hunk_kind_dispatches_on_magic_not_extension(tmp_path: Path) -> None:
    """AmigaDOS files carry no extension, so the magic is the only signal — and the run graph's role
    classifier, the reader and the static walker must all read it the same way."""
    exe = tmp_path / "no_extension_here"
    exe.write_bytes(_hunk_exe(b"\x4e\x75" * 4))
    unit = tmp_path / "linker_input"
    unit.write_bytes(_u32(0x3E7) + b"\x00" * 16)
    other = tmp_path / "picture"
    other.write_bytes(b"FORM" + b"\x00" * 16)

    assert hunk_kind(exe) == "executable"
    assert hunk_kind(unit) == "object"
    assert hunk_kind(other) == ""
    assert hunk_kind(tmp_path / "does-not-exist") == ""


def test_relocated_image_patches_cross_hunk_pointers(tmp_path: Path) -> None:
    """The load-bearing fact: a longword in CODE that RELOC32 points at hunk #1 must come back
    holding the DATA hunk's load address, not the placeholder that sits in the file."""
    code = b"\x4e\x75" * 8 + b"\x00\x00\x00\x00"  # 20 bytes; the pointer slot is at offset 16
    f = tmp_path / "program"
    f.write_bytes(_hunk_exe(code, b"hello world\x00", reloc_offsets=(16,)))

    image, segments = hunk_relocated_image(str(f))

    assert [s["type"] for s in segments] == ["CODE", "DATA"]
    assert segments[0]["vaddr"] == hex(HUNK_LOAD_BASE)
    # Segments are laid out back-to-back, so the DATA hunk starts right after the 20-byte CODE hunk.
    data_addr = HUNK_LOAD_BASE + 20
    assert segments[1]["vaddr"] == hex(data_addr)
    assert struct.unpack(">I", image[16:20])[0] == data_addr
    assert image[20:] == b"hello world\x00"
    # Regression guard for amitools' relocate_one_block, which copies every segment to offset 0.
    assert image[:2] == b"\x4e\x75"


def test_bss_is_zero_filled_into_the_image(tmp_path: Path) -> None:
    """A BSS hunk has no bytes on disk but does occupy address space — the image must reserve it or
    every address after it shifts."""
    f = tmp_path / "with_bss"
    body = _u32(0x3F3, 0) + _u32(2, 0, 1) + _u32(2, 4)  # CODE 2 longwords, BSS 4 longwords
    body += _u32(0x3E9, 2) + b"\x4e\x75" * 2 + _u32(0x3F2)
    body += _u32(0x3EB, 4) + _u32(0x3F2)
    f.write_bytes(body)

    image, segments = hunk_relocated_image(str(f))

    assert [s["type"] for s in segments] == ["CODE", "BSS"]
    assert len(image) == 8 + 16
    assert image[8:] == b"\x00" * 16


# --------------------------------------------------------------------------- ELF wrapper


def test_elf_wrapper_is_a_loadable_big_endian_m68k_executable() -> None:
    """``e_machine`` is the ONLY channel that tells the side-car this is m68k — ``import_binary``
    takes no processor argument — so the header fields are pinned exactly."""
    image = b"\x4e\x75" * 6
    elf = _elf32_be_m68k(image, HUNK_LOAD_BASE)

    assert elf[:4] == b"\x7fELF"
    assert elf[4] == 1 and elf[5] == 2  # ELFCLASS32, ELFDATA2MSB
    fields = struct.unpack(">HHIIIIIHHHHHH", elf[16:52])
    e_type, e_machine, _ver, e_entry, e_phoff, e_shoff = fields[:6]
    _flags, e_ehsize, e_phentsize, e_phnum = fields[6:10]
    assert (e_type, e_machine) == (2, 4)  # ET_EXEC, EM_68K
    assert e_entry == HUNK_LOAD_BASE
    assert (e_phoff, e_shoff, e_ehsize, e_phentsize, e_phnum) == (52, 0, 52, 32, 1)

    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, _fl, _al = struct.unpack(
        ">IIIIIIII", elf[52:84]
    )
    assert p_type == 1  # PT_LOAD
    assert (p_vaddr, p_paddr) == (HUNK_LOAD_BASE, HUNK_LOAD_BASE)
    assert p_filesz == p_memsz == len(image)
    assert elf[p_offset : p_offset + len(image)] == image


# --------------------------------------------------------------------------- degraded paths


@pytest.mark.asyncio
async def test_no_sidecar_degrades_to_one_flagged_note(tmp_path: Path, kb: IntakeReport) -> None:
    """The charter guard: without a side-car the run must be EXACTLY as it is today — one flagged
    note naming the deferred work, no exception, and nothing on the decompile channel."""
    f = tmp_path / "program"
    f.write_bytes(_hunk_exe(b"\x4e\x75" * 4))

    out = await _reader(url=None).deep_read_binary(str(f), kb)

    assert len(out) == 1
    assert out[0].kind == "re-deep-read"
    assert out[0].detail["status"] == "flagged"
    assert "pyghidra_mcp_url" in str(out[0].detail["reason"])
    assert kb.decompile_results == []


@pytest.mark.asyncio
async def test_non_hunk_target_is_not_claimed(tmp_path: Path, kb: IntakeReport) -> None:
    """A member the router mis-tagged ``amiga`` produces nothing here rather than a bogus note."""
    f = tmp_path / "picture.iff"
    f.write_bytes(b"FORM" + b"\x00" * 16)

    assert await _reader().deep_read_binary(str(f), kb) == []


@pytest.mark.asyncio
async def test_system_library_is_refused_through_the_shared_gate(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """Every side-car caller routes through ``refuse_reason`` — a new call site cannot forget it."""
    f = tmp_path / "kernel32.dll"
    f.write_bytes(_hunk_exe(b"\x4e\x75" * 4))

    out = await _reader().deep_read_binary(str(f), kb)

    assert len(out) == 1 and "system library" in str(out[0].detail["reason"])


@pytest.mark.asyncio
async def test_unreachable_sidecar_degrades_instead_of_raising(
    tmp_path: Path, kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "program"
    f.write_bytes(_hunk_exe(b"\x4e\x75" * 4))
    reader = _reader()

    async def _boom(*_a: object, **_k: object) -> object:
        raise OSError("connection refused")

    monkeypatch.setattr(reader, "_call", _boom)

    out = await reader.deep_read_binary(str(f), kb)

    assert len(out) == 1 and out[0].detail["status"] == "flagged"


# --------------------------------------------------------------------------- decompile loop


@pytest.mark.asyncio
async def test_decompile_persists_a_c_tree_and_reports_it_as_a_decompile_result(
    tmp_path: Path, kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The source-inventory contract end to end (with the MCP seam faked): pseudo-C lands under
    ``analysis/amiga/<artifact>/src/`` as ``.c`` and rides the typed ``kb.decompile_results``
    channel, which is what makes the causal pass read it."""
    workspace = tmp_path / "job.unpacked"
    workspace.mkdir()
    f = workspace / "MidiModule"
    f.write_bytes(_hunk_exe(b"\x4e\x75" * 8, b"serial.device\x00"))
    reader = _reader()

    calls: list[str] = []

    async def _fake_call(tool: str, args: dict[str, Any]) -> object:
        calls.append(tool)
        if tool == "search_symbols_by_name":
            return _FakeResult('{"symbols": [{"name": "FUN_00021000"}, {"name": "FUN_00021010"}]}')
        if tool == "decompile_function":
            names = args["name_or_address"]
            assert isinstance(names, list)  # batched, one call for the whole set
            rows = [
                {"name": n, "code": f'void {n}(void){{ OpenDevice("serial.device"); }}'}
                for n in names
            ]
            return _FakeResult(json.dumps(rows))
        return _FakeResult("{}")

    async def _fake_import(_target: str) -> str:
        return "MidiModule-abc123"

    async def _no_strings(*_a: object, **_k: object) -> list[object]:
        return []

    monkeypatch.setattr(reader, "_call", _fake_call)
    monkeypatch.setattr(reader, "_import_and_wait", _fake_import)
    monkeypatch.setattr(reader, "_harvest_strings", _no_strings)

    out = await reader.deep_read_binary(str(f), kb)

    assert "decompile_function" in calls
    decompile = next(x for x in out if x.kind == "decompile")
    outdir = Path(str(decompile.detail["outdir"]))
    # Beside the artwork tree, never inside it and never /tmp (the drive's analysis/ convention).
    assert outdir == tmp_path / "analysis" / "amiga" / outdir.parent.name / "src"
    written = list(outdir.glob("*.c"))
    assert [p.name for p in written] == ["MidiModule.c"]
    assert "serial.device" in written[0].read_text()
    assert decompile.detail["arch"] == "m68k"
    assert decompile.detail["functions_decompiled"] == 2
    assert Path(str(decompile.detail["elf_wrapper"])).read_bytes()[:4] == b"\x7fELF"

    # the typed decompile→causal channel, and an extension that pass actually accepts
    assert [r.runtime for r in kb.decompile_results] == ["amiga"]
    assert kb.decompile_results[0].outdir == str(outdir)
    assert ".c" in _CAUSAL_EXTS


@pytest.mark.asyncio
async def test_a_failing_batch_keeps_the_functions_that_did_decompile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Partial recovered source beats none, so one bad batch is skipped rather than raised."""
    reader = _reader()
    seen: list[list[str]] = []

    async def _fake_call(_tool: str, args: dict[str, Any]) -> object:
        batch = list(args["name_or_address"])  # type: ignore[call-overload]
        seen.append(batch)
        if len(seen) == 1:
            raise RuntimeError("decompiler timed out")
        return _FakeResult('{"result": [{"name": "b", "code": "void b(void){}"}]}')

    monkeypatch.setattr(reader, "_call", _fake_call)
    monkeypatch.setattr("autopsy.readers.ghidra._BATCH", 1)

    source, recovered = await reader._pseudo_c("bin", [("a", "a"), ("b", "b")])

    assert seen == [["a"], ["b"]]
    assert recovered == 1 and "void b(void){}" in source


@pytest.mark.asyncio
async def test_function_list_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    """The LISTING bound is `_SYMBOL_LIMIT`; the decompile bound `_MAX_FUNCTIONS` applies after
    ranking. Listing only `_MAX_FUNCTIONS` symbols would rank an already-truncated slice — a real
    binary has thousands of functions and the selection has to see them to choose."""
    reader = _reader()
    monkeypatch.setattr("autopsy.readers.ghidra._SYMBOL_LIMIT", 2)
    symbols = [{"name": f"FUN_{i:04d}", "address": f"{i:04d}"} for i in range(5)]

    async def _fake_call(_tool: str, _args: dict[str, Any]) -> object:
        return _FakeResult(json.dumps({"symbols": symbols}))

    monkeypatch.setattr(reader, "_call", _fake_call)

    assert await reader._function_names("bin") == [("FUN_0000", "0000"), ("FUN_0001", "0001")]


@pytest.mark.asyncio
async def test_oversized_image_is_refused_before_the_sidecar(
    tmp_path: Path, kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The JVM is never asked for a decompile that cannot finish — a runaway one burned a core."""
    f = tmp_path / "huge"
    f.write_bytes(_hunk_exe(b"\x4e\x75" * 64))
    monkeypatch.setattr("autopsy.readers.amiga._MAX_IMAGE_BYTES", 8)

    out = await _reader().deep_read_binary(str(f), kb)

    assert len(out) == 1 and "exceeds" in str(out[0].detail["reason"])


def test_tool_rows_parses_both_list_result_shapes() -> None:
    """``decompile_function`` returns a LIST; the SDK delivers it as one JSON array, as a wrapped
    ``{"result": [...]}``, or as one content item per element depending on version."""
    array = _FakeResult('[{"name": "a"}, {"name": "b"}]')
    wrapped = _FakeResult('{"result": [{"name": "a"}, {"name": "b"}]}')
    per_item = _FakeResult('{"name": "a"}', '{"name": "b"}')

    for result in (array, wrapped, per_item):
        assert [r["name"] for r in _tool_rows(result)] == ["a", "b"]
    assert _tool_rows(_FakeResult("not json", "")) == []


def test_pseudo_c_reaches_the_causal_engine() -> None:
    """Why the tree is written as ``.c``: the codesem engine already carries a C grammar, so Ghidra's
    pseudo-C goes through the SAME seam-first pass as a Lingo or ActionScript decompilate instead of
    landing in a grammar gap — invoker, mechanism, seam, and decompiled provenance."""
    from autopsy.readers.codesem.facade import causal_source

    source = b"""
undefined4 FUN_00021000(void)
{
  int iVar1;
  iVar1 = OpenDevice("serial.device",0,&DAT_00021400,0);
  if (iVar1 == 0) {
    FUN_000210a0("http://example.org/feed.cgi");
  }
  return 0;
}
"""
    out = causal_source(
        "MidiModule::MidiModule.c",
        source,
        source_kind="decompiled",
        decompiled_from="MidiModule",
        decompiled_runtime="amiga",
        decompiled_tool="ghidra",
    )

    assert len(out) == 1
    detail = out[0].detail
    assert detail["seam"] == "http://example.org/feed.cgi"
    assert detail["mechanism"] == "FUN_000210a0"
    # Ghidra's own label for the enclosing function — a C function_definition has no ``name`` field,
    # so without the declarator descent every recovered native function is an anonymous invoker.
    assert detail["invoker_site"] == "FUN_00021000"
    assert (detail["source_kind"], detail["decompiled_runtime"]) == ("decompiled", "amiga")


def test_builder_wires_the_reader_even_without_a_sidecar_url() -> None:
    """Wired unconditionally into the router: the reader owns its own no-side-car note."""
    settings = Settings()
    settings.sidecars.pyghidra_mcp_url = None
    assert isinstance(build_amiga_deep_reader(settings), AmigaDeepReader)


# --------------------------------------------------------------------------- run-graph routing


def test_extensionless_hunk_program_is_roled_binary_and_important(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """Without this the whole path is dead code: an extension-less HUNK program seeds as a DATA node
    and the deep-read phase, which routes by ROLE, never sends it to a decompiler."""
    (tmp_path / "BorderControl").write_bytes(_hunk_exe(b"\x4e\x75" * 8))
    (tmp_path / "frame.iff").write_bytes(b"FORM" + b"\x00" * 16)

    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)

    program = graph.get("BorderControl")
    assert program is not None
    assert program.role is NodeRole.BINARY and program.important
    picture = graph.get("frame.iff")
    assert picture is not None and picture.role is not NodeRole.BINARY
