"""Fixture-based tests for the parse-only ``binary_parse`` tool.

Verifies it produces guest-layer dependency Findings from import tables WITHOUT executing anything
(DESIGN §2.2 / §4). PE tests skip gracefully if ``pefile`` is absent; ELF/Mach-O tests skip if
``LIEF`` is not importable (it is an optional dependency).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.binary_parse import binary_parse


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="job-bp", source=SourceInfo(key="local", filename="art.zip"))


def test_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    assert "binary_parse" in {s.name for s in REGISTRY.all()}
    spec = REGISTRY.get("binary_parse")
    assert 1 in spec.phases and 3 in spec.phases


def test_non_binary_returns_nothing(tmp_path: Path, kb: IntakeReport) -> None:
    txt = tmp_path / "notes.txt"
    txt.write_text("not a binary at all")
    assert binary_parse(str(txt), kb) == []


def test_missing_file_returns_nothing(tmp_path: Path, kb: IntakeReport) -> None:
    assert binary_parse(str(tmp_path / "ghost.dll"), kb) == []


def test_pe_imports_become_dependency_findings(tmp_path: Path, kb: IntakeReport) -> None:
    """A PE with an import table yields a guest-layer dependency Finding (DESIGN §6.1)."""
    pefile = pytest.importorskip("pefile")
    fixture = _pe_with_import()
    try:
        parsed = pefile.PE(data=fixture)
        parsed.parse_data_directories()
        dlls = {
            (e.dll or b"").decode() for e in getattr(parsed, "DIRECTORY_ENTRY_IMPORT", []) or []
        }
        parsed.close()
    except Exception:  # pragma: no cover - environment-dependent
        pytest.skip("could not construct a parseable PE-with-imports in this environment")
    if not dlls:
        pytest.skip("constructed PE had no parseable import table in this pefile version")

    bin_path = tmp_path / "helper.dll"
    bin_path.write_bytes(fixture)
    findings = binary_parse(str(bin_path), kb)

    deps = [f for f in findings if f.kind == "dependency"]
    assert deps, "expected a dependency finding from the PE import table"
    dep = deps[0]
    assert dep.layer is Layer.GUEST
    assert dep.detail["from"] == "helper.dll"
    assert dep.detail["needs"]  # the imported DLL name(s)
    assert dep.source_tool == "pefile"

    # A toolchain hint is always emitted for a parseable PE.
    assert any(f.kind == "toolchain" for f in findings)


def test_pe_toolchain_hint(tmp_path: Path, kb: IntakeReport) -> None:
    pefile = pytest.importorskip("pefile")
    fixture = _minimal_pe()
    try:
        pefile.PE(data=fixture).close()
    except Exception:  # pragma: no cover
        pytest.skip("minimal PE not parseable in this environment")
    bin_path = tmp_path / "PLAY.exe"
    bin_path.write_bytes(fixture)
    findings = binary_parse(str(bin_path), kb)
    tc = [f for f in findings if f.kind == "toolchain"]
    assert len(tc) == 1
    assert tc[0].layer is Layer.GUEST
    assert tc[0].detail["format"] == "pe"
    assert "subsystem" in tc[0].detail


def test_elf_via_lief_if_available(tmp_path: Path, kb: IntakeReport) -> None:
    """ELF parsing goes through LIEF; skip cleanly when LIEF is not installed."""
    lief = pytest.importorskip("lief")
    # A bare ELF header has no DT_NEEDED, so we just assert no crash + graceful empty/parse.
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2
    hdr[5] = 1
    struct.pack_into("<H", hdr, 16, 2)  # ET_EXEC
    elf = tmp_path / "bare.elf"
    elf.write_bytes(bytes(hdr))
    # Should not raise; may return [] for a header with no libraries/symbols.
    result = binary_parse(str(elf), kb)
    assert isinstance(result, list)
    assert lief is not None


def _minimal_pe() -> bytes:
    """A tiny structurally-valid PE32 (no imports) — shared with the entry_point fixture shape."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    sig = b"PE\x00\x00"
    size_opt = 0xE0
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, size_opt, 0x102)
    opt = bytearray(size_opt)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 2)  # Subsystem
    struct.pack_into("<I", opt, 92, 16)
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<I", section, 8, 0x1000)
    struct.pack_into("<I", section, 12, 0x1000)
    struct.pack_into("<I", section, 16, 0x200)
    struct.pack_into("<I", section, 20, 0x200)
    return bytes(dos) + sig + file_header + bytes(opt) + bytes(section)


def _pe_with_import() -> bytes:
    """Build a PE32 carrying a single-DLL import directory (KERNEL32.DLL).

    Layout in one 0x200 raw section mapped at RVA 0x1000:
      - Import Directory Table (one real entry + a null terminator)
      - one Import Lookup/Address Table (one ordinal-by-name thunk + null)
      - the DLL name string + a hint/name entry.
    RVAs == file offsets here (PointerToRawData == VirtualAddress == 0x200/0x1000).
    """
    file_align = 0x200
    sec_rva = 0x1000
    sec_off = 0x200

    # Offsets within the section payload (relative to sec_off / sec_rva).
    idt_off = 0x00  # import directory table
    ilt_off = 0x28  # import lookup table
    name_off = 0x40  # "KERNEL32.DLL\0"
    hint_off = 0x50  # hint/name for the imported function

    payload = bytearray(file_align)

    def rva(local: int) -> int:
        return sec_rva + local

    # Import Directory Entry (20 bytes): OriginalFirstThunk, TimeDateStamp,
    # ForwarderChain, Name (RVA), FirstThunk.
    struct.pack_into("<IIIII", payload, idt_off, rva(ilt_off), 0, 0, rva(name_off), rva(ilt_off))
    # Null terminator directory entry follows (already zeroed).

    # Import Lookup / Address Table: one thunk pointing at the hint/name, then null.
    struct.pack_into("<I", payload, ilt_off, rva(hint_off))
    struct.pack_into("<I", payload, ilt_off + 4, 0)

    # DLL name.
    dll = b"KERNEL32.DLL\x00"
    payload[name_off : name_off + len(dll)] = dll

    # Hint/Name entry: 2-byte hint + function name.
    func = b"\x00\x00" + b"GetProcAddress\x00"
    payload[hint_off : hint_off + len(func)] = func

    # DOS + PE headers.
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    sig = b"PE\x00\x00"
    size_opt = 0xE0
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, size_opt, 0x102)

    opt = bytearray(size_opt)
    struct.pack_into("<H", opt, 0, 0x10B)  # PE32
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, file_align)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 2)  # Subsystem
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes
    # DataDirectory[1] = Import Table (RVA, size). Entry index 1 → offset 96 + 1*8.
    struct.pack_into("<II", opt, 96 + 8, rva(idt_off), 40)

    section = bytearray(40)
    section[0:6] = b".idata"
    struct.pack_into("<I", section, 8, file_align)  # VirtualSize
    struct.pack_into("<I", section, 12, sec_rva)  # VirtualAddress
    struct.pack_into("<I", section, 16, file_align)  # SizeOfRawData
    struct.pack_into("<I", section, 20, sec_off)  # PointerToRawData
    struct.pack_into("<I", section, 36, 0xC0000040)  # Characteristics: init data r/w

    headers = bytes(dos) + sig + file_header + bytes(opt) + bytes(section)
    blob = bytearray(sec_off + file_align)
    blob[0 : len(headers)] = headers
    blob[sec_off : sec_off + file_align] = payload
    return bytes(blob)
