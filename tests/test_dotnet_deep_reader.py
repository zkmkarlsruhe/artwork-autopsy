"""Tests for the ``DotNetDeepReader`` — the CLI/metadata parse + ilspycmd side-car.

The pure-Python half (PE COM+ header → CLR version + AssemblyRef names via the ``#~``/``#Strings``
metadata streams) is exercised against a SYNTHETIC, hand-built minimal managed PE, so it runs with no
docker/side-car. The ilspycmd side-car half DEGRADES to a flagged note when no container is
configured (the charter graceful-degradation contract). The C#-source parser is tested against a
captured shape.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.reason.dotnet import (
    DotNetDeepReader,
    _csharp_to_findings,
    _managed_pe_findings,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.exe"))


# ---------------------------------------------------------------------------
# Synthetic managed-PE builder
# ---------------------------------------------------------------------------

_SEC_RVA = 0x2000
_SEC_RAW = 0x400
_META_SEC_OFF = 0x100  # metadata root at section-relative 0x100


def _build_metadata(version: bytes, asm_names: list[str]) -> bytes:
    """A BSJB metadata root with ``#Strings`` + ``#~`` (Module + AssemblyRef) tables.

    ``asm_names`` become AssemblyRef Name entries, resolved against the #Strings heap.
    """
    # --- #Strings heap: index 0 = empty, then each name null-terminated. ---
    strings = bytearray(b"\x00")
    name_index: dict[str, int] = {}
    for n in asm_names:
        name_index[n] = len(strings)
        strings += n.encode("utf-8") + b"\x00"
    while len(strings) % 4:
        strings += b"\x00"

    # --- #~ tables stream: Module (0x00, 1 row) + AssemblyRef (0x23, N rows), 2-byte heaps. ---
    valid = (1 << 0x00) | (1 << 0x23)
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0)
    rows = struct.pack("<II", 1, len(asm_names))  # Module rows, AssemblyRef rows (ascending id)
    module_row = b"\x00" * 10  # Generation(H)+Name(S)+Mvid(G)+EncId(G)+EncBaseId(G), all 2-byte
    asm_rows = bytearray()
    for n in asm_names:
        # Major,Minor,Build,Rev (H*4), Flags(I), PublicKeyOrToken(BL=H), Name(S=H), Culture(S=H),
        # HashValue(BL=H).
        asm_rows += struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0, name_index[n], 0, 0)
    tables = header + rows + module_row + bytes(asm_rows)

    # --- metadata root header ---
    ver = version
    while len(ver) % 4:
        ver += b"\x00"
    root_hdr = bytearray()
    root_hdr += b"BSJB"
    root_hdr += struct.pack("<HH", 1, 1)  # Major/Minor
    root_hdr += struct.pack("<I", 0)  # Reserved
    root_hdr += struct.pack("<I", len(ver))
    root_hdr += ver
    root_hdr += struct.pack("<H", 0)  # Flags
    root_hdr += struct.pack("<H", 2)  # number of streams

    # stream-header sizes: #~ = 12 bytes, #Strings = 4+4+ pad("#Strings\0"=9→12) = 20 bytes.
    sh_sharp = 4 + 4 + 4  # name "#~\0\0"
    sh_strings = 4 + 4 + 12  # name "#Strings\0" padded to 12
    streams_start = len(root_hdr) + sh_sharp + sh_strings
    strings_off = streams_start
    tables_off = streams_start + len(strings)

    root_hdr += struct.pack("<II", tables_off, len(tables)) + b"#~\x00\x00"
    root_hdr += struct.pack("<II", strings_off, len(strings)) + b"#Strings\x00\x00\x00\x00"

    blob = bytes(root_hdr) + bytes(strings) + tables
    assert len(root_hdr) == streams_start
    return blob


def _build_managed_pe(
    path: Path, *, version: bytes, asm_names: list[str], subsystem: int = 2
) -> None:
    metadata = _build_metadata(version, asm_names)

    # CLI header (IMAGE_COR20_HEADER, 72 bytes).
    meta_rva = _SEC_RVA + _META_SEC_OFF
    cor = bytearray(72)
    struct.pack_into("<I", cor, 0, 72)  # cb
    struct.pack_into("<HH", cor, 4, 2, 5)  # Major/MinorRuntimeVersion
    struct.pack_into("<II", cor, 8, meta_rva, len(metadata))  # MetaData rva/size
    struct.pack_into("<I", cor, 16, 0x00000001)  # Flags = IL only
    struct.pack_into("<I", cor, 20, 0x06000001)  # EntryPointToken

    # Section raw contents: CLI header at 0, metadata at _META_SEC_OFF.
    sec = bytearray(0x400)
    sec[0 : len(cor)] = cor
    sec[_META_SEC_OFF : _META_SEC_OFF + len(metadata)] = metadata

    # Optional header (PE32), 224 bytes: magic, subsystem@68, NumberOfRvaAndSizes@92, dirs@96.
    size_opt = 224
    opt = bytearray(size_opt)
    struct.pack_into("<H", opt, 0, 0x10B)  # PE32 magic
    struct.pack_into("<H", opt, 68, subsystem)
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", opt, 96 + 14 * 8, _SEC_RVA, 72)  # data dir 14 → CLI header

    # COFF header.
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, size_opt, 0x2102)

    # Section header (40 bytes).
    sec_hdr = (
        b".text\x00\x00\x00" + struct.pack("<IIII", 0x200, _SEC_RVA, 0x400, _SEC_RAW) + b"\x00" * 16
    )

    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    pre = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec_hdr
    assert len(pre) <= _SEC_RAW, f"headers {len(pre)} overflow section raw start {_SEC_RAW}"
    blob = pre + b"\x00" * (_SEC_RAW - len(pre)) + bytes(sec)
    path.write_bytes(blob)


# ---------------------------------------------------------------------------
# Pure-Python facts
# ---------------------------------------------------------------------------


def test_managed_pe_reports_clr_version_and_era(tmp_path: Path) -> None:
    f = tmp_path / "work.exe"
    _build_managed_pe(f, version=b"v4.0.30319", asm_names=["mscorlib"])
    out = _managed_pe_findings(str(f))
    rt = next(x for x in out if x.kind == "runtime")
    assert rt.detail["module_id"] == "dotnet"
    assert rt.detail["clr_version"] == "v4.0.30319"
    assert ".NET Framework 4" in str(rt.detail["clr_era"])
    assert rt.detail["subsystem"] == "GUI"
    assert rt.detail["kind"] == "exe"
    assert rt.confidence.value == "high"


def test_assemblyref_names_and_framework_table(tmp_path: Path) -> None:
    f = tmp_path / "gui.exe"
    _build_managed_pe(
        f,
        version=b"v2.0.50727",
        asm_names=["mscorlib", "System.Windows.Forms", "System.Drawing"],
    )
    out = _managed_pe_findings(str(f))

    dep = next(x for x in out if x.kind == "dependency" and x.detail.get("via") == "assemblyref")
    needs = dep.detail["needs"]
    assert "System.Windows.Forms" in needs
    assert "System.Drawing" in needs
    assert "mscorlib" in needs

    # framework table → WinForms (GUI) + GDI+ (graphics) capability findings.
    fw = [x for x in out if x.detail.get("via") == "assemblyref-framework"]
    frameworks = {str(x.detail["framework"]) for x in fw}
    assert any("WinForms" in name or "Windows Forms" in name for name in frameworks)
    assert any("GDI+" in name for name in frameworks)


def test_v2_era_label(tmp_path: Path) -> None:
    f = tmp_path / "old.exe"
    _build_managed_pe(f, version=b"v2.0.50727", asm_names=["mscorlib"])
    rt = next(x for x in _managed_pe_findings(str(f)) if x.kind == "runtime")
    assert "2.0" in str(rt.detail["clr_era"]) or "3.5" in str(rt.detail["clr_era"])


def test_native_pe_is_not_claimed(tmp_path: Path) -> None:
    """A plain (non-managed) PE has an empty dir-14 → this reader yields nothing (Ghidra's job)."""
    f = tmp_path / "native.exe"
    # a bare MZ stub with no PE header at all — must not raise, must yield nothing
    f.write_bytes(b"MZ" + b"\x00" * 0x100)
    assert _managed_pe_findings(str(f)) == []


def test_non_pe_yields_nothing(tmp_path: Path) -> None:
    f = tmp_path / "not.exe"
    f.write_bytes(b"not a PE at all, just text")
    assert _managed_pe_findings(str(f)) == []


# ---------------------------------------------------------------------------
# Side-car degradation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_degrades_when_no_sidecar(tmp_path: Path) -> None:
    """No side-car → the CLI/metadata facts still run; ilspycmd degrades to a flagged note."""
    f = tmp_path / "work.exe"
    _build_managed_pe(f, version=b"v4.0.30319", asm_names=["mscorlib", "System.Windows.Forms"])
    reader = DotNetDeepReader(container=None)
    assert reader.available is False
    out = await reader.deep_read_binary(str(f), _kb())

    kinds = [x.kind for x in out]
    assert "runtime" in kinds  # the CLR-version fact survives
    assert "dependency" in kinds  # AssemblyRef fact survives

    flagged = [x for x in out if x.kind == "re-deep-read"]
    assert flagged and "ilspycmd" in str(flagged[0].detail.get("deep_reader"))
    assert flagged[0].detail.get("status") == "flagged"


# ---------------------------------------------------------------------------
# C#-source parser (side-car output)
# ---------------------------------------------------------------------------


def test_csharp_parser_extracts_urls() -> None:
    src = (
        "using System.Net;\n"
        "public class Main {\n"
        '  void Go() { new WebClient().DownloadString("http://www.example.com/api.php"); }\n'
        "}\n"
    )
    out = _csharp_to_findings("/x/work.exe", src)
    link = next(x for x in out if x.kind == "dead-link")
    assert link.detail["url"] == "http://www.example.com/api.php"
    assert link.detail["via"] == "ilspycmd"
    assert link.confidence.value == "high"


def test_csharp_parser_flags_network_api_without_literal_url() -> None:
    src = "void Load(string u) { var c = new HttpClient(); c.GetStringAsync(u); }\n"
    out = _csharp_to_findings("/x/work.exe", src)
    assert any(x.kind == "dead-link" for x in out)
    assert any(x.confidence.value == "medium" for x in out)


def test_csharp_parser_empty_source_yields_nothing() -> None:
    assert _csharp_to_findings("/x/work.exe", "") == []


# ---------------------------------------------------------------------------
# Side-car flow — the persisted C# source tree (analysis/dotnet/<artifact>/src/)
# ---------------------------------------------------------------------------

from autopsy.reason._analysis_root import analysis_root  # noqa: E402


@pytest.mark.asyncio
async def test_sidecar_persists_source_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full side-car flow with a stubbed ``docker exec``: ilspycmd 'writes' the C# tree onto the
    shared mount under analysis/dotnet/<artifact>/src/; the reader harvests it HOST-side, emits a
    decompile finding with the HOST outdir, and scans the persisted source for endpoints."""
    target = tmp_path / "work.exe"
    _build_managed_pe(target, version=b"v4.0.30319", asm_names=["mscorlib"])
    srcdir = analysis_root(str(target), "dotnet") / "src"
    seen_argv: list[list[str]] = []

    async def fake_exec(self, argv, *, check=True):
        seen_argv.append(list(argv))
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
            return ""
        if argv[0] == "ilspycmd":
            out = Path(argv[argv.index("-o") + 1])
            (out / "Program.cs").write_text(
                "class P { void M() { new System.Net.WebClient()"
                '.DownloadString("http://dead.example.net/api"); } }\n'
            )
            return ""
        raise AssertionError(f"unexpected argv: {argv}")

    monkeypatch.setattr(DotNetDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(DotNetDeepReader, "available", property(lambda self: True))
    reader = DotNetDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())

    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["outdir"] == str(srcdir)  # HOST path on the drive, never /tmp
    assert dec.detail["status"] == "ok" and dec.detail["cs_files"] == 1
    assert (srcdir / "Program.cs").is_file()  # the source SURVIVES for the analyst
    assert any(
        f.kind == "dead-link" and f.detail.get("url") == "http://dead.example.net/api" for f in out
    )
    # decompile ran as ARGV with the persisted outdir (never sh -c)
    assert ["ilspycmd", "-o", str(srcdir), str(target)] in seen_argv


@pytest.mark.asyncio
async def test_sidecar_rerun_clears_stale_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rerun must NOT inherit a prior run's .cs (false success) — the src dir is cleared."""
    target = tmp_path / "work.exe"
    _build_managed_pe(target, version=b"v4.0.30319", asm_names=["mscorlib"])
    srcdir = analysis_root(str(target), "dotnet") / "src"
    srcdir.mkdir(parents=True)
    (srcdir / "Stale.cs").write_text('class S { string u = "http://stale.example/x"; }\n')

    async def fake_exec(self, argv, *, check=True):
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return ""  # ilspycmd produces NOTHING this run

    monkeypatch.setattr(DotNetDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(DotNetDeepReader, "available", property(lambda self: True))
    reader = DotNetDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "empty" and dec.detail["cs_files"] == 0
    assert not (srcdir / "Stale.cs").exists()
    assert not any("stale.example" in str(f.detail.get("url", "")) for f in out)


@pytest.mark.asyncio
async def test_exec_runs_as_worker_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """The side-car exec passes the worker's uid:gid so the written tree is worker-owned."""
    import os

    users: list[str | None] = []

    async def fake_container_exec(container, argv, *, timeout, check=True, user=None):
        users.append(user)
        return ""

    monkeypatch.setattr("autopsy.reason.dotnet.container_exec", fake_container_exec)
    reader = DotNetDeepReader(container="c")
    await reader._exec(["true"], check=False)
    assert users == [f"{os.getuid()}:{os.getgid()}"]
