"""Windows-PE coverage — the GENERAL story for a Windows executable arriving in a bundle.

A Unity Windows build fell through to ``_fallback`` in a live run; Unity is only one
instance. This suite pins the general behaviour of the MZ/PE ladder end to end — detection
(``runtime/models.py`` ``pe_class`` / ``_mz_layer``), dispatch (``runtime/dispatch.py``), and
deep-read routing (``readers/routing.py``) — for EVERY Windows-PE flavour a born-digital artwork
ships: native win32, managed .NET, real-mode DOS, 16-bit NE, and a marker-bearing projector /
game-engine PE.

All binaries are SYNTHETIC (a valid-enough header, parse-never-execute) — no real artwork bytes.

Two ``xfail(strict=True)`` cases encode confirmed gaps found in the Windows-PE audit; when the
matching fix lands they flip to green (strict → a passing xfail is itself a failure, so a silent
fix can't leave a stale marker):
  * a 16-bit NE ``.exe`` matches no module and falls to ``_fallback`` (``_mz_layer`` maps
    pe/pe.net/dos but never ``ne``);
  * a recognized native PE with the Ghidra side-car DOWN gets a bare "needs side-car" note and is
    routed AWAY from the generic ``content_scan`` an unknown blob would get.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.routing import build_routing_deep_reader
from autopsy.runtime.dispatch import dispatch


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _members(root: Path) -> list[tuple[str, str]]:
    return [
        (p.relative_to(root).as_posix(), str(p)) for p in sorted(root.rglob("*")) if p.is_file()
    ]


# ---------------------------------------------------------------------------
# Synthetic PE/MZ builders — minimal-but-valid-enough headers.
# ---------------------------------------------------------------------------


def _pe(*, dotnet: bool = False, markers: bytes = b"", pad: int = 1024) -> bytes:
    """MZ + e_lfanew → ``PE\\0\\0`` + Optional Header; optional CLR data-dir 14 (.NET) and trailing
    ASCII ``markers`` (embedded DLL/product strings the layer-4 marker scan reads)."""
    buf = bytearray(b"\x00" * pad)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    buf[0x3C:0x40] = struct.pack("<I", e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    oh = e_lfanew + 4 + 20  # after the 20-byte COFF header
    buf[oh : oh + 2] = struct.pack("<H", 0x10B)  # PE32
    if dotnet:
        clr_off = oh + 96 + 14 * 8  # data-directory 14 (COM_DESCRIPTOR)
        buf[clr_off : clr_off + 8] = struct.pack("<II", 0x2000, 0x48)  # rva, size
        buf += b"mscoree.dll\x00"
    return bytes(buf) + markers


def _ne() -> bytes:
    """A 16-bit NE ('New Executable', Win 3.x) — MZ stub with e_lfanew → ``NE``."""
    buf = bytearray(b"\x00" * 512)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    buf[0x3C:0x40] = struct.pack("<I", e_lfanew)
    buf[e_lfanew : e_lfanew + 2] = b"NE"
    return bytes(buf)


def _dos() -> bytes:
    """An MZ with no valid PE/NE/LE at e_lfanew → real-mode DOS."""
    buf = bytearray(b"\x00" * 512)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = struct.pack("<I", 0x100)  # points into zeros
    return bytes(buf)


def _dispatch_ids(root: Path, kb: IntakeReport) -> list[str]:
    return dispatch(_members(root), kb).module_ids


# ---------------------------------------------------------------------------
# Detection ladder — one Windows-PE flavour per test, end to end through dispatch.
# ---------------------------------------------------------------------------


def test_native_win32_pe(kb: IntakeReport, tmp_path: Path) -> None:
    (tmp_path / "app.exe").write_bytes(_pe())
    assert _dispatch_ids(tmp_path, kb) == ["native_pe"]


def test_managed_dotnet_pe(kb: IntakeReport, tmp_path: Path) -> None:
    (tmp_path / "app.exe").write_bytes(_pe(dotnet=True))
    assert _dispatch_ids(tmp_path, kb) == ["dotnet"]


def test_dos_mz(kb: IntakeReport, tmp_path: Path) -> None:
    (tmp_path / "game.exe").write_bytes(_dos())
    assert _dispatch_ids(tmp_path, kb) == ["dos"]


def test_dll_is_a_pe_too(kb: IntakeReport, tmp_path: Path) -> None:
    """A bundled ``.dll`` is a PE and must be characterised, not ignored."""
    (tmp_path / "engine.dll").write_bytes(_pe())
    assert "native_pe" in _dispatch_ids(tmp_path, kb)


def test_unity_player_pe_routes_to_unity(kb: IntakeReport, tmp_path: Path) -> None:
    """A Unity Windows player is a native PE distinguished ONLY by its embedded marker string —
    without the marker it is just ``native_pe`` (the whole point of the Unity audit)."""
    (tmp_path / "Game.exe").write_bytes(_pe(markers=b"UnityPlayer.dll\x00"))
    assert "unity" in _dispatch_ids(tmp_path, kb)


def test_projector_pe_routes_to_director(kb: IntakeReport, tmp_path: Path) -> None:
    (tmp_path / "Show.exe").write_bytes(_pe(markers=b"IML32.DLL\x00Director Player\x00"))
    assert "director" in _dispatch_ids(tmp_path, kb)


def test_runtime_words_in_a_library_are_no_projector(kb: IntakeReport, tmp_path: Path) -> None:
    """'Lingo' / 'XtraInfo' / 'STAK' / 'WILD' sit in the string tables of .NET/Unity libraries: a
    managed assembly never dispatches Director or Classic Mac, a native PE needs the Director movie
    container beside the words, and a Unity build is "Unity", not the old browser plug-in."""
    from autopsy.domain.graph.projection import canon_runtime

    words = b"Lingo\x00lingo\x00XtraInfo\x00STAK\x00WILD\x00HyperCard\x00"
    (tmp_path / "Engine.Managed.dll").write_bytes(_pe(dotnet=True, markers=words))
    (tmp_path / "engine.dll").write_bytes(_pe(markers=words))
    ids = _dispatch_ids(tmp_path, kb)
    assert "director" not in ids and "classic_mac" not in ids
    (tmp_path / "Show.exe").write_bytes(_pe(markers=b"Lingo\x00XtraInfo\x00XFIR\x00"))
    assert "director" in _dispatch_ids(tmp_path, kb)
    assert canon_runtime("Unity engine build (Windows / Mac / Linux player + WebGL)") == "Unity"
    assert canon_runtime("Unity Web Player") == "Unity Web Player"


def test_unmarked_engine_pe_is_still_native_pe(kb: IntakeReport, tmp_path: Path) -> None:
    """A game/engine PE with NO recognised marker must still get the generic native_pe runtime —
    an unrecognised Windows exe is never left with zero runtime characterisation."""
    (tmp_path / "Player.exe").write_bytes(_pe(markers=b"some-unknown-engine\x00"))
    assert _dispatch_ids(tmp_path, kb) == ["native_pe"]


def test_requires_mz_magic(kb: IntakeReport, tmp_path: Path) -> None:
    """Only offset-0 ``MZ`` triggers the ladder — an iNES ROM starting ``NE`` must not false-fire."""
    (tmp_path / "rom.nes").write_bytes(b"NES\x1a" + b"\x00" * 512)
    assert "native_pe" not in _dispatch_ids(tmp_path, kb)
    assert "dos" not in _dispatch_ids(tmp_path, kb)


def test_multi_pe_bundle_composes(kb: IntakeReport, tmp_path: Path) -> None:
    """A real Windows artwork ships several PEs — native launcher + managed helper + DLL. All are
    detected (multi-runtime is normal; detection never short-circuits on the first match)."""
    (tmp_path / "launch.exe").write_bytes(_pe())
    (tmp_path / "tools" / "helper.exe").parent.mkdir()
    (tmp_path / "tools" / "helper.exe").write_bytes(_pe(dotnet=True))
    ids = _dispatch_ids(tmp_path, kb)
    assert {"native_pe", "dotnet"} <= set(ids)


# ---------------------------------------------------------------------------
# Deep-read routing — a detected native PE reaches the Ghidra native reader.
# ---------------------------------------------------------------------------


def _native_runtime(target: str) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary="required runtime: native_pe",
        confidence="high",
        source_tool="test",
        evidence="synthetic native_pe runtime finding",
        target_path=target,
        detail={"module_id": "native_pe"},
    )


async def test_native_pe_routes_to_ghidra(tmp_path: Path) -> None:
    """A native_pe node routes to the injected (null) Ghidra reader → its flagged side-car note,
    proving the PE reached the native deep-reader (matches test_routing_deep_reader's contract)."""
    exe = tmp_path / "app.exe"
    exe.write_bytes(_pe())
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(_native_runtime(str(exe)))
    reader = build_routing_deep_reader(NullDeepReader())
    out = await reader.deep_read_binary(str(exe), kb)
    assert out and out[0].kind == "re-deep-read"
    assert "side-car" in out[0].summary.lower()


# ---------------------------------------------------------------------------
# Formerly-broken cases, now fixed (were the two audited Windows-PE gaps).
# ---------------------------------------------------------------------------


def test_ne_16bit_is_characterised(kb: IntakeReport, tmp_path: Path) -> None:
    """A 16-bit NE (Win 3.x) exe is a native Windows binary — it must get native_pe, not fall to
    _fallback. (_mz_layer maps pe_class 'ne' → native_pe; Ghidra can load NE, DOSBox can't.)"""
    (tmp_path / "win16.exe").write_bytes(_ne())
    ids = _dispatch_ids(tmp_path, kb)
    assert ids == ["native_pe"], f"16-bit NE exe left uncharacterised: {ids}"


async def test_native_pe_without_sidecar_still_gets_content_scan(tmp_path: Path) -> None:
    """With no native side-car, a recognised PE still gets a baseline strings/URL scan — at least as
    much as an untagged blob does (test_unknown_blob_gets_content_scan), never less. The routing
    native path runs content_scan additively when the side-car is down."""
    exe = tmp_path / "app.exe"
    exe.write_bytes(_pe(markers=b"http://dead.example.org/telemetry\x00"))
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(_native_runtime(str(exe)))
    # NullDeepReader stands in for "native side-car unavailable".
    reader = build_routing_deep_reader(NullDeepReader())
    out = await reader.deep_read_binary(str(exe), kb)
    assert any(
        x.kind == "dead-link" and "dead.example.org" in str(x.detail.get("url", "")) for x in out
    ), "no content-scan fallback: the embedded URL was never surfaced"
