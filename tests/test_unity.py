"""Tests for the ``UnityDeepReader`` — the pure-Python Unity data-layout pass + AssetRipper side-car.

The always-on pass runs against a synthetic Unity BUNDLE built on disk: a player ``game.exe`` beside
a ``game_Data/`` dir carrying a hand-built ``globalgamemanagers`` SerializedFile (with an embedded
Unity version string) and either the Mono managed assemblies or the IL2CPP metadata pair. No real
game is used. The AssetRipper side-car half DEGRADES to a flagged note when no container is
configured (graceful-degradation contract); the version/bundle parsers are tested on captured shapes.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.reason.ghidra import NullDeepReader
from autopsy.reason.routing import build_routing_deep_reader
from autopsy.reason.unity import (
    UnityDeepReader,
    _era_for_version,
    build_unity_deep_reader,
    parse_bundle,
    parse_serializedfile,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="game.zip"))


# ---------------------------------------------------------------------------
# Fixtures — synthetic Unity bundle shapes
# ---------------------------------------------------------------------------


def _serializedfile(version: str = "2019.4.1f1", fmt: int = 17) -> bytes:
    """A minimal Unity SerializedFile header (globalgamemanagers shape): BE header + version @20."""
    header = struct.pack(">IIII", 200, 4096, fmt, 256)  # metadata_size, file_size, format, data_off
    header += b"\x00" * 4  # endianness byte + 3 reserved (format >= 9)
    header += version.encode("ascii") + b"\x00"
    return header + b"\x00" * 64  # trailing padding to look like a real (bounded) header read


def _unityfs_bundle(generation: str = "5.x.x", revision: str = "2020.3.12f1") -> bytes:
    """A UnityFS asset-bundle header: signature + int32 BE format + generation + revision strings."""
    return (
        b"UnityFS\x00"
        + struct.pack(">I", 6)
        + generation.encode("ascii")
        + b"\x00"
        + revision.encode("ascii")
        + b"\x00"
        + b"\x00" * 32
    )


def _mono_build(root: Path, version: str = "2019.4.1f1") -> Path:
    """A Windows Mono Unity build: game.exe + UnityPlayer.dll + game_Data/{globalgamemanagers,Managed}."""
    (root / "game.exe").write_bytes(b"MZ\x90\x00 fake unity launcher, links UnityPlayer.dll")
    (root / "UnityPlayer.dll").write_bytes(b"MZ\x90\x00 UnityPlayer")
    data = root / "game_Data"
    (data / "Managed").mkdir(parents=True)
    (data / "globalgamemanagers").write_bytes(_serializedfile(version))
    (data / "Managed" / "Assembly-CSharp.dll").write_bytes(b"MZ managed game code")
    (data / "Managed" / "UnityEngine.dll").write_bytes(b"MZ engine")
    return root / "game.exe"


def _il2cpp_build(root: Path, version: str = "2021.3.4f1") -> Path:
    """A Windows IL2CPP Unity build: game.exe + GameAssembly.dll + game_Data/il2cpp_data/Metadata."""
    (root / "game.exe").write_bytes(b"MZ\x90\x00 fake unity launcher UnityPlayer.dll")
    (root / "UnityPlayer.dll").write_bytes(b"MZ\x90\x00 UnityPlayer")
    (root / "GameAssembly.dll").write_bytes(b"MZ AOT native game code")
    data = root / "game_Data"
    meta = data / "il2cpp_data" / "Metadata"
    meta.mkdir(parents=True)
    (data / "globalgamemanagers").write_bytes(_serializedfile(version))
    (meta / "global-metadata.dat").write_bytes(b"\xaf\x1b\xb1\xfa il2cpp metadata")
    return root / "game.exe"


def _webgl_build(root: Path) -> Path:
    """A Unity WebGL build: index.html + Build/{*.wasm,*.data,*.loader.js}."""
    (root / "index.html").write_text("<html><body>unity webgl</body></html>")
    build = root / "Build"
    build.mkdir()
    (build / "game.wasm").write_bytes(b"\x00asm fake wasm")
    (build / "game.data").write_bytes(b"unity webgl data blob")
    (build / "game.loader.js").write_text("// UnityLoader")
    return build / "game.wasm"


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------


def test_parse_serializedfile_reads_format_and_version() -> None:
    fmt, ver = parse_serializedfile(_serializedfile("2019.4.1f1", fmt=17))
    assert fmt == 17
    assert ver == "2019.4.1f1"


def test_parse_serializedfile_format22_string_at_48() -> None:
    # format >= 22 moves the version string to offset 48 (64-bit size fields between).
    header = struct.pack(">IIII", 0, 0, 22, 0) + b"\x00" * 32 + b"6000.0.23f1\x00" + b"\x00" * 16
    fmt, ver = parse_serializedfile(header)
    assert fmt == 22
    assert ver == "6000.0.23f1"


def test_parse_serializedfile_regex_fallback_when_offset_misses() -> None:
    # A weird header where the string isn't at the expected offset → bounded scan still finds it.
    header = struct.pack(">IIII", 10, 20, 15, 30) + b"\x01\x00\x00\x00garbage 5.6.3p4\x00pad"
    fmt, ver = parse_serializedfile(header)
    assert fmt == 15
    assert ver == "5.6.3p4"


def test_parse_serializedfile_rejects_non_header() -> None:
    assert parse_serializedfile(b"MZ\x90\x00 not a serializedfile at all") == (None, None)


def test_parse_bundle_unityfs_prefers_exact_revision() -> None:
    fmt, ver = parse_bundle(_unityfs_bundle("5.x.x", "2020.3.12f1"))
    assert fmt == 6
    assert ver == "2020.3.12f1"


def test_parse_bundle_non_bundle_is_none() -> None:
    assert parse_bundle(b"not a unity bundle") == (None, None)


def test_era_mapping() -> None:
    assert "2019" in _era_for_version("2019.4.1f1")
    assert "Unity 6" in _era_for_version("6000.0.23f1")
    assert "5.x" in _era_for_version("5.6.3p1")


# ---------------------------------------------------------------------------
# Always-on layout facts (no side-car)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mono_build_facts_and_dotnet_pointer(tmp_path: Path) -> None:
    exe = _mono_build(tmp_path, "2019.4.1f1")
    reader = UnityDeepReader(container=None)
    assert reader.available is False
    out = await reader.deep_read_binary(str(exe), _kb())

    rt = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "unity")
    assert rt.detail["unity_version"] == "2019.4.1f1"
    assert rt.detail["scripting_backend"] == "mono"
    assert rt.detail["platform"] == "windows"
    assert rt.confidence.value == "high"
    assert "2019" in str(rt.detail["era"])

    # the backend dependency fact
    dep = next(f for f in out if f.kind == "dependency")
    assert dep.detail["scripting_backend"] == "mono"

    # Assembly-CSharp.dll surfaced as a dotnet runtime finding → flows to the .NET reader
    dn = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "dotnet")
    assert dn.target_path is not None and dn.target_path.endswith("Assembly-CSharp.dll")
    assert dn.layer is Layer.GUEST

    # AssetRipper side-car deferred (no container)
    flagged = [f for f in out if f.kind == "re-deep-read"]
    assert flagged and "AssetRipper" in str(flagged[0].detail.get("deep_reader"))
    assert flagged[0].detail["status"] == "flagged"


@pytest.mark.asyncio
async def test_il2cpp_build_backend_detected(tmp_path: Path) -> None:
    exe = _il2cpp_build(tmp_path, "2021.3.4f1")
    out = await UnityDeepReader(container=None).deep_read_binary(str(exe), _kb())
    rt = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "unity")
    assert rt.detail["scripting_backend"] == "il2cpp"
    assert rt.detail["unity_version"] == "2021.3.4f1"
    # IL2CPP has NO managed Assembly-CSharp.dll → no dotnet pointer
    assert not any(f.detail.get("module_id") == "dotnet" for f in out if f.kind == "runtime")
    dep = next(f for f in out if f.kind == "dependency")
    assert "global-metadata.dat" in " ".join(str(x) for x in dep.detail["needs"])


@pytest.mark.asyncio
async def test_reads_version_when_target_is_data_file(tmp_path: Path) -> None:
    """Routing may hand us globalgamemanagers directly (inside *_Data) — parse it in place."""
    _mono_build(tmp_path, "2018.2.0f2")
    ggm = tmp_path / "game_Data" / "globalgamemanagers"
    out = await UnityDeepReader(container=None).deep_read_binary(str(ggm), _kb())
    rt = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "unity")
    assert rt.detail["unity_version"] == "2018.2.0f2"
    assert rt.detail["scripting_backend"] == "mono"


@pytest.mark.asyncio
async def test_webgl_platform_detected(tmp_path: Path) -> None:
    wasm = _webgl_build(tmp_path)
    out = await UnityDeepReader(container=None).deep_read_binary(str(wasm), _kb())
    rt = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "unity")
    assert rt.detail["platform"] == "webgl"


@pytest.mark.asyncio
async def test_bundle_target_parses_version(tmp_path: Path) -> None:
    """A standalone UnityFS asset bundle (no *_Data around it) still yields its engine version."""
    bundle = tmp_path / "scene.unity3d"
    bundle.write_bytes(_unityfs_bundle("2019.x", "2019.4.9f1"))
    out = await UnityDeepReader(container=None).deep_read_binary(str(bundle), _kb())
    rt = next(f for f in out if f.kind == "runtime" and f.detail.get("module_id") == "unity")
    assert rt.detail["unity_version"] == "2019.4.9f1"


@pytest.mark.asyncio
async def test_never_crashes_on_non_unity_target(tmp_path: Path) -> None:
    """A member with no Unity layout anywhere → a flagged note, never a crash."""
    junk = tmp_path / "mystery.bin"
    junk.write_bytes(b"\x00\x01\x02 not unity")
    out = await UnityDeepReader(container=None).deep_read_binary(str(junk), _kb())
    assert out and all(isinstance(f, Finding) for f in out)
    assert any(f.kind == "re-deep-read" for f in out)


# ---------------------------------------------------------------------------
# Routing integration
# ---------------------------------------------------------------------------


def _runtime_finding(target: str, module_id: str) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=f"required runtime: {module_id}",
        detail={"runtime": module_id, "module_id": module_id, "status": "open"},
        evidence="test",
        source_tool="test",
        target_path=target,
    )


@pytest.mark.asyncio
async def test_routing_sends_unity_tagged_member_to_unity_reader(tmp_path: Path) -> None:
    exe = _mono_build(tmp_path, "2020.3.1f1")
    reader = build_routing_deep_reader(
        NullDeepReader(),
        subreaders={"unity": build_unity_deep_reader(None)},
    )
    kb = _kb()
    kb.findings.append(_runtime_finding(str(exe), "unity"))
    out = await reader.deep_read_binary(str(exe), kb)
    assert any(f.kind == "runtime" and f.detail.get("scripting_backend") == "mono" for f in out)
    assert any("unity-deep-read" in f.source_tool for f in out)


@pytest.mark.asyncio
async def test_routing_reroutes_unity_launcher_exe_from_native(tmp_path: Path) -> None:
    """A Unity Windows launcher detects as native_pe, but a bundle-wide unity finding reroutes the
    .exe to the Unity reader (the projector-style fallback) instead of Ghidra."""
    exe = _mono_build(tmp_path, "2019.4.1f1")
    reader = build_routing_deep_reader(
        NullDeepReader(),
        subreaders={"unity": build_unity_deep_reader(None)},
    )
    kb = _kb()
    kb.findings.append(_runtime_finding(str(exe), "native_pe"))  # the launcher's own detection
    kb.findings.append(_runtime_finding(str(tmp_path / "UnityPlayer.dll"), "unity"))  # bundle-wide
    out = await reader.deep_read_binary(str(exe), kb)
    # Went to the Unity reader (which produced the data-layout facts), NOT the null Ghidra reader.
    assert any("unity-deep-read" in f.source_tool for f in out)
    assert any(f.detail.get("module_id") == "unity" for f in out if f.kind == "runtime")


# ---------------------------------------------------------------------------
# Side-car flow — the persisted AssetRipper export (analysis/unity/<artifact>/export/)
# ---------------------------------------------------------------------------

from autopsy.reason._analysis_root import analysis_root  # noqa: E402


@pytest.mark.asyncio
async def test_sidecar_export_persists_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full side-car flow with a stubbed ``docker exec``: AssetRipper 'exports' onto the shared
    mount under analysis/unity/<artifact>/export/ (NOT /tmp); the reader harvests it HOST-side,
    emits a decompile finding with the HOST outdir, and scans the persisted export."""
    target = _mono_build(tmp_path)
    outdir = analysis_root(str(target), "unity") / "export"
    seen_argv: list[list[str]] = []

    async def fake_exec(self, argv, *, check=True):
        seen_argv.append(list(argv))
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
            return ""
        if argv[0] == "AssetRipper":
            out = Path(argv[argv.index("-o") + 1])
            (out / "Scripts").mkdir(parents=True, exist_ok=True)
            (out / "Scripts" / "Game.cs").write_text(
                'string url = "http://scores.example.net/api";\n'
            )
            return ""
        raise AssertionError(f"unexpected argv: {argv}")

    monkeypatch.setattr(UnityDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(UnityDeepReader, "available", property(lambda self: True))
    reader = UnityDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())

    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["outdir"] == str(outdir)  # HOST path on the drive
    assert "assetripper-" not in dec.detail["outdir"]  # the old container-/tmp naming is gone
    assert dec.detail["status"] == "ok" and dec.detail["exported_files"] == 1
    assert (outdir / "Scripts" / "Game.cs").is_file()  # SURVIVES for the analyst
    assert any(
        f.kind == "dead-link" and f.detail.get("url") == "http://scores.example.net/api"
        for f in out
    )
    # export ran as ARGV over the bundle root, into the persisted outdir (never sh -c)
    assert ["AssetRipper", str(tmp_path), "-o", str(outdir)] in seen_argv


@pytest.mark.asyncio
async def test_sidecar_rerun_clears_stale_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rerun must NOT inherit a prior run's export (false success) — the dir is cleared."""
    target = _mono_build(tmp_path)
    outdir = analysis_root(str(target), "unity") / "export"
    outdir.mkdir(parents=True)
    (outdir / "Stale.cs").write_text('string u = "http://stale.example/x";\n')

    async def fake_exec(self, argv, *, check=True):
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return ""  # AssetRipper produces NOTHING this run

    monkeypatch.setattr(UnityDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(UnityDeepReader, "available", property(lambda self: True))
    reader = UnityDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "empty" and dec.detail["exported_files"] == 0
    assert not (outdir / "Stale.cs").exists()


@pytest.mark.asyncio
async def test_exec_runs_as_worker_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """The side-car exec passes the worker's uid:gid so the export tree is worker-owned."""
    import os

    users: list[str | None] = []

    async def fake_container_exec(container, argv, *, timeout, check=True, user=None):
        users.append(user)
        return ""

    monkeypatch.setattr("autopsy.reason.unity.container_exec", fake_container_exec)
    reader = UnityDeepReader(container="c")
    await reader._exec(["true"], check=False)
    assert users == [f"{os.getuid()}:{os.getgid()}"]
