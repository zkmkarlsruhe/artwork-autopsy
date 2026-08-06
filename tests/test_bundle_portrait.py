"""build_bundle_portrait — the deterministic projection of static-1 findings into the LLM-facing
bundle portrait (docs/design/entry-point-and-commodity-scoping.md). Pure over (findings + members)."""

from __future__ import annotations

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.scoping import build_bundle_portrait


def _toolchain(
    name: str, *, dotnet=False, dll=False, subsystem=2, size=1024, version=None
) -> Finding:
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: PE",
        evidence="test",
        source_tool="lief",
        confidence=Confidence.HIGH,
        target_path=name,
        detail={
            "from": name,
            "format": "pe",
            "subsystem": subsystem,
            "is_dotnet": dotnet,
            "is_dll": dll,
            "size": size,
            "version": version or {},
        },
    )


def _dependency(name: str, needs: list[str]) -> Finding:
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: imports",
        evidence="test",
        source_tool="lief",
        confidence=Confidence.HIGH,
        target_path=name,
        detail={"from": name, "needs": needs, "format": "pe"},
    )


def _kb(findings: list[Finding]) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="roaming.zip"))
    kb.findings.extend(findings)
    return kb


# A Unity-shaped bundle: launcher exe + _Data with the authored assembly + stock engine DLLs.
_MEMBERS = [
    "Build/Game.exe",
    "Build/UnityPlayer.dll",
    "Build/UnityCrashHandler64.exe",
    "Build/Game_Data/Managed/Assembly-CSharp.dll",
    "Build/Game_Data/Managed/UnityEngine.CoreModule.dll",
    "Build/Game_Data/Managed/System.Xml.dll",
    "Build/Game_Data/resources.assets",
    "Build/MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll",
]
_FINDINGS = [
    _toolchain("Game.exe", subsystem=2, size=666 * 1024),
    _dependency("Game.exe", ["UnityPlayer.dll", "kernel32.dll"]),
    _toolchain(
        "UnityPlayer.dll",
        dll=True,
        subsystem=3,
        size=30 * 1024 * 1024,
        version={"CompanyName": "Unity Technologies", "FileDescription": "Unity playback engine"},
    ),
    _toolchain("UnityCrashHandler64.exe", subsystem=2, size=1088 * 1024),
    _toolchain(
        "Assembly-CSharp.dll",
        dotnet=True,
        dll=True,
        subsystem=3,
        size=146 * 1024,
        version={"OriginalFilename": "Assembly-CSharp.dll"},
    ),
    _toolchain("UnityEngine.CoreModule.dll", dotnet=True, dll=True, subsystem=3),
    _toolchain(
        "System.Xml.dll",
        dotnet=True,
        dll=True,
        subsystem=3,
        version={"CompanyName": "Mono development team"},
    ),
]


def test_launcher_has_data_sibling_and_runtime_import() -> None:
    p = build_bundle_portrait(_kb(_FINDINGS), _MEMBERS)
    game = next(e for e in p.executables if e.path == "Build/Game.exe")
    assert game.has_data_sibling is True  # Build/Game_Data/ exists in the member list
    assert game.imports_runtime == ["Unity"]  # UnityPlayer.dll import mapped
    assert game.subsystem == "gui" and game.kind == "exe" and game.arch == "native"


def test_authored_vs_commodity_version_signal() -> None:
    p = build_bundle_portrait(_kb(_FINDINGS), _MEMBERS)
    by = {e.path.rsplit("/", 1)[-1]: e for e in p.executables}
    # commodity self-labels its vendor; the authored assembly does not.
    assert by["UnityPlayer.dll"].version.get("CompanyName") == "Unity Technologies"
    assert by["System.Xml.dll"].version.get("CompanyName") == "Mono development team"
    assert "CompanyName" not in by["Assembly-CSharp.dll"].version
    assert by["Assembly-CSharp.dll"].arch == ".NET"


def test_prioritisation_surfaces_exes_and_authored_first() -> None:
    # Even with stock DLLs present, the .exe + authored-marker DLLs sort ahead of stock lib DLLs.
    p = build_bundle_portrait(_kb(_FINDINGS), _MEMBERS, max_exes=4)
    names = [e.path.rsplit("/", 1)[-1] for e in p.executables]
    assert "Game.exe" in names and "UnityCrashHandler64.exe" in names
    assert "Assembly-CSharp.dll" in names  # authored marker beat the stock UnityEngine/System DLLs


def test_tree_histogram_and_root() -> None:
    p = build_bundle_portrait(_kb(_FINDINGS), _MEMBERS)
    assert p.root == "Build"
    assert p.total_files == len(_MEMBERS)
    managed = next(t for t in p.tree if t.startswith("Build/Game_Data/Managed/"))
    assert ".dll:3" in managed  # 3 DLLs in Managed/


def test_no_findings_degrades_gracefully() -> None:
    # members but no binary_parse findings (LIEF absent) -> exes listed, metadata empty, no crash.
    p = build_bundle_portrait(_kb([]), _MEMBERS)
    assert any(e.path == "Build/Game.exe" for e in p.executables)
    game = next(e for e in p.executables if e.path == "Build/Game.exe")
    assert game.version == {} and game.has_data_sibling is True  # sibling is member-list only
