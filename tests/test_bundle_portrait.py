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
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="unity-work.zip"))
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


# --- non-Windows binaries: a Mac work must reach the judge at all ---------------


def _macho_toolchain(name: str, *, size: int = 2_400_000, is_lib: bool = False) -> Finding:
    """What binary_parse emits for a Mach-O: no VERSIONINFO, no subsystem — those are Windows."""
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: MACHO binary",
        evidence="test",
        source_tool="lief",
        confidence=Confidence.HIGH,
        target_path=name,
        detail={
            "from": name,
            "format": "macho",
            "size": size,
            "is_dll": is_lib,
            "is_dotnet": False,
            "subsystem": None,
            "version": {},
        },
    )


_MAC_MEMBERS = [
    "Piece.app/Contents/Info.plist",
    "Piece.app/Contents/MacOS/Piece",  # the program — NO extension, the whole difficulty
    "Piece.app/Contents/Frameworks/Sparkle.framework/Sparkle",
    "Piece.app/Contents/Resources/artwork.mov",
    "Windows/Projector.exe",
]


def test_a_mac_app_binary_is_an_executable_even_without_an_extension():
    """A cross-platform work (a `.app` beside an `.exe`) used to arrive at the judge as ONE
    executable, because the portrait recognised binaries by Windows extensions only. The orient
    phase then read "single/clear entry" and skipped the judgment entirely — on exactly the shape
    the judgment exists for. The static tool already knows `Piece` is a Mach-O; that is the signal."""
    kb = _kb([_macho_toolchain("Piece"), _toolchain("Projector.exe")])
    p = build_bundle_portrait(kb, _MAC_MEMBERS)
    paths = {e.path for e in p.executables}
    assert "Piece.app/Contents/MacOS/Piece" in paths
    assert "Windows/Projector.exe" in paths
    assert len(p.executables) > 1, "the orient gate would skip the judge on a single executable"


def test_the_app_bundle_is_named_on_the_binary_that_the_finder_launches():
    """`Contents/MacOS/<X>` is macOS's own statement of "this is the entry" — the Mac counterpart
    of Unity's `*_Data` sibling, and the judge is told to read it."""
    kb = _kb([_macho_toolchain("Piece"), _toolchain("Projector.exe")])
    p = build_bundle_portrait(kb, _MAC_MEMBERS)
    by_path = {e.path: e for e in p.executables}
    mac = by_path["Piece.app/Contents/MacOS/Piece"]
    assert mac.in_app_bundle == "Piece.app"
    assert mac.fmt == "macho"
    assert by_path["Windows/Projector.exe"].in_app_bundle == ""
    assert by_path["Windows/Projector.exe"].fmt == "pe"
    # ...and it survives into the rendered prompt, which is what the judge actually reads
    assert "app_bundle=Piece.app" in p.render()


def test_a_mac_binary_reports_no_windows_metadata_rather_than_wrong_metadata():
    """Empty version / '?' subsystem on a Mach-O is the truth, not a parse failure — the prompt
    tells the judge to read it that way instead of treating it as a missing-identity signal."""
    kb = _kb([_macho_toolchain("Piece")])
    p = build_bundle_portrait(kb, _MAC_MEMBERS)
    mac = next(e for e in p.executables if e.fmt == "macho")
    assert mac.version == {} and mac.subsystem == "?"
    assert mac.size_kb == round(2_400_000 / 1024)


def test_a_shipped_dylib_is_a_library_not_a_program():
    kb = _kb([_macho_toolchain("libSDL2.dylib", is_lib=True)])
    p = build_bundle_portrait(kb, ["Foo.app/Contents/Frameworks/libSDL2.dylib"])
    assert [e.kind for e in p.executables] == ["dll"]
