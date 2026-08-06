"""Tests for the RoutingDeepReader — runtime-routed binary/bundle deep-read (analysis-arsenal §1).

The router keeps ONE DeepReader port but dispatches by detected runtime: native → Ghidra (the
existing adapter), every other runtime → a flagged-note P1 seam (ProjectorRays/JADX/JPEXS/ilspycmd).
The graceful-degradation contract is preserved end to end.
"""

from __future__ import annotations

import pytest

from autopsy.domain.model import (
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.routing import RoutingDeepReader, build_routing_deep_reader


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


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
async def test_native_routes_to_ghidra() -> None:
    """A native_pe node routes to the injected (null) Ghidra reader → its flagged note."""
    reader = build_routing_deep_reader(NullDeepReader())
    kb = _kb()
    kb.findings.append(_runtime_finding("app.exe", "native_pe"))
    out = await reader.deep_read_binary("app.exe", kb)
    assert out and out[0].kind == "re-deep-read"
    # the NULL Ghidra reader's note (not the P1-seam note) — proves native went to Ghidra
    assert "side-car" in out[0].summary.lower()


@pytest.mark.asyncio
async def test_unmatched_runtime_falls_back_to_content_scan(tmp_path) -> None:
    """A runtime with NO wired subreader falls to the GENERIC content scan — which fingerprints the
    toolchain (names the right decompiler) AND extracts endpoints. Better than a bare flag note."""
    f = tmp_path / "windir-work.bin"
    f.write_bytes(
        b"Made with Macromedia Director 8.5 Shockwave\x00Lingo NetLingo\x00"
        b"http://dead.example.org/feed\x00"
    )
    reader = build_routing_deep_reader(NullDeepReader())  # no subreaders wired
    kb = _kb()
    kb.findings.append(_runtime_finding(str(f), "director"))
    out = await reader.deep_read_binary(str(f), kb)
    assert any(
        "Director" in str(x.detail.get("identified", "")) for x in out if x.kind == "runtime"
    )
    assert any("ProjectorRays" in str(x.detail.get("deep_reader", "")) for x in out)
    assert any(
        x.kind == "dead-link" and "dead.example.org" in str(x.detail.get("url", "")) for x in out
    )


@pytest.mark.asyncio
async def test_wired_subreader_takes_precedence_over_content_scan(tmp_path) -> None:
    """A REAL runtime subreader (java/director/…) is used when wired — content scan is only the
    fallback for runtimes without one."""

    class _FakeJava:
        available = True

        async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
            return [
                Finding(
                    kind="re-deep-read",
                    layer=Layer.GUEST,
                    summary="jadx ran",
                    detail={"deep_reader": "JADX"},
                    evidence="x",
                    source_tool="x",
                    target_path=target,
                )
            ]

    f = tmp_path / "launcher.jar"
    f.write_bytes(b"PK\x03\x04 java/lang/Object")
    reader = build_routing_deep_reader(NullDeepReader(), subreaders={"java": _FakeJava()})
    kb = _kb()
    kb.findings.append(_runtime_finding(str(f), "java"))
    out = await reader.deep_read_binary(str(f), kb)
    assert "JADX" in str(out[0].detail["deep_reader"])


@pytest.mark.asyncio
async def test_unknown_blob_gets_content_scan(tmp_path) -> None:
    """An UNTAGGED, non-native blob (no runtime finding, not PE/ELF/Mach-O) is ALWAYS inspected by
    the content scan rather than dropped — the 'always understand unknowns' guarantee."""
    f = tmp_path / "mystery"
    f.write_bytes(
        b"some artwork strings\x00ftp://archive.example.net/data\x00OpenTransport OTInet\x00"
    )
    reader = build_routing_deep_reader(NullDeepReader())
    out = await reader.deep_read_binary(str(f), _kb())
    assert any(x.kind == "content-scan" for x in out)
    assert any(
        x.kind == "dead-link" and "archive.example.net" in str(x.detail.get("url", "")) for x in out
    )
    # the networking capability is fingerprinted (identity-defining behaviour)
    assert any("network" in str(x.detail.get("identified", "")).lower() for x in out)


@pytest.mark.asyncio
async def test_unknown_runtime_falls_back_to_native_by_extension() -> None:
    """No runtime finding + a .exe extension → the native (Ghidra) reader (defence-in-depth)."""
    reader = build_routing_deep_reader(NullDeepReader())
    out = await reader.deep_read_binary("mystery.exe", _kb())
    assert out and "side-car" in out[0].summary.lower()


def test_available_reflects_native_reader() -> None:
    reader = RoutingDeepReader(NullDeepReader())
    assert reader.available is False  # the null Ghidra reader is never available


# ---------------------------------------------------------------------------
# Per-runtime availability map + route key (the analyst's deep_read contract)
# ---------------------------------------------------------------------------


def test_availability_map_names_reasons(monkeypatch) -> None:
    """availability() carries an actionable reason per runtime key: side-car readers say WHY they
    are down (container/docker), pure-Python readers are up, unwired seams name the needed tool."""
    from autopsy.readers.hypercard import build_hypercard_deep_reader
    from autopsy.readers.unity import build_unity_deep_reader

    router = build_routing_deep_reader(
        NullDeepReader(),
        subreaders={
            "unity": build_unity_deep_reader(None),  # side-car reader, no URL configured
            "hypercard": build_hypercard_deep_reader(),  # pure python, always up
        },
    )
    av = router.availability()
    assert av["native"] == (False, "no pyghidra-mcp side-car configured")
    assert av["unity"] == (False, "url not configured")
    assert av["hypercard"][0] is True and av["content"][0] is True
    # a runtime with NO wired sub-reader is present via its flagged seam, naming the tool
    ok, why = av["pulse3d"]
    assert ok is False and "decompiler not wired" in why


def test_route_runtime_maps_member_to_availability_key(tmp_path) -> None:
    """route_runtime() returns the availability() key a member would dispatch to."""
    from autopsy.readers.flash import build_flash_deep_reader

    router = build_routing_deep_reader(
        NullDeepReader(), subreaders={"flash": build_flash_deep_reader(None)}
    )
    kb = _kb()
    swf = tmp_path / "movie.swf"
    swf.write_bytes(b"FWS\x06\x00\x00\x00\x00")
    assert router.route_runtime(str(swf), kb) == "flash"
    exe = tmp_path / "app.exe"
    exe.write_bytes(b"MZ\x90\x00")
    kb.findings.append(_runtime_finding(str(exe), "native_pe"))
    assert router.route_runtime(str(exe), kb) == "native"
    blob = tmp_path / "mystery"
    blob.write_bytes(b"\x00\x01just data")
    assert router.route_runtime(str(blob), _kb()) == "content"


def test_legacy_php_suffixes_recognised_as_source_everywhere() -> None:
    """Regression: .php3/.php4/.php5 are PHP to the parser (LANG_BY_EXT) and targeted by
    deadness_php, so they must count as source in every set that selects/routes/classifies code —
    the pipeline's source picker, the routing server-script sets, and the graph's source classifier.
    A gap there means a legacy-PHP artwork gets NO code-semantics + endpoint misclassification."""
    from autopsy.domain.graph import _SOURCE_MEMBER_EXTS
    from autopsy.domain.pipeline import _SOURCE_EXTS
    from autopsy.readers.codesem.parse import LANG_BY_EXT
    from autopsy.readers.routing import _EXT_RUNTIME, _SERVER_SCRIPT_EXTS

    legacy = {".php3", ".php4", ".php5"}
    assert legacy <= {e for e, lang in LANG_BY_EXT.items() if lang == "php"}
    assert legacy <= _SOURCE_EXTS
    assert legacy <= _SERVER_SCRIPT_EXTS
    assert legacy <= _SOURCE_MEMBER_EXTS
    assert all(_EXT_RUNTIME[e] == "server_script" for e in legacy)


def test_dotnet_pe_reroutes_off_ghidra_to_dotnet(tmp_path) -> None:
    """A MANAGED .NET PE (Assembly-CSharp.dll) detects as native_pe by extension but must route to
    the .NET decompiler, not Ghidra (which times out on managed IL). Keys on binary_parse is_dotnet."""
    from autopsy.domain.model import Confidence, Layer
    from autopsy.readers.dotnet import build_dotnet_deep_reader

    def _toolchain(rel: str, *, dotnet: bool) -> Finding:
        return Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary=f"{rel}: PE",
            evidence="lief",
            source_tool="lief",
            confidence=Confidence.HIGH,
            target_path=rel,
            detail={"from": rel.rsplit("/", 1)[-1], "format": "pe", "is_dotnet": dotnet},
        )

    router = build_routing_deep_reader(
        NullDeepReader(), subreaders={"dotnet": build_dotnet_deep_reader(None)}
    )
    kb = _kb()
    kb.findings.append(_toolchain("Game_Data/Managed/Assembly-CSharp.dll", dotnet=True))
    # managed .NET .dll -> dotnet (was: native/Ghidra)
    assert router.route_runtime("Game_Data/Managed/Assembly-CSharp.dll", kb) == "dotnet"

    # a NATIVE .dll (is_dotnet False) still routes native — the reroute is .NET-only.
    kb2 = _kb()
    kb2.findings.append(_toolchain("UnityPlayer.dll", dotnet=False))
    assert router.route_runtime("UnityPlayer.dll", kb2) == "native"
