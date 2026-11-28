"""Authored-layer format-metadata extraction (design §3/§4): each side-car's per-tool pass over a
SYNTHETIC decompiled tree, the UTF-8 ``_decode`` ladder, and the reader-side fold into ``artist-note``
Findings. No decompiler, no docker — just fake output trees the extractor walks.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "docker"))

import sidecar_server as ss  # noqa: E402

from autopsy.readers.dotnet import _authored_findings  # noqa: E402


def test_decode_recovers_cp932() -> None:
    original = "ネットからテキストを読みこむ"
    raw = original.encode("cp932")  # legacy Shift-JIS bytes, invalid as utf-8
    assert ss._decode(raw) == original


def test_decode_never_raises_on_arbitrary_bytes() -> None:
    assert isinstance(ss._decode(b"\xff\xfe\x00\x80garbage"), str)


def test_dotnet_authored_extracts_assembly_attributes(tmp_path: Path) -> None:
    (tmp_path / "Properties").mkdir()
    (tmp_path / "Properties" / "AssemblyInfo.cs").write_text(
        '[assembly: AssemblyCompany("Studio X")]\n'
        '[assembly: AssemblyCopyright("(c) 2004 Studio X")]\n'
        '[assembly: AssemblyTrademark("StudioMark")]\n'
        '[assembly: AssemblyDescription("an interactive piece")]\n'
        "public class Foo { }\n",
        encoding="utf-8",
    )
    got = ss._dotnet_authored(tmp_path)
    kinds = {(e["kind"], e["text"]) for e in got}
    assert ("author", "Studio X") in kinds
    assert ("copyright", "(c) 2004 Studio X") in kinds
    assert ("copyright", "StudioMark") in kinds
    assert ("description", "an interactive piece") in kinds
    assert all(e["member"].endswith("AssemblyInfo.cs") for e in got)


def test_flash_authored_yields_class_names(tmp_path: Path) -> None:
    (tmp_path / "com" / "artist").mkdir(parents=True)
    (tmp_path / "com" / "artist" / "Main.as").write_text("class Main {}", encoding="utf-8")
    (tmp_path / "Preloader.as").write_text("class Preloader {}", encoding="utf-8")
    got = ss._flash_authored(tmp_path)
    names = {e["text"] for e in got}
    assert names == {"com.artist.Main", "Preloader"}
    assert all(e["kind"] == "name" for e in got)


def test_unity_authored_yields_scene_and_script_names(tmp_path: Path) -> None:
    (tmp_path / "Assets" / "Scenes").mkdir(parents=True)
    (tmp_path / "Assets" / "Scenes" / "Intro.unity").write_text("%YAML", encoding="utf-8")
    (tmp_path / "Assets" / "Scripts").mkdir(parents=True)
    (tmp_path / "Assets" / "Scripts" / "PlayerController.cs").write_text("//", encoding="utf-8")
    got = ss._unity_authored(tmp_path)
    names = {e["text"] for e in got}
    assert "Intro" in names and "PlayerController" in names
    assert all(e["kind"] == "name" for e in got)


def test_java_authored_reads_manifest_vendor(tmp_path: Path) -> None:
    jar = tmp_path / "art.jar"
    manifest = (
        b"Manifest-Version: 1.0\r\n"
        b"Implementation-Vendor: Jane Artist\r\n"
        b"Implementation-Title: Network Piece\r\n"
        b"Built-By: jane\r\n\r\n"
    )
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr("Main.class", b"\xca\xfe\xba\xbe")
    got = ss._java_authored(jar)
    texts = {e["text"] for e in got}
    assert texts == {"Jane Artist", "Network Piece", "jane"}
    assert all(e["kind"] == "author" for e in got)
    assert all(e["member"] == "META-INF/MANIFEST.MF" for e in got)


def test_java_authored_empty_when_no_manifest(tmp_path: Path) -> None:
    jar = tmp_path / "bare.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("Main.class", b"\xca\xfe\xba\xbe")
    assert ss._java_authored(jar) == []


def test_authored_dispatch_folds_into_meta(tmp_path: Path) -> None:
    """End-to-end through ``_decompile_sync``: a dotnet ``AssemblyInfo.cs`` decompile (faked by a
    no-op tool) surfaces ``authored`` in the returned ``_meta`` extra."""

    def _fake_argv(inp: Path, out: Path):  # type: ignore[no-untyped-def]
        (out / "AssemblyInfo.cs").write_text(
            '[assembly: AssemblyCompany("Studio X")]\n', encoding="utf-8"
        )
        return ([["true"]], lambda _f: "")

    orig = ss._ARGV["dotnet"]
    ss._ARGV["dotnet"] = _fake_argv
    try:
        _tar, _v, _log, status, extra = ss._decompile_sync("dotnet", io.BytesIO(b"MZ"), "x.dll", {})
    finally:
        ss._ARGV["dotnet"] = orig
    assert status == "ok"
    assert {"kind": "author", "text": "Studio X", "member": "AssemblyInfo.cs"} in extra["authored"]


def test_reader_maps_authored_meta_to_artist_notes() -> None:
    meta = {
        "authored": [
            {"kind": "author", "text": "Studio X", "member": "AssemblyInfo.cs"},
            {"kind": "copyright", "text": "(c) 2004", "member": "AssemblyInfo.cs"},
            {"kind": "author", "text": "   ", "member": "empty.cs"},  # blank → dropped
        ]
    }
    findings = _authored_findings("/drive/work.dll", meta, "dotnet-deep-read")
    assert len(findings) == 2  # the blank-text entry is dropped
    f0 = findings[0]
    assert f0.kind == "artist-note"
    assert f0.detail == {"note_kind": "author", "text": "Studio X", "member": "AssemblyInfo.cs"}
    assert f0.source_tool == "dotnet-deep-read"
    assert f0.target_path == "/drive/work.dll"


def test_reader_maps_empty_when_no_authored() -> None:
    assert _authored_findings("/x", {}, "flash-deep-read") == []
    assert _authored_findings("/x", {"authored": None}, "flash-deep-read") == []


def test_sidecar_module_has_authored_dispatch() -> None:
    assert set(ss._AUTHORED) == {"dotnet", "flash", "unity"}  # java/director fold elsewhere
