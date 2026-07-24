"""Fixture-based test for the pure-Python ``detect_runtime`` static tool (no binary needed)."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.detect_runtime import detect_runtime


def test_detect_runtime_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401

    assert "detect_runtime" in {spec.name for spec in REGISTRY.all()}
    spec = REGISTRY.get("detect_runtime")
    assert 1 in spec.phases and 3 in spec.phases


@pytest.mark.parametrize(
    ("name", "expect"),
    [
        ("movie.dcr", "Director"),
        ("scene.dir", "Director"),
        ("locked.dxr", "Director"),
        ("intro.swf", "Flash"),
        ("course.a7r", "Authorware"),
        ("world.wrl", "VRML"),
        ("world.wrz", "VRML"),
        ("clip.mov", "QuickTime"),
        ("applet.jar", "Java"),
    ],
)
def test_extension_maps_to_runtime(
    name: str, expect: str, empty_kb: IntakeReport, tmp_path: Path
) -> None:
    f = tmp_path / name
    f.write_bytes(b"irrelevant content for extension-based match")
    findings = detect_runtime(str(f), empty_kb)
    runtimes = [x for x in findings if x.kind == "runtime"]
    assert runtimes, f"expected a runtime finding for {name}"
    assert runtimes[0].layer is Layer.GUEST
    assert expect in runtimes[0].summary
    # supply-the-engine suggestion is emitted too
    assert any(x.kind == "runtime-suggestion" and x.layer is Layer.GUEST for x in findings)


def test_magic_byte_swf_without_extension(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A renamed Flash file is still caught by the FWS/CWS magic sniff."""
    f = tmp_path / "noext"
    f.write_bytes(b"FWS\x06 fake flash header")
    findings = detect_runtime(str(f), empty_kb)
    runtimes = [x for x in findings if x.kind == "runtime"]
    assert runtimes and "Flash" in runtimes[0].summary
    assert runtimes[0].evidence.startswith("detect_runtime matched magic bytes")


def test_html_java_applet(empty_kb: IntakeReport, tmp_path: Path) -> None:
    f = tmp_path / "index.html"
    f.write_text("<html><body><applet code='Art.class' width=400></applet></body></html>")
    findings = detect_runtime(str(f), empty_kb)
    assert any("Java applet" in x.summary for x in findings if x.kind == "runtime")


def test_unknown_format_yields_nothing(empty_kb: IntakeReport, tmp_path: Path) -> None:
    f = tmp_path / "notes.txt"
    f.write_text("just some plain text, no runtime here")
    assert detect_runtime(str(f), empty_kb) == []


# --- FIX 1: content-aware legacy-runtime detection ---------------------------------------------


def test_director_data_file_rifx_magic(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A Director ``.dir`` movie (RIFX + MV93) is recognised by magic, refining the extension hit."""
    f = tmp_path / "front.dir"
    f.write_bytes(b"RIFX\x00\x21\x97\x26MV93imap" + b"\x00" * 32)
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "Director" in runtimes[0].summary


def test_director_projector_exe(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A Windows PE that BUNDLES a Director movie (MZ + RIFX + MV93) -> Director (not a bare exe)."""
    f = tmp_path / "windir-work.exe"
    # MZ header (PE) with an embedded Director movie blob further in.
    f.write_bytes(b"MZ\x90\x00" + b"\x00" * 4096 + b"RIFX\x00\x21\x97\x26MV93imap" + b"\x00" * 64)
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes, "expected a Director runtime finding for the bundled projector exe"
    assert "Director" in runtimes[0].summary
    assert "projector" in runtimes[0].summary.lower()


def test_plain_exe_not_a_projector_yields_nothing(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A plain native exe with no embedded Director movie does NOT get a Director finding."""
    f = tmp_path / "tool.exe"
    f.write_bytes(b"MZ\x90\x00" + b"\x00" * 2048 + b"ordinary native code")
    assert detect_runtime(str(f), empty_kb) == []


def _make_jar(path: Path, *, main_class: bool, with_manifest: bool = True) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if with_manifest:
            mf = "Manifest-Version: 1.0\r\n"
            if main_class:
                mf += "Main-Class: art.Launcher\r\n"
            zf.writestr("META-INF/MANIFEST.MF", mf)
        zf.writestr("art/Launcher.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34")
    path.write_bytes(buf.getvalue())


def test_jar_with_main_class(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A JAR carrying a ``Main-Class`` manifest -> the JVM (executable JAR)."""
    f = tmp_path / "launcher.jar"
    _make_jar(f, main_class=True)
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "Java" in runtimes[0].summary
    assert "executable JAR" in runtimes[0].summary


def test_jar_classes_no_manifest(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A zip carrying ``.class`` members (no manifest) still implies the JVM."""
    f = tmp_path / "lib.jar"
    _make_jar(f, main_class=False, with_manifest=False)
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "Java" in runtimes[0].summary


def test_class_file_cafebabe_magic(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A bare ``.class`` file (CAFEBABE) -> Java."""
    f = tmp_path / "Art.class"
    f.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x34 some class bytes")
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "Java" in runtimes[0].summary


def _qt_moov(codec: bytes = b"") -> bytes:
    body = b"mvhd" + b"\x00" * 64 + codec
    return struct.pack(">I", len(body) + 8) + b"moov" + body


def test_quicktime_mov_moov_atom(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A ``.mov`` with a ``moov`` box -> QuickTime."""
    f = tmp_path / "clip.mov"
    f.write_bytes(_qt_moov())
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "QuickTime" in runtimes[0].summary


def test_quicktime_legacy_codec_refinement(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A ``.mov`` whose moov carries a legacy QDM2 codec FourCC -> QuickTime (legacy codec)."""
    f = tmp_path / "bass1.mov"
    f.write_bytes(_qt_moov(codec=b"....QDM2...."))
    runtimes = [x for x in detect_runtime(str(f), empty_kb) if x.kind == "runtime"]
    assert runtimes and "QuickTime" in runtimes[0].summary
    assert "legacy codec" in runtimes[0].summary
