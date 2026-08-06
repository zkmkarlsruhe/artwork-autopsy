"""Tests for the ``java_fingerprint`` static tool (the deterministic, no-JVM Java autopsy half).

Everything runs against SYNTHETIC bytes built on the fly (a tiny jar with a manifest + a versioned
.class + a fake native lib, a bare .class, a .jnlp) — no JVM, no side-car, parse-never-execute.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.static.tools.java_fingerprint import (
    _MEMBER_READ_CAP,
    _native_arch,
    _read_bounded,
    java_fingerprint,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.jar"))


def _class_bytes(major: int, *, minor: int = 0) -> bytes:
    """A minimal header-only ``.class`` blob: CAFEBABE + minor + major + padding."""
    return b"\xca\xfe\xba\xbe" + struct.pack(">H", minor) + struct.pack(">H", major) + b"\x00" * 8


def _fake_pe(machine: int) -> bytes:
    """A minimal PE with the given FILE_HEADER.Machine (0x014c = x86/32, 0x8664 = x86-64/64)."""
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    buf[0x3C:0x40] = struct.pack("<I", e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    buf[e_lfanew + 4 : e_lfanew + 6] = struct.pack("<H", machine)
    return bytes(buf)


def _fake_elf(bits: int, machine: int) -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = bits  # 1 = 32, 2 = 64
    buf[5] = 1  # little-endian
    buf[18:20] = struct.pack("<H", machine)
    return bytes(buf)


# ---------------------------------------------------------------------------
# native arch helper
# ---------------------------------------------------------------------------


def test_read_bounded_does_not_inflate_whole_member() -> None:
    """SECURITY (zip-bomb DoS): a bounded read decompresses only the bytes asked for, not the member.

    A 32 MiB all-zero member compresses to ~KB; ``zf.read`` would inflate all 32 MiB. ``_read_bounded``
    streams and returns only the requested prefix, so an untrusted artwork zip can't OOM the analyzer.
    """
    jar = Path(__file__).parent / "_bomb_tmp.jar"
    try:
        big = b"\x00" * (32 * 1024 * 1024)
        with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("native/libx.so", big)
        with zipfile.ZipFile(jar) as zf:
            head = _read_bounded(zf, "native/libx.so", 4096)
            assert len(head) == 4096  # only the needed prefix, NOT the 32 MiB member
            # even asking for "the whole member" is hard-capped
            capped = _read_bounded(zf, "native/libx.so", 1 << 40)
            assert len(capped) == _MEMBER_READ_CAP
    finally:
        jar.unlink(missing_ok=True)


def test_fingerprint_survives_compressible_native_lib() -> None:
    """A jar with a huge highly-compressible native lib fingerprints without OOM (bounded reads)."""
    jar = Path(__file__).parent / "_bomb_fp_tmp.jar"
    try:
        with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: A\n\n")
            zf.writestr("A.class", _class_bytes(52))
            zf.writestr("lib/huge.so", b"\x7fELF" + b"\x00" * (24 * 1024 * 1024))
        out = java_fingerprint(str(jar), _kb())
        assert out  # completes and returns findings; never OOMs / raises
    finally:
        jar.unlink(missing_ok=True)


def test_native_arch_pe_bitness() -> None:
    assert _native_arch(_fake_pe(0x014C)) == ("pe", "x86", "32")
    assert _native_arch(_fake_pe(0x8664)) == ("pe", "x86-64", "64")


def test_native_arch_elf_bitness() -> None:
    assert _native_arch(_fake_elf(2, 62)) == ("elf", "x86-64", "64")
    assert _native_arch(_fake_elf(1, 3)) == ("elf", "x86", "32")


def test_native_arch_macho_thin() -> None:
    # 64-bit LE Mach-O magic (CFFAEDFE), cputype x86_64 (7 | 0x01000000).
    head = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 7 | 0x01000000) + b"\x00" * 8
    fmt, arch, bits = _native_arch(head)
    assert fmt == "mach-o" and bits == "64" and arch == "x86"


# ---------------------------------------------------------------------------
# the main jar path
# ---------------------------------------------------------------------------


def _make_jar(path: Path) -> None:
    manifest = (
        "Manifest-Version: 1.0\n"
        "Main-Class: com.example.App\n"
        "Implementation-Version: 1.4.2\n"
        "Implementation-Title: SampleApp\n"
        "SplashScreen-Image: splash.png\n\n"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr("com/example/App.class", _class_bytes(49))  # Java 5
        zf.writestr("com/example/Helper.class", _class_bytes(49))
        zf.writestr("native/foo.dll", _fake_pe(0x014C))  # 32-bit native → pins 32-bit JRE
        zf.writestr("assets/splash.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
        zf.writestr("lib/helper.jar", b"PK\x03\x04")  # bundled jar member


def test_jar_fingerprint_full(tmp_path: Path) -> None:
    jar = tmp_path / "app.jar"
    _make_jar(jar)
    out = java_fingerprint(str(jar), _kb())
    by_kind: dict[str, list] = {}
    for f in out:
        by_kind.setdefault(f.kind, []).append(f)

    # entry verdict: application (Main-Class present).
    verdict = by_kind["entry-verdict"][0]
    assert verdict.detail["verdict"] == "application"
    assert verdict.detail["main_class"] == "com.example.App"

    # class version band → Java 5.
    tc = by_kind["toolchain"][0]
    assert tc.detail["class_major_min"] == 49 and tc.detail["class_major_max"] == 49
    assert "Java 5" in tc.detail["jdk_max"]

    # native lib 32-bit → 32-bit JRE pin.
    nat = by_kind["native-dependency"][0]
    assert nat.detail["jre_bitness_pin"].startswith("32-bit")
    assert nat.detail["native_libs"][0]["bits"] == "32"

    # MANIFEST extras + bundled jar + media asset.
    meta = by_kind["metadata"][0]
    assert meta.detail["manifest"]["Implementation-Version"] == "1.4.2"
    assert meta.detail["manifest"]["SplashScreen-Image"] == "splash.png"
    dep = by_kind["dependency"][0]
    assert "lib/helper.jar" in dep.detail["needs"]
    media = by_kind["file-reference"][0]
    assert any("splash.png" in r for r in media.detail["references"])


def test_metadata_surfaces_maven_coordinate(tmp_path: Path) -> None:
    """A jar's embedded META-INF/maven descriptor is surfaced as detail['maven_coordinate'] — the
    self-declared 'this is a third-party library' content signal the commodity classifier reads."""
    jar = tmp_path / "guava-33.4.0-jre.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n")
        zf.writestr("com/google/common/Foo.class", _class_bytes(52))
        zf.writestr(
            "META-INF/maven/com.google.guava/guava/pom.properties",
            "groupId=com.google.guava\nartifactId=guava\nversion=33.4.0-jre\n",
        )
    meta = next(f for f in java_fingerprint(str(jar), _kb()) if f.kind == "metadata")
    assert meta.detail["maven_coordinate"] == "com.google.guava/guava"


def test_metadata_surfaces_vendor_manifest_keys(tmp_path: Path) -> None:
    """OSGi/JPMS provenance attrs (Bundle-SymbolicName / Automatic-Module-Name) ride the manifest dict
    even without a Maven descriptor — the 'vendor manifest' content signal for a bare-but-branded lib."""
    jar = tmp_path / "somelib-1.0.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.somelib\n"
            "Automatic-Module-Name: org.example.somelib\n\n",
        )
        zf.writestr("org/example/X.class", _class_bytes(52))
    meta = next(f for f in java_fingerprint(str(jar), _kb()) if f.kind == "metadata")
    assert meta.detail["manifest"]["Bundle-SymbolicName"] == "org.example.somelib"
    assert meta.detail["manifest"]["Automatic-Module-Name"] == "org.example.somelib"
    assert "maven_coordinate" not in meta.detail  # no descriptor → coordinate absent


def test_bare_class_fingerprint(tmp_path: Path) -> None:
    cls = tmp_path / "Sketch.class"
    cls.write_bytes(_class_bytes(52))  # Java 8
    out = java_fingerprint(str(cls), _kb())
    tc = next(f for f in out if f.kind == "toolchain")
    assert tc.detail["class_major_max"] == 52
    assert "Java 8" in tc.detail["jdk"]


def test_obfuscation_heuristic(tmp_path: Path) -> None:
    jar = tmp_path / "obf.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n")
        for nm in ("a", "b", "c", "d"):
            # header-only classes carry no SourceFile / LineNumberTable → stripped-debug signal.
            zf.writestr(f"{nm}.class", _class_bytes(52))
    out = java_fingerprint(str(jar), _kb())
    obf = next(f for f in out if f.kind == "obfuscation")
    assert obf.detail["obfuscated"] is True
    assert any("1-char" in s for s in obf.detail["signals"])


def test_jnlp_web_start(tmp_path: Path) -> None:
    jnlp = tmp_path / "launch.jnlp"
    jnlp.write_text(
        '<?xml version="1.0"?>\n'
        '<jnlp codebase="http://dead.example.org/app" href="launch.jnlp">\n'
        "  <resources>\n"
        '    <j2se version="1.4+"/>\n'
        '    <jar href="app.jar"/>\n'
        "  </resources>\n"
        '  <application-desc main-class="com.example.Main"/>\n'
        "</jnlp>\n"
    )
    out = java_fingerprint(str(jnlp), _kb())
    ep = next(f for f in out if f.kind == "entry-point")
    assert ep.detail["verdict"] == "web-start-application"
    assert ep.detail["main_class"] == "com.example.Main"
    link = next(f for f in out if f.kind == "dead-link")
    assert "dead.example.org" in link.detail["url"]
    jre = next(f for f in out if f.kind == "dependency")
    assert jre.detail["required_jre"] == "1.4+"


def test_corrupt_artifact_does_not_crash(tmp_path: Path) -> None:
    bad = tmp_path / "broken.jar"
    bad.write_bytes(b"not a zip and not a class")
    out = java_fingerprint(str(bad), _kb())
    # A non-class, non-zip file yields no class facts and must not raise.
    assert isinstance(out, list)
