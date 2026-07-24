"""Tests for the ``JavaDeepReader`` (P1b) — the Java/QuickTime-for-Java (MRJ) work deep-read.

The pure-Python half (MANIFEST.MF Main-Class/Class-Path + .class major-version JRE era) is exercised
against a SYNTHETIC jar built on the fly, so it runs with no JVM/side-car. The side-car half
(jdeps/JADX) is asserted to DEGRADE to a flagged note when no container is configured (the charter
graceful-degradation contract). The jdeps/JADX OUTPUT parsers are tested against captured shapes.
"""

from __future__ import annotations

import shlex
import struct
import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.reason.java import (
    JavaDeepReader,
    _analysis_src_root,
    _class_strings_net_findings,
    _jadx_source_to_findings,
    _jdeps_to_findings,
    _manifest_and_era_findings,
    _net_probe_findings,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _class_bytes(major: int) -> bytes:
    """A minimal (header-only) ``.class`` blob: CAFEBABE + minor=0 + the given major version."""
    return b"\xca\xfe\xba\xbe" + struct.pack(">H", 0) + struct.pack(">H", major) + b"\x00" * 8


def _make_jar(path: Path, *, main_class: str | None, class_path: str = "", major: int = 45) -> None:
    lines = ["Manifest-Version: 1.0"]
    if main_class:
        lines.append(f"Main-Class: {main_class}")
    if class_path:
        lines.append(f"Class-Path: {class_path}")
    manifest = "\n".join(lines) + "\n\n"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr("App.class", _class_bytes(major))
        zf.writestr("Helper.class", _class_bytes(major))
        zf.writestr(
            "App$1.class", _class_bytes(major)
        )  # inner class — excluded from entry candidates


def test_manifest_main_class_is_deterministic_entry_point(tmp_path: Path) -> None:
    jar = tmp_path / "app.jar"
    _make_jar(jar, main_class="com.example.App", class_path="lib/a.jar lib/b.jar", major=52)
    out = _manifest_and_era_findings(str(jar))
    kinds = {f.kind for f in out}
    assert "entry-point" in kinds
    ep = next(f for f in out if f.kind == "entry-point")
    assert ep.detail["main_class"] == "com.example.App"
    dep = next(f for f in out if f.kind == "dependency")
    assert dep.detail["needs"] == ["lib/a.jar", "lib/b.jar"]
    tc = next(f for f in out if f.kind == "toolchain")
    assert "Java 8" in tc.detail["jre_era"]


def test_no_main_class_lists_entry_candidates_and_era(tmp_path: Path) -> None:
    """A Java/QuickTime-for-Java (MRJ) work's real shape: no Main-Class (launched via `java -cp`) → class index + applet-era fact."""
    jar = tmp_path / "launcher.jar"
    _make_jar(jar, main_class=None, major=45)  # major 45 = JDK 1.0/1.1 applet era
    out = _manifest_and_era_findings(str(jar))
    kinds = {f.kind for f in out}
    assert "entry-point" not in kinds  # no Main-Class declared
    tc = next(f for f in out if f.kind == "toolchain")
    assert "JDK 1.0/1.1" in tc.detail["jre_era"]
    idx = next(f for f in out if f.kind == "file-reference")
    assert set(idx.detail["classes"]) == {"App", "Helper"}  # inner classes excluded


@pytest.mark.asyncio
async def test_degrades_when_no_sidecar(tmp_path: Path) -> None:
    """No side-car container → MANIFEST/era still run; jdeps/JADX degrade to a flagged note."""
    jar = tmp_path / "app.jar"
    _make_jar(jar, main_class="com.example.App", major=52)
    reader = JavaDeepReader(container=None)
    assert reader.available is False
    out = await reader.deep_read_binary(str(jar), _kb())
    kinds = [f.kind for f in out]
    assert "entry-point" in kinds  # the deterministic half ran
    flagged = [f for f in out if f.kind == "re-deep-read"]
    assert flagged and "side-car" in flagged[0].summary.lower()


@pytest.mark.asyncio
async def test_corrupt_jar_does_not_crash(tmp_path: Path) -> None:
    bad = tmp_path / "broken.jar"
    bad.write_bytes(b"not a zip")
    reader = JavaDeepReader(container=None)
    out = await reader.deep_read_binary(str(bad), _kb())
    assert out  # at least the flagged note(s); never raises


def test_jdeps_parser_surfaces_quicktime_for_java() -> None:
    """jdeps output → the closure Finding (out[0]) + a QTJava framework Finding + native-dep note."""
    text = (
        "   launcher -> quicktime.std.movies.Movie    not found\n"
        "   launcher -> java.awt.Frame                java.desktop\n"
        "   launcher -> quicktime.QTSession           not found\n"
    )
    out = _jdeps_to_findings("/x/launcher.jar", text)
    closure = out[0]
    assert closure.detail["via"] == "jdeps"
    assert closure.detail["quicktime_for_java"] is True
    assert any(d.startswith("quicktime") for d in closure.detail["needs"])
    # The framework table now expands quicktime.* into a QTJava dependency + native-dep note.
    fw = next(f for f in out if f.detail.get("via") == "jdeps-framework")
    assert "QuickTime for Java" in fw.detail["framework"]
    note = next(f for f in out if f.detail.get("via") == "framework-native-note")
    assert note.kind == "native-dependency"
    assert "32-bit" in note.detail["jre_bitness_pin"]


def test_framework_table_maps_media_art_packages() -> None:
    """The media-art framework table resolves the specific-before-generic javax.media.* prefixes."""
    from autopsy.reason.java import _match_framework

    assert _match_framework("javax.media.j3d.Canvas3D")["framework"] == "Java 3D"
    assert "JOGL" in _match_framework("javax.media.opengl.GL")["framework"]
    assert (
        _match_framework("javax.media.jai.PlanarImage")["framework"]
        == "JAI (Java Advanced Imaging)"
    )
    assert _match_framework("javax.media.Player")["framework"] == "JMF (Java Media Framework)"
    assert _match_framework("org.lwjgl.opengl.Display")["framework"] == "LWJGL"
    assert _match_framework("processing.core.PApplet")["framework"] == "Processing"
    assert _match_framework("org.python.util.PythonInterpreter")["framework"] == "Jython"
    assert _match_framework("java.applet.Applet")["framework"] == "Applet"
    assert "QuickTime" in _match_framework("quicktime.QTSession")["framework"]
    assert _match_framework("java.util.List") is None


def test_jai_jni_native_codec_is_reachable() -> None:
    """``javax.media.jai.jni.*`` must resolve to the native codec (prefix order), not bare JAI."""
    from autopsy.reason.java import _match_framework

    jni = _match_framework("javax.media.jai.jni.OperationRegistrySpi")
    assert jni is not None and jni["framework"] == "JAI (native codec)"
    # the bare JAI namespace still resolves to plain JAI (specific-before-generic holds).
    plain = _match_framework("javax.media.jai.PlanarImage")
    assert plain is not None and plain["framework"] == "JAI (Java Advanced Imaging)"


class _RecordingReader(JavaDeepReader):
    """A JavaDeepReader whose ``_exec`` records argv instead of shelling into a side-car."""

    def __init__(self) -> None:
        super().__init__(container="java-sidecar")
        self.calls: list[list[str]] = []

    async def _exec(self, argv: list[str], *, check: bool = True) -> str:
        self.calls.append(list(argv))
        return ""


@pytest.mark.asyncio
async def test_decompile_mkdir_is_argv_never_shell(tmp_path: Path) -> None:
    """SECURITY: the side-car ``mkdir`` uses argv (no ``sh -c``) so a crafted member name with shell
    metacharacters can never inject a command (charter: parse-never-execute, quote-safe side-car)."""
    evil = tmp_path / "unpacked" / "a b; touch pwned && echo .jar"
    evil.parent.mkdir(parents=True)
    reader = _RecordingReader()
    await reader._decompile_chain(str(evil), _kb())

    mkdirs = [c for c in reader.calls if c and c[0] == "mkdir"]
    assert len(mkdirs) == 1
    assert mkdirs[0][1] == "-p"
    # mkdir -p + the 5 tool dirs, each passed as its OWN argv element (metachars inert).
    assert len(mkdirs[0]) == 7
    # No _exec ever runs a shell that embeds the raw injection substring.
    assert not any(c[:2] == ["sh", "-c"] and "touch pwned" in c[2] for c in reader.calls)
    # And no shell actually executed the injection.
    assert not (tmp_path / "pwned").exists()


@pytest.mark.asyncio
async def test_decompile_shell_reads_are_quoted(tmp_path: Path) -> None:
    """SECURITY: the ``find | wc`` / ``find | cat`` helpers shlex-quote the artwork-derived path."""
    reader = _RecordingReader()
    outdir = "/work/a b; rm -rf x"
    await reader._count(outdir, "*.java")
    call = reader.calls[-1]
    assert call[0] == "sh" and call[1] == "-c"
    assert shlex.quote(outdir) in call[2]


@pytest.mark.asyncio
async def test_decompile_clears_stale_output_dirs(tmp_path: Path) -> None:
    """A rerun must not inherit a prior run's ``.java`` (that would count as false success)."""
    target = tmp_path / "unpacked" / "app.jar"
    target.parent.mkdir(parents=True)
    root = _analysis_src_root(str(target))
    stale = root / "src" / "Stale.java"
    stale.parent.mkdir(parents=True)
    stale.write_text("// left over from a prior run")
    reader = _RecordingReader()  # _exec is a no-op → CFR produces nothing this run
    await reader._decompile_chain(str(target), _kb())
    # the stale source was cleared before the (no-op) decompile
    assert not stale.exists()


def test_persistence_path_disambiguates_same_basename(tmp_path: Path) -> None:
    """``foo.jar`` vs ``foo.class`` and same-basename members in different subtrees get DISTINCT dirs."""
    base = tmp_path / "drive" / "unpacked"
    a = _analysis_src_root(str(base / "sub1" / "foo.jar"))
    b = _analysis_src_root(str(base / "sub2" / "foo.jar"))
    c = _analysis_src_root(str(base / "sub1" / "foo.class"))
    assert a != b  # same basename, different subtree
    assert a != c  # same stem, different suffix
    assert len({a, b, c}) == 3


def test_jadx_source_parser_extracts_urls_and_refs() -> None:
    src = 'String u = "http://www.example.com/app/noise/";\nload("splash.jpg");\nopen("slist.txt");'
    out = _jadx_source_to_findings("/x/launcher.jar", src)
    kinds = {f.kind for f in out}
    assert "dead-link" in kinds
    link = next(f for f in out if f.kind == "dead-link")
    assert link.detail["url"] == "http://www.example.com/app/noise/"
    ref = next(f for f in out if f.kind == "file-reference")
    assert "splash.jpg" in ref.detail["references"]
    assert "slist.txt" in ref.detail["references"]


def test_net_probe_finding_over_decompiled_source() -> None:
    src = "Socket s = new Socket(h, 80);\nURL u = new URL(x);\nu.openConnection();"
    out = _net_probe_findings("/x/app.jar", src, via="cfr-source", evidence="e")
    assert len(out) == 1
    f = out[0]
    assert f.kind == "dependency"
    assert f.detail["reaches_network"] is True
    assert f.detail["needs_llm_opinion"] is True
    assert f.detail["net_call_blocks"]
    assert f.layer.value == "network"


def test_class_strings_net_scan_over_jar(tmp_path: Path) -> None:
    """The pure-Python half scans the .class/jar constant-pool strings for net primitives."""
    jar = tmp_path / "net.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        # A class blob whose constant-pool strings name java.net socket primitives.
        blob = _class_bytes(52) + b"java/net/Socket\x00openConnection\x00java.net.URL"
        zf.writestr("Net.class", blob)
    out = _class_strings_net_findings(str(jar))
    assert out and out[0].detail["reaches_network"] is True
    assert out[0].detail["via"] == "class-strings"


def test_class_strings_net_scan_quiet_when_no_net(tmp_path: Path) -> None:
    jar = tmp_path / "quiet.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("Quiet.class", _class_bytes(52) + b"renderScene\x00computeSum")
    assert _class_strings_net_findings(str(jar)) == []


# ---------------------------------------------------------------------------
# Side-car ownership — every exec runs as the worker's uid (root-owned-output fix)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_exec_runs_as_worker_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """``_exec`` passes ``user=uid:gid`` (like director.py) so the decompiler chain's persisted
    ``analysis/java/`` trees stay worker-owned — root-owned trees EACCES agent-driven re-runs."""
    import os

    users: list[str | None] = []

    async def fake_container_exec(container, argv, *, timeout, check=True, user=None):
        users.append(user)
        return ""

    monkeypatch.setattr("autopsy.reason.java.container_exec", fake_container_exec)
    reader = JavaDeepReader(container="c")
    await reader._exec(["true"], check=False)
    assert users == [f"{os.getuid()}:{os.getgid()}"]
