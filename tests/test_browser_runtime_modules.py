"""Detection tests for the three browser-runtime module additions (feat/browser-runtime-modules).

Each case is grounded in a real corpus fixture from the net.art canary set:
  * ``safari_extension`` — a legacy Safari build (Olwimpics ``safari.safariextension/``): the xar!
    magic of a packaged ``.safariextz`` AND the Safari-only ``Info.plist`` keys of an unpacked bundle.
  * ``modern_web`` (Electron) — an Electron desktop app (L3-37): ``electron-builder`` /
    ``require("electron")`` markers in ``package.json`` / ``main.js``.
  * ``firefox_extension`` (Jetpack) — an Add-on SDK source tree (Add-Art): ``require("sdk/…")`` +
    the ``jpm`` build hook, with NO ``install.rdf`` / ``manifest.json`` (both generated at build).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import _pick_base_vm, dispatch


def _mods(*ids: str) -> list:
    by_id = {m.id: m for m in load_catalog()[0]}
    return [by_id[i] for i in ids]


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _members(root: Path) -> list[tuple[str, str]]:
    return [(p.relative_to(root).as_posix(), str(p)) for p in root.rglob("*") if p.is_file()]


# ---------------------------------------------------------------------------
# safari_extension
# ---------------------------------------------------------------------------

# Trimmed from the real Olwimpics safari.safariextension/Info.plist — the Safari-only keys are what
# disambiguate it from a Chrome/.crx or Firefox/.xpi manifest (or a plain macOS app Info.plist).
_SAFARI_INFO_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Author</key><string>Greg Leuch</string>
  <key>Builder Version</key><string>6534.57.2</string>
  <key>CFBundleIdentifier</key><string>org.ffffat.olwimpics</string>
  <key>Chrome</key><dict><key>Global Page</key><string>background.html</string></dict>
  <key>ExtensionInfoDictionaryVersion</key><string>1.0</string>
  <key>Permissions</key><dict><key>Website Access</key><dict>
    <key>Level</key><string>All</string></dict></dict>
  <key>Update Manifest URL</key>
  <string>http://addons.foryoutomake.com/olwimpics/safari/update.plist</string>
</dict></plist>
"""


def test_safari_extension_from_info_plist(tmp_path: Path, kb: IntakeReport) -> None:
    """An unpacked ``.safariextension/`` bundle is detected by its Safari-only Info.plist keys."""
    bundle = tmp_path / "safari.safariextension"
    bundle.mkdir()
    (bundle / "Info.plist").write_text(_SAFARI_INFO_PLIST, encoding="utf-8")
    (bundle / "background.html").write_text("<html><body></body></html>", encoding="utf-8")
    ids = dispatch(_members(tmp_path), kb).module_ids
    assert "safari_extension" in ids


def test_safari_extension_from_safariextz_xar_magic(tmp_path: Path, kb: IntakeReport) -> None:
    """A packaged ``.safariextz`` is a signed xar — the ``xar!`` magic fires the module."""
    (tmp_path / "olwimpics.safariextz").write_bytes(b"xar!" + b"\x00" * 60)
    ids = dispatch(_members(tmp_path), kb).module_ids
    assert "safari_extension" in ids


# ---------------------------------------------------------------------------
# modern_web — Electron
# ---------------------------------------------------------------------------


def test_modern_web_detects_electron_app(tmp_path: Path, kb: IntakeReport) -> None:
    """An Electron desktop app (native launcher + app.asar) routes to modern_web via its packaging
    markers — the real logic is Chromium+JS, pinned to the bundled Electron version."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.js").write_text(
        "const { app, BrowserWindow } = require('electron')\n", encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"name":"l337","main":"src/main.js",'
        '"devDependencies":{"electron":"5.0.0","electron-builder":"20.0.0"}}',
        encoding="utf-8",
    )
    ids = dispatch(_members(tmp_path), kb).module_ids
    assert "modern_web" in ids


# ---------------------------------------------------------------------------
# firefox_extension — Add-on SDK / Jetpack
# ---------------------------------------------------------------------------


def test_firefox_extension_detects_jetpack_source(tmp_path: Path, kb: IntakeReport) -> None:
    """Jetpack/Add-on SDK SOURCE has neither install.rdf nor manifest.json (cfx/jpm generate the
    install.rdf at build) — detection must key off the require("sdk/…") idiom + the jpm hook."""
    (tmp_path / "index.js").write_text(
        "var self = require(\"sdk/self\");\nvar tabs = require('sdk/tabs');\n", encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"title":"Addendum","name":"addendum","id":"development@add-art.org",'
        '"main":"index.js","engines":{"firefox":">=35.0a1"},'
        '"scripts":{"jpm":"npm run build; jpm run -b nightly"}}',
        encoding="utf-8",
    )
    ids = dispatch(_members(tmp_path), kb).module_ids
    assert "firefox_extension" in ids


# ---------------------------------------------------------------------------
# base_vm precedence — web_html is a composition HUB, not a platform assertion
# ---------------------------------------------------------------------------


def test_base_vm_modern_web_beats_web_html_hub() -> None:
    """L3-37 shape: a modern-web / Electron work also parses as HTML, so the web_html hub co-fires
    with its period windows-xp default. The modern runtime must win — NOT be dragged to XP — and the
    hub default must not fabricate a base_vm conflict."""
    base, conflict = _pick_base_vm(_mods("web_html", "modern_web"))
    assert base == "modern-browser"
    assert conflict is False


def test_base_vm_web_html_hub_alone_stays_period() -> None:
    """Pure net.art HTML (no runtime plugin): the hub IS the only contributor → keep windows-xp."""
    base, _ = _pick_base_vm(_mods("web_html"))
    assert base == "windows-xp"


def test_base_vm_period_plugin_under_hub_stays_windows_xp() -> None:
    """web_html + flash (period any-browser): must stay windows-xp (period browser+plugin) — the
    hub-defer must NOT flip a period work to any-browser."""
    base, conflict = _pick_base_vm(_mods("web_html", "flash"))
    assert base == "windows-xp"
    assert conflict is False


def test_base_vm_multiplatform_extension_flags_conflict() -> None:
    """Olwimpics shape: chrome(modern-browser) + firefox XUL(windows-xp) + safari(osx-legacy) — a
    genuine multi-platform work → pick the modern primary AND flag the conflict for the conservator.
    Crucially osx-legacy must NOT be read as classic Mac (mac-os-9)."""
    base, conflict = _pick_base_vm(
        _mods("web_html", "modern_web", "firefox_extension", "safari_extension")
    )
    assert base == "modern-browser"
    assert conflict is True
    assert base != "mac-os-9"


# ---------------------------------------------------------------------------
# period metadata (context.year) drives the ERA — the module owns the PLATFORM
# ---------------------------------------------------------------------------

from autopsy.domain.context import seed_context  # noqa: E402
from autopsy.domain.graph import _era_base_vm, _project_base_vm  # noqa: E402
from autopsy.domain.model import Confidence, Finding, JobContext, Layer  # noqa: E402


def _browser_kb(year: str | None = None, host_os: str | None = None) -> IntakeReport:
    """A kb whose dispatch already emitted a browser (modern_web) runtime finding."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="modern_web",
            detail={"module_id": "modern_web", "base_vm": "modern-browser"},
            evidence="dispatch",
            source_tool="dispatch",
            confidence=Confidence.HIGH,
        )
    )
    seed_context(kb, JobContext(year=year, host_os=host_os))
    return kb


def test_year_metadata_drives_period_over_module_default() -> None:
    """A 2011 Chrome-extension work (module default modern-browser) + year=2011 → a PERIOD base
    (windows-7), because the conservator's period prior beats the module era default."""
    kb = _browser_kb(year="2011")
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-7"
    assert "period metadata" in (kb.layers.host.base_vm_rationale or "")


def test_no_year_falls_back_to_module_default() -> None:
    """No period metadata → the module's era_os_hint default stands (modern-browser)."""
    kb = _browser_kb(year=None)
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "modern-browser"


def test_year_does_not_override_explicit_human_base_os() -> None:
    """An explicit conservator host_os is a stronger prior than the year band — it is kept."""
    kb = _browser_kb(year="2011", host_os="windows-xp")
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-xp"


def test_year_range_takes_earliest() -> None:
    """A range like '2004-2008' bands off the EARLIEST (authoring) year (2004 → windows-xp)."""
    kb = _browser_kb(year="2004-2008")
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-xp"


def test_era_bands() -> None:
    """The platform x year bands (DESIGN §9.1)."""
    assert _era_base_vm("browser", 2020) == "modern-browser"
    assert _era_base_vm("browser", 2011) == "windows-7"
    assert _era_base_vm("browser", 2004) == "windows-xp"
    assert _era_base_vm("browser", 1999) == "windows-98"
    assert _era_base_vm("windows", 1994) == "windows-3.1"
    assert _era_base_vm("windows", 1998) == "windows-98"
    assert _era_base_vm("windows", 2003) == "windows-xp"
    assert _era_base_vm("windows", 2012) == "windows-7"
    assert _era_base_vm("mac", 1999) == "mac-os-9"
    assert _era_base_vm("osx", 2012) == "osx-legacy"
    assert _era_base_vm("dos", 1993) == "dosbox"


# ---------------------------------------------------------------------------
# generic-container magic gating — a bare archive must NOT false-fire a runtime
# (corpus-surfaced: .tgz→vrml_x3d, .zip→java, .bin→classic_mac at HIGH/MEDIUM)
# ---------------------------------------------------------------------------

import gzip as _gzip  # noqa: E402
import struct as _struct  # noqa: E402
import zipfile as _zipfile  # noqa: E402


def _dispatch_ids(tmp_path: Path, kb: IntakeReport, name: str, data: bytes) -> set[str]:
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return set(dispatch(_members(tmp_path), kb).module_ids)


def test_bare_zip_does_not_fire_java(tmp_path: Path, kb: IntakeReport) -> None:
    """A plain ZIP (PK magic) is NOT a JAR — java must not fire without a manifest/.class member."""
    buf = __import__("io").BytesIO()
    with _zipfile.ZipFile(buf, "w") as z:
        z.writestr("assets/readme.txt", "hello")
    assert "java" not in _dispatch_ids(tmp_path, kb, "extension.zip", buf.getvalue())


def test_jar_still_fires_java(tmp_path: Path, kb: IntakeReport) -> None:
    """A real JAR (META-INF/MANIFEST.MF) still fires java."""
    buf = __import__("io").BytesIO()
    with _zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: App\n")
        z.writestr("App.class", b"\xca\xfe\xba\xbe")
    assert "java" in _dispatch_ids(tmp_path, kb, "app.jar", buf.getvalue())


def test_bare_gzip_tgz_does_not_fire_vrml(tmp_path: Path, kb: IntakeReport) -> None:
    """A gzip tarball / gzipped-XML (.tgz/.dia) is NOT VRML — vrml_x3d must not fire on raw gzip."""
    assert "vrml_x3d" not in _dispatch_ids(
        tmp_path, kb, "bundle.tgz", _gzip.compress(b"just some tar-ish bytes " * 10)
    )


def test_wrz_gzipped_vrml_still_fires(tmp_path: Path, kb: IntakeReport) -> None:
    """A .wrz whose plaintext is #VRML still fires vrml_x3d."""
    assert "vrml_x3d" in _dispatch_ids(
        tmp_path, kb, "scene.wrz", _gzip.compress(b"#VRML V2.0 utf8\nShape {}\n")
    )


def test_bare_bin_does_not_fire_classic_mac(tmp_path: Path, kb: IntakeReport) -> None:
    """A generic .bin (e.g. a TensorFlow weights blob) must NOT fire classic_mac."""
    assert "classic_mac" not in _dispatch_ids(
        tmp_path, kb, "model/weights.bin", _struct.pack("<8f", *range(8))
    )


def test_macbinary_iii_still_fires_classic_mac(tmp_path: Path, kb: IntakeReport) -> None:
    """A real MacBinary III file (mBIN signature at offset 102) still fires classic_mac."""
    data = bytearray(128)
    data[102:106] = b"mBIN"
    assert "classic_mac" in _dispatch_ids(tmp_path, kb, "old.bin", bytes(data))
