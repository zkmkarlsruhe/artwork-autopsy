"""Fixture-based tests for the authoritative deterministic ``entry_point`` resolver.

Covers the precedence chain (DESIGN §3 / Part B #2: deterministic OWNS the entry point) and the
authority stamping (``DETERMINISTIC`` for a manifest/header, ``LLM_FALLBACK`` for the heuristic
guess). Tests skip gracefully when the binary parser (``LIEF``) is absent.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import Authority, Confidence, IntakeReport, Layer, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.entry_point import entry_point
from tests.test_mac_resource import _build_resource_fork  # proven classic-Mac fork builder


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="job-ep", source=SourceInfo(key="local", filename="art.zip"))


def _only(findings: list, kb: IntakeReport) -> dict:
    """Assert exactly one entry-point finding and return its resolved EntryPoint dump."""
    eps = [f for f in findings if f.kind == "entry-point"]
    assert len(eps) == 1
    f = eps[0]
    assert f.layer is Layer.GUEST
    return f.detail["entry_point"]


def test_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    assert "entry_point" in {s.name for s in REGISTRY.all()}
    assert 1 in REGISTRY.get("entry_point").phases


def test_autorun_inf_wins(tmp_path: Path, kb: IntakeReport) -> None:
    """autorun.inf open= is the highest-authority source (DESIGN §4)."""
    (tmp_path / "autorun.inf").write_text("[autorun]\nopen=PLAY.exe /fullscreen\nicon=p.ico\n")
    (tmp_path / "PLAY.exe").write_bytes(b"MZ\x90\x00 not a real PE")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "PLAY.exe"
    assert ep["kind"] == "windows-autorun"
    assert ep["authority"] == Authority.DETERMINISTIC.value
    assert ep["confidence"] == Confidence.HIGH.value


def test_shellexecute_variant(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "autorun.inf").write_text("[autorun]\nshellexecute=run\\start.bat\n")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "run/start.bat"
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_installer_source_exe_excluded_with_its_unpacked_tree(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """wrapped-director installer-trap: when a ``*.exe.unpacked/`` tree is auto-opaque, the SOURCE installer
    ``.exe`` beside it is excluded too — so the resolver reaches the real artwork (a Director cast)
    instead of electing the raw ``Shockwave_Installer_Full….exe`` or the ``SWDNLD.EXE`` stub inside."""
    dl = tmp_path / "Downloads"
    (dl / "Shockwave_Installer_Full.exe.unpacked" / "$PLUGINSDIR").mkdir(parents=True)
    (dl / "Shockwave_Installer_Full.exe.unpacked" / "$PLUGINSDIR" / "System.dll").write_bytes(
        b"MZ x"
    )
    (dl / "Shockwave_Installer_Full.exe.unpacked" / "SWDNLD.EXE").write_bytes(
        b"MZ\x90\x00 downloader"
    )
    (dl / "Shockwave_Installer_Full.exe").write_bytes(b"MZ\x90\x00 installer stub")
    (tmp_path / "wrapped_slower01.dir").write_bytes(b"RIFX\x00\x00\x00\x00 director cast")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"].endswith("wrapped_slower01.dir")
    assert ep["kind"] == "director-movie"


def test_jar_main_class(tmp_path: Path, kb: IntakeReport) -> None:
    jar = tmp_path / "app.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: com.example.Main\r\n",
        )
        zf.writestr("com/example/Main.class", b"\xca\xfe\xba\xbe")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "app.jar"
    assert ep["kind"] == "jar"
    assert "com.example.Main" in ep["evidence"]
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_vendored_lib_jar_never_elected(tmp_path: Path, kb: IntakeReport) -> None:
    """bundled-java-app regression: a version-named library jar in ``lib/`` (byte-buddy-1.15.11.jar)
    that happens to carry its OWN Main-Class must not win the entry over the artist's app jar."""
    lib = tmp_path / "lib"
    lib.mkdir()
    # A vendored dependency artifact that DOES declare a Main-Class (byte-buddy-agent-style).
    vend = lib / "byte-buddy-1.15.11.jar"
    with zipfile.ZipFile(vend, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: net.bytebuddy.agent.Installer\r\n",
        )
        zf.writestr("net/bytebuddy/agent/Installer.class", b"\xca\xfe\xba\xbe")
    # The artist's own jar (no version suffix, at the bundle root).
    app = tmp_path / "BundledJavaApp.jar"
    with zipfile.ZipFile(app, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: net.boxc.browser.ui.BundledJavaApp\r\n",
        )
        zf.writestr("net/boxc/browser/ui/BundledJavaApp.class", b"\xca\xfe\xba\xbe")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "BundledJavaApp.jar"
    assert "BundledJavaApp" in ep["evidence"]


def test_content_signal_excludes_library_jar_with_innocuous_name(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """The SIGNAL system, not a filename/position guess: a library whose FILENAME gives nothing away
    (``helper.jar`` — ``is_library_artifact_name`` is False) but that SELF-DECLARES a Maven coordinate
    is still struck from entry candidacy, so the artist's own jar wins. This is the case the ``lib/``
    position rule and the version-name rule both miss — only the content signal catches it."""
    # third-party lib with an innocuous name but an embedded Maven descriptor; sorts BEFORE the app jar,
    # so without the content signal its Main-Class would win.
    libj = tmp_path / "helper.jar"
    with zipfile.ZipFile(libj, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: com.vendor.Helper\r\n"
        )
        zf.writestr("META-INF/maven/com.vendor/helper/pom.properties", "groupId=com.vendor\n")
        zf.writestr("com/vendor/Helper.class", b"\xca\xfe\xba\xbe")
    # the artist's own jar — no coordinate, no vendor manifest.
    app = tmp_path / "MyWork.jar"
    with zipfile.ZipFile(app, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: art.MyWork\r\n")
        zf.writestr("art/MyWork.class", b"\xca\xfe\xba\xbe")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "MyWork.jar"
    assert "MyWork" in ep["evidence"]


def test_content_library_never_elected_last_resort_jpackage(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """jpackage regression (a Java work): the artist's app jar has NO ``Main-Class`` (jpackage records
    the main class in ``bin/<Name>.cfg``, not the jar manifest), so the ONLY runnable jar is a bundled
    library (byte-buddy, foreign Maven coordinate + its own Main-Class). A content-identified library must
    NOT be elected even as a last resort — resolution falls through to the ``bin/`` launcher instead."""
    lib = tmp_path / "lib"
    lib.mkdir()
    bb = lib / "byte-buddy-1.15.11.jar"
    with zipfile.ZipFile(bb, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: net.bytebuddy.agent.Installer\r\n",
        )
        zf.writestr(
            "META-INF/maven/net.bytebuddy/byte-buddy/pom.properties", "groupId=net.bytebuddy\n"
        )
    app = lib / "MyWork-1.0.jar"  # artist's jpackage main jar: no Main-Class, no coordinate
    with zipfile.ZipFile(app, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
        zf.writestr("art/MyWork.class", b"\xca\xfe\xba\xbe")
    binp = tmp_path / "bin"
    binp.mkdir()
    launcher = binp / "MyWork"
    launcher.write_text("#!/bin/sh\nexec java -jar ../lib/MyWork-1.0.jar\n")
    launcher.chmod(0o755)
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert "byte-buddy" not in ep["path"]  # the library is NEVER the entry, even last-resort


def test_entry_point_skips_unpacked_member_targets(tmp_path: Path, kb: IntakeReport) -> None:
    """Whole-bundle resolver: the phase-1 dispatcher calls this per-member too, but a target INSIDE a
    ``*.unpacked`` tree (a member) must be SKIPPED — else a lib jar self-nominates from its ``lib/``
    context (byte-buddy became the entry that way). Only the bundle/archive target resolves."""
    member = tmp_path / "bundle.zip.unpacked" / "lib" / "byte-buddy-1.15.11.jar"
    member.parent.mkdir(parents=True)
    with zipfile.ZipFile(member, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: net.bytebuddy.agent.Installer\r\n",
        )
    assert entry_point(str(member), kb) == []


def test_root_level_library_jar_deferred_to_authored(tmp_path: Path, kb: IntakeReport) -> None:
    """Location-INDEPENDENT guard: a version-named library jar sitting LOOSE at the bundle root (no
    ``lib/`` dir, so ``is_vendored_artifact`` does not fire) that carries a runnable Main-Class must
    STILL lose the entry to the artist's own ``Work.jar``. The byte-buddy-entry fix, generalised."""
    vend = tmp_path / "byte-buddy-1.15.11.jar"  # loose at the root, no lib/ dir
    with zipfile.ZipFile(vend, "w") as zf:
        zf.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\r\nMain-Class: net.bytebuddy.agent.Installer\r\n",
        )
        zf.writestr("net/bytebuddy/agent/Installer.class", b"\xca\xfe\xba\xbe")
    app = tmp_path / "Work.jar"  # authored: no version token
    with zipfile.ZipFile(app, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: com.art.Main\r\n")
        zf.writestr("com/art/Main.class", b"\xca\xfe\xba\xbe")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "Work.jar"


def test_lone_library_jar_still_kept_as_last_resort(tmp_path: Path, kb: IntakeReport) -> None:
    """A work delivered AS a single runnable versioned jar (the only launchable jar) is not dropped —
    the deferral keeps a library-looking jar when nothing authored outranks it (no regression)."""
    jar = tmp_path / "runner-2.3.4.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: com.x.Run\r\n")
        zf.writestr("com/x/Run.class", b"\xca\xfe\xba\xbe")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "runner-2.3.4.jar"
    assert ep["kind"] == "jar"


def test_vendored_detector_conservative() -> None:
    """The detector is precise: version-named jar UNDER a lib dir is vendored; a work's own
    version-named jar at the root is NOT (no lib parent)."""
    from autopsy.domain.scoping import is_vendored_artifact

    assert is_vendored_artifact("lib/byte-buddy-1.15.11.jar")
    assert is_vendored_artifact("libs/selenium-java-4.28.0.jar")
    assert is_vendored_artifact("app/deps/netty-4.1.100.Final.so")
    # NOT vendored — no lib-ish parent dir, or no version suffix.
    assert not is_vendored_artifact("BundledJavaApp.jar")
    assert not is_vendored_artifact("mywork-1.0.jar")  # root-level, but no lib dir
    assert not is_vendored_artifact("lib/plugin.jar")  # in lib/ but unversioned
    assert not is_vendored_artifact("data/score-2001.txt")  # not an artifact ext


def test_package_json_main(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "package.json").write_text('{"name": "art", "main": "src/index.js"}')
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "index.js").write_text("// entry")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "src/index.js"
    assert ep["kind"] == "node-package"
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_desktop_exec(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "art.desktop").write_text(
        "[Desktop Entry]\nType=Application\nExec=mygame --opt %f\n"
    )
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "mygame"
    assert ep["kind"] == "desktop-exec"
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_elf_e_entry(tmp_path: Path, kb: IntakeReport) -> None:
    """ELF e_entry is read straight from the 64-bit header (no LIEF needed)."""
    # Minimal ELF64 LE header: magic, class=2, data=1, ... e_type=ET_EXEC, e_entry=0x401000.
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # 64-bit
    hdr[5] = 1  # little-endian
    hdr[16:18] = struct.pack("<H", 2)  # e_type = ET_EXEC
    hdr[24:32] = struct.pack("<Q", 0x401000)  # e_entry
    (tmp_path / "game.elf").write_bytes(bytes(hdr))
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "game.elf"
    assert ep["kind"] == "elf-executable"
    assert "0x401000" in ep["evidence"]
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_pe_address_of_entry_point(tmp_path: Path, kb: IntakeReport) -> None:
    """PE AddressOfEntryPoint via LIEF — skip gracefully if LIEF or a fixture is unavailable."""
    lief = pytest.importorskip("lief")
    # Craft raw PE bytes and confirm LIEF can parse them.
    pe_bytes = _minimal_pe()
    try:
        if lief.PE.parse(list(pe_bytes)) is None:  # sanity: parseable
            raise ValueError("unparseable")
    except Exception:  # pragma: no cover - environment-dependent
        pytest.skip("could not construct a parseable minimal PE in this environment")
    (tmp_path / "PLAY.exe").write_bytes(pe_bytes)
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "PLAY.exe"
    assert ep["authority"] == Authority.DETERMINISTIC.value
    assert ep["kind"].startswith("windows")


def test_fallback_is_llm_eligible(tmp_path: Path, kb: IntakeReport) -> None:
    """No manifest/header → the largest-executable GUESS is stamped LLM_FALLBACK (DESIGN §3)."""
    small = tmp_path / "small.exe"
    big = tmp_path / "big.exe"
    small.write_bytes(b"\x00" * 10)  # not a real PE → no deterministic resolver fires
    big.write_bytes(b"\x00" * 5000)
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "big.exe"
    assert ep["authority"] == Authority.LLM_FALLBACK.value
    assert ep["confidence"] == Confidence.LOW.value


def test_precedence_autorun_over_jar(tmp_path: Path, kb: IntakeReport) -> None:
    """When several sources exist, autorun.inf (higher precedence) wins over a JAR."""
    (tmp_path / "autorun.inf").write_text("[autorun]\nopen=LAUNCH.exe\n")
    jar = tmp_path / "app.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Main-Class: Other\r\n")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "LAUNCH.exe"
    assert ep["kind"] == "windows-autorun"


def test_web_fronted_flash_defers_to_html_index(tmp_path: Path, kb: IntakeReport) -> None:
    """A web-fronted work (index.html + frameset) with bundled .swf ASSETS resolves to the HTML index,
    NOT a .swf. Regression for a Flash net-art work: a bundled .swf audio asset (one of several) wrongly won over
    index.html, rooting reachability at an asset that references nothing → the whole frameset→JS→plugin
    graph was orphaned. The movie is an embedded asset; the HTML page is the entry."""
    (tmp_path / "index.html").write_text(
        "<html><body><a href='eat_me.html'>Begin</a></body></html>"
    )
    (tmp_path / "eat_me.html").write_text(
        "<frameset rows='60,*'><frame src='parser.html'></frameset>"
    )
    (tmp_path / "parser.html").write_text("<html><script src='parser.js'></script></html>")
    (tmp_path / "audio1.swf").write_bytes(b"CWS\x06 flash audio asset")
    (tmp_path / "audio2.swf").write_bytes(b"FWS\x06 flash audio asset")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "index.html"
    assert ep["kind"] in ("web-page", "web-applet-host")


def test_bare_flash_movie_still_entry_without_web_host(tmp_path: Path, kb: IntakeReport) -> None:
    """With NO web host (no index.*, no frameset), a bare .swf remains the entry — the defer only
    fires for a web-fronted work, so a standalone Flash movie still resolves correctly."""
    (tmp_path / "movie.swf").write_bytes(b"CWS\x06 a standalone flash movie")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "movie.swf"
    assert ep["kind"] == "flash-movie"


def test_empty_workspace_returns_nothing(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "readme.txt").write_text("just a text file")
    assert entry_point(str(tmp_path), kb) == []


def _minimal_pe() -> bytes:
    """Construct a tiny but structurally-valid PE32 with AddressOfEntryPoint set."""
    # DOS header (64 bytes): 'MZ' + e_lfanew at 0x3C pointing to the PE header.
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    pe_offset = 64
    struct.pack_into("<I", dos, 0x3C, pe_offset)

    # PE signature.
    sig = b"PE\x00\x00"
    # COFF FILE_HEADER: Machine=0x14c (i386), 1 section, no timestamp,
    # ptr_to_symtab=0, num_syms=0, SizeOfOptionalHeader=0xE0, Characteristics=0x102 (exe, 32-bit).
    size_opt = 0xE0
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, size_opt, 0x102)

    # OPTIONAL_HEADER (PE32). AddressOfEntryPoint = 0x1000, Subsystem = 2 (GUI).
    opt = bytearray(size_opt)
    struct.pack_into("<H", opt, 0, 0x10B)  # Magic = PE32
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 2)  # Subsystem = GUI
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    # One section header (40 bytes): '.text', minimal.
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<I", section, 8, 0x1000)  # VirtualSize
    struct.pack_into("<I", section, 12, 0x1000)  # VirtualAddress
    struct.pack_into("<I", section, 16, 0x200)  # SizeOfRawData
    struct.pack_into("<I", section, 20, 0x200)  # PointerToRawData

    return bytes(dos) + sig + file_header + bytes(opt) + bytes(section)


def test_from_mac_app_resolves_ppc_application(kb: IntakeReport, tmp_path: Path) -> None:
    """A classic-Mac PPC app (data fork + .rsrc with a cfrg resource) resolves as the entry point.

    Regression for the classic-Mac Director projector case: a Mac work has no PE/ELF/JAR header, so it used to come out
    'Unresolved bundle'. ``_from_mac_app`` now reads the resource fork and points the entry at the
    data-fork file, DETERMINISTIC authority.
    """
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "THEWORK").write_bytes(b"data fork bytes")  # the launchable data fork
    (unpacked / "THEWORK.rsrc").write_bytes(_build_resource_fork([b"cfrg", b"vers"]))  # PPC fork

    findings = entry_point(str(tmp_path / "art.zip"), kb)
    ep = [f for f in findings if f.kind == "entry-point"]
    assert len(ep) == 1
    resolved = ep[0].detail["entry_point"]
    assert resolved["path"] == "THEWORK"  # the data fork, NOT the .rsrc sidecar
    assert resolved["kind"] == "classic-mac-app"
    assert resolved["authority"] == Authority.DETERMINISTIC


def test_from_mac_app_ignores_non_mac_tree(kb: IntakeReport, tmp_path: Path) -> None:
    """A tree with no Mac carrier does not spuriously resolve a classic-mac entry point."""
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "readme.txt").write_bytes(b"just text")
    findings = entry_point(str(tmp_path / "art.zip"), kb)
    ep = [f for f in findings if f.kind == "entry-point"]
    # either no deterministic entry point, or a low-authority heuristic guess — never classic-mac
    assert all(f.detail["entry_point"]["kind"] != "classic-mac-app" for f in ep)


def test_from_director_movie(kb: IntakeReport, tmp_path: Path) -> None:
    """A bare Director movie (RIFX magic / .dcr) resolves as the entry when no projector wraps it."""
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "start.dcr").write_bytes(b"XFIR" + b"\x00" * 40)  # Director little-endian magic
    ep = _only(entry_point(str(tmp_path / "art.zip"), kb), kb)
    assert ep["path"] == "start.dcr" and ep["kind"] == "director-movie"
    assert ep["authority"] == Authority.DETERMINISTIC.value


def test_from_flash_movie(kb: IntakeReport, tmp_path: Path) -> None:
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "piece.swf").write_bytes(b"CWS\x08" + b"\x00" * 40)  # zlib-compressed SWF
    ep = entry_point(str(tmp_path / "art.zip"), kb)[0].detail["entry_point"]
    assert ep["path"] == "piece.swf" and ep["kind"] == "flash-movie"


def test_from_browser_extension_manifest(kb: IntakeReport, tmp_path: Path) -> None:
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "manifest.json").write_text('{"manifest_version": 2, "name": "x", "version": "1"}')
    ep = entry_point(str(tmp_path / "art.zip"), kb)[0].detail["entry_point"]
    assert ep["kind"] == "browser-extension" and ep["path"] == "manifest.json"


def test_console_rom_needs_its_header(kb: IntakeReport, tmp_path: Path) -> None:
    """A Markdown README.md is no Mega Drive ROM: an extension repo resolves to its manifest, and a
    lone ``.md``/``.gb`` without the cartridge header is not a ROM. The SEGA @0x100 header decides."""
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "README.md").write_text("# An extension\n" + "text " * 100)
    (unpacked / "ext").mkdir()
    (unpacked / "ext" / "manifest.json").write_text('{"manifest_version": 2, "name": "x"}')
    ep = entry_point(str(tmp_path / "art.zip"), kb)[0].detail["entry_point"]
    assert ep["kind"] == "browser-extension" and ep["path"] == "ext/manifest.json"

    (unpacked / "ext" / "manifest.json").unlink()
    (unpacked / "game.gb").write_bytes(b"\x00" * 0x200)  # no Nintendo logo @0x104
    eps = entry_point(str(tmp_path / "art.zip"), kb)
    assert not any((f.detail.get("entry_point") or {}).get("kind") == "console-rom" for f in eps)

    (unpacked / "cart.md").write_bytes(b"\x00" * 0x100 + b"SEGA MEGA DRIVE " + b"\x00" * 0x100)
    ep = entry_point(str(tmp_path / "art.zip"), kb)[0].detail["entry_point"]
    assert ep["kind"] == "console-rom" and ep["path"] == "cart.md"


def test_from_web_index_applet_host(kb: IntakeReport, tmp_path: Path) -> None:
    unpacked = tmp_path / "art.zip.unpacked"
    unpacked.mkdir()
    (unpacked / "index.html").write_text(
        '<html><body><applet code="Art" archive="a.jar"></applet></body></html>'
    )
    (unpacked / "readme.htm").write_text("<html>notes</html>")
    ep = entry_point(str(tmp_path / "art.zip"), kb)[0].detail["entry_point"]
    assert ep["path"] == "index.html" and ep["kind"] == "web-applet-host"


def test_own_analysis_output_never_becomes_entry_point(tmp_path: Path) -> None:
    """A prior run's ``analysis/`` output (persisted decompile trees, report.html) sits in the
    workspace — it must never win the entry-point pick over the artwork's own files."""
    ws = tmp_path
    # The analysis output sits SHALLOWER than the artwork member — without the cruft filter the
    # shallowest-first pick would choose our own output.
    art = ws / "work.zip.unpacked" / "deep" / "nested" / "bundle"
    art.mkdir(parents=True)
    (art / "movie.dir").write_bytes(b"RIFX\x00\x00\x00\x08MV93")
    stale = ws / "analysis"
    stale.mkdir(parents=True)
    (stale / "movie_decompiled.dir").write_bytes(b"RIFX\x00\x00\x00\x08MV93")
    (stale / "report.html").write_text("<!doctype html><html></html>")
    out = entry_point(str(ws), context={})
    ep = next(f for f in out if f.kind == "entry-point")
    path = ep.detail["entry_point"]["path"]
    assert "analysis" not in path.split("/")
    assert path.endswith("movie.dir")


def test_entry_skips_candidate_inside_bundled_runtime(tmp_path: Path, kb: IntakeReport) -> None:
    """A JAR with a Main-Class INSIDE a bundled MRJ/JRE runtime must NOT be elected as the entry —
    the bundled-MRJ/SunSphereMRJ.jar fix (the runtime is an opaque dependency subtree, domain.scoping)."""
    root = tmp_path / "art.zip.unpacked"
    mrj = root / "_w_" / "MRJ Install" / "Parts" / "Mac OS Runtime For Java" / "Applets" / "Sun"
    mrj.mkdir(parents=True)
    with zipfile.ZipFile(
        mrj / "SunSphereMRJ.jar", "w"
    ) as z:  # a runnable applet INSIDE the runtime
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: SunSphere\n")
    (root / "_w_" / "readme.txt").write_text("about the work")
    findings = entry_point(str(tmp_path / "art.zip"), kb)
    eps = [f for f in findings if f.kind == "entry-point"]
    # the demo applet in the runtime is excluded → no deterministic entry (honest), never the demo
    assert not eps or "SunSphereMRJ" not in eps[0].detail["entry_point"]["path"]


def test_interpreted_script_is_entry(tmp_path: Path, kb: IntakeReport) -> None:
    """A bare Perl/shell/etc. script IS the work (runme.org net.art) — resolved as the entry."""
    (tmp_path / "forkbomb.pl").write_text("#!/usr/bin/perl\nfork while fork;\n")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "forkbomb.pl"
    assert ep["kind"] == "interpreted-script"


def test_web_host_beats_backend_script(tmp_path: Path, kb: IntakeReport) -> None:
    """A .php/.cgi backend beside an index.html is NOT the entry — the HTML page is."""
    (tmp_path / "index.html").write_text("<html><body>hi</body></html>")
    (tmp_path / "submit.php").write_text("<?php shell_exec('x'); ?>")
    ep = _only(entry_point(str(tmp_path), kb), kb)
    assert ep["path"] == "index.html"
    assert ep["kind"] != "interpreted-script"


def test_an_analyst_entry_keeps_no_jail_label() -> None:
    """The analyst addresses members as ``unpacked:<path>``; the record keeps the member path."""
    from autopsy.domain.model import EntryPoint

    ep = EntryPoint(
        path="unpacked:ext/x.zip.unpacked/manifest.json",
        kind="browser-extension",
        authority=Authority.LLM_FALLBACK,
        evidence="analyst",
    )
    assert ep.path == "ext/x.zip.unpacked/manifest.json"
