"""Mac OS X native code (``macosx_native``): Mach-O detection, FAT-vs-Java disambiguation, bundle
manifests (XML + binary Info.plist), host-loaded vs launched entry points, Windows ``.scr``/``.msi``
on the same hybrid disc, and the base-VM pick from slices instead of carrier evidence.

Every fixture is synthetic and built here (Mach-O headers with ``struct``, plists with ``plistlib``).
"""

from __future__ import annotations

import plistlib
import struct
from pathlib import Path

import pytest

from autopsy.domain.graph import _project_base_vm
from autopsy.domain.graph.build import build_run_graph
from autopsy.domain.macho import macho_kind
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.phases.static import _tool_applies
from autopsy.domain.runtime_graph import NodeRole
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.routing import build_routing_deep_reader
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import dispatch
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.binary_parse import binary_parse
from autopsy.static.tools.entry_point import entry_point
from autopsy.static.tools.macos_bundle import macos_bundle, read_bundle
from autopsy.static.tools.unpack import installer_kind

_CPU_PPC, _CPU_X86, _CPU_X86_64 = 18, 7, 0x01000007
_MH_EXECUTE, _MH_BUNDLE = 2, 8


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))


def _thin(cpu: int, *, filetype: int = _MH_BUNDLE, min_os: tuple[int, int] | None = None) -> bytes:
    """A thin Mach-O header (+ one LC_VERSION_MIN_MACOSX when ``min_os``). PPC is big-endian."""
    big = cpu == _CPU_PPC
    end = ">" if big else "<"
    bits64 = bool(cpu & 0x01000000)
    lc = b""
    if min_os is not None:
        lc = struct.pack(end + "IIII", 0x24, 16, (min_os[0] << 16) | (min_os[1] << 8), 0)
    magic = 0xFEEDFACF if bits64 else 0xFEEDFACE
    hdr = struct.pack(end + "IiiIIII", magic, cpu, 0, filetype, 1 if lc else 0, len(lc), 0)
    return hdr + (b"\0" * 4 if bits64 else b"") + lc


def _fat(*slices: tuple[int, bytes], magic: int = 0xCAFEBABE) -> bytes:
    """A FAT/universal wrapper (big-endian header + fat_arch table, slices page-aligned)."""
    head = struct.pack(">II", magic, len(slices))
    table, body, off = b"", b"", 4096
    for cpu, blob in slices:
        table += struct.pack(">iiIII", cpu, 0, off + len(body), len(blob), 12)
        body += blob + b"\0" * (-len(blob) % 4096)
    hdr = head + table
    return hdr + b"\0" * (off - len(hdr)) + body


def _java_class(major: int = 49) -> bytes:
    return b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, major) + b"\0" * 32


def _saver(root: Path, *, binary_plist: bool = False, exe: bytes | None = None) -> Path:
    """``root/osx/Demo.saver`` — a host-loaded screen-saver bundle with its Mach-O executable."""
    contents = root / "osx" / "Demo.saver" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "Demo").write_bytes(exe or _thin(_CPU_PPC))
    info = {
        "CFBundleExecutable": "Demo",
        "CFBundleIdentifier": "org.example.demo",
        "CFBundlePackageType": "BNDL",
        "NSPrincipalClass": "DemoView",
    }
    fmt = plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML
    (contents / "Info.plist").write_bytes(plistlib.dumps(info, fmt=fmt))
    return contents


def _members(root: Path) -> list[tuple[str, str]]:
    return [(p.relative_to(root).as_posix(), str(p)) for p in root.rglob("*") if p.is_file()]


# --------------------------------------------------------------------------- detection


def test_macho_kind_thin_fat_and_java() -> None:
    assert macho_kind(_thin(_CPU_PPC)) == "thin"
    assert macho_kind(_thin(_CPU_X86_64)) == "thin"
    assert macho_kind(_fat((_CPU_PPC, _thin(_CPU_PPC)))) == "fat"
    assert macho_kind(_fat((_CPU_PPC, _thin(_CPU_PPC)), magic=0xCAFEBABF)) == "fat"
    # FAT_CIGAM (byte-swapped header) carries a little-endian nfat_arch
    assert macho_kind(b"\xbe\xba\xfe\xca" + struct.pack("<I", 2)) == "fat"
    assert macho_kind(_java_class(45)) == ""
    assert macho_kind(b"\xca\xfe\xba\xbe" + struct.pack(">I", 25)) == ""  # neither side's range


@pytest.mark.parametrize(
    "blob",
    [_thin(_CPU_PPC), _thin(_CPU_X86_64), _fat((_CPU_PPC, _thin(_CPU_PPC)), (7, _thin(7)))],
)
def test_macho_dispatches_macosx_native_not_java(tmp_path: Path, kb: IntakeReport, blob) -> None:
    (tmp_path / "Exe").write_bytes(blob)
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["macosx_native"]
    rt = next(f for f in comp.findings if f.kind == "runtime")
    assert rt.confidence is Confidence.HIGH and rt.detail["basis"] == "magic"


def test_java_class_is_not_macho(tmp_path: Path, kb: IntakeReport) -> None:
    """The collision both ways: CAFEBABE + major 49 is Java, never a universal binary."""
    (tmp_path / "Main.class").write_bytes(_java_class(49))
    (tmp_path / "Odd").write_bytes(_java_class(49))  # no extension: the magic alone decides
    comp = dispatch(_members(tmp_path), kb)
    assert "macosx_native" not in comp.module_ids
    java = [f for f in comp.findings if f.kind == "runtime" and f.detail["module_id"] == "java"]
    assert java and java[0].detail["basis"] == "magic"


def test_fat_macho_is_not_java_magic(kb: IntakeReport) -> None:
    modules, _ = load_catalog()
    java = next(m for m in modules if m.id == "java")
    assert java.matches("Exe", _fat((_CPU_PPC, _thin(_CPU_PPC))), kb) is None


# --------------------------------------------------------------------------- routing


def test_extensionless_macho_reaches_binary_parse_and_native_reader(
    tmp_path: Path, kb: IntakeReport
) -> None:
    contents = _saver(tmp_path, exe=_fat((_CPU_PPC, _thin(_CPU_PPC)), (7, _thin(7))))
    exe = str(contents / "MacOS" / "Demo")
    spec = REGISTRY.get("binary_parse")
    assert _tool_applies(exe, spec.handles_ext, spec.handles_magic)
    cls = tmp_path / "A.class"
    cls.write_bytes(_java_class())
    assert binary_parse(str(cls), kb) == []  # shares the FAT prefix, rejected by nfat_arch

    kb.findings.extend(dispatch(_members(tmp_path), kb).findings)
    reader = build_routing_deep_reader(NullDeepReader())
    assert reader.route_runtime(exe, kb) == "native"
    # untagged (no runtime finding for this member): the magic alone keeps it on Ghidra
    assert reader.route_runtime(exe, IntakeReport(job_id="x", source=kb.source)) == "native"
    assert reader.route_runtime(str(cls), IntakeReport(job_id="x", source=kb.source)) != "native"


def test_extensionless_bundle_executable_is_a_binary_node(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    graph = build_run_graph(kb, tmp_path)
    node = graph.get("osx/Demo.saver/Contents/MacOS/Demo")
    assert node is not None and node.role is NodeRole.BINARY and node.important


def test_binary_parse_reports_slices_and_minimum_os(tmp_path: Path, kb: IntakeReport) -> None:
    exe = tmp_path / "Demo"
    exe.write_bytes(
        _fat((_CPU_PPC, _thin(_CPU_PPC, min_os=(10, 3))), (_CPU_X86, _thin(7, min_os=(10, 4))))
    )
    tc = next(f for f in binary_parse(str(exe), kb) if f.kind == "toolchain")
    assert tc.detail["format"] == "macho"
    assert tc.detail["arch"] == "ppc/i386"
    assert tc.detail["slices"] == [
        {"cpu": "ppc", "file_type": "bundle", "min_os": "10.3"},
        {"cpu": "i386", "file_type": "bundle", "min_os": "10.4"},
    ]


# --------------------------------------------------------------------------- bundles + entry


@pytest.mark.parametrize("binary_plist", [False, True])
def test_saver_bundle_is_host_loaded(tmp_path: Path, kb: IntakeReport, binary_plist: bool) -> None:
    contents = _saver(tmp_path, binary_plist=binary_plist)
    info = read_bundle(contents / "Info.plist")
    assert info is not None
    assert info["executable"] == "Demo.saver/Contents/MacOS/Demo"
    assert info["launch"] == "host-loaded" and "ScreenSaverEngine" in str(info["host"])
    assert info["principal_class"] == "DemoView"
    (finding,) = macos_bundle(str(contents / "Info.plist"), kb)
    assert finding.kind == "macos-bundle"

    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["path"] == "osx/Demo.saver/Contents/MacOS/Demo"
    assert ep.detail["kind"] == "macosx-hosted-bundle"
    assert "HOST-LOADED" in ep.evidence


def test_launched_app_wins_over_host_loaded_bundle(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    app = tmp_path / "Player.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "MacOS" / "Player").write_bytes(_thin(_CPU_PPC, filetype=_MH_EXECUTE))
    (app / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleExecutable": "Player", "CFBundlePackageType": "APPL"})
    )
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["path"] == "Player.app/Contents/MacOS/Player"
    assert ep.detail["kind"] == "macosx-app"


def test_bundle_manifest_rejects_traversal_and_garbage(tmp_path: Path) -> None:
    contents = tmp_path / "X.bundle" / "Contents"
    contents.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "../../evil"}))
    assert read_bundle(contents / "Info.plist") is None
    (contents / "Info.plist").write_bytes(b"<plist><dict><key>")
    assert read_bundle(contents / "Info.plist") is None


def _minimal_pe() -> bytes:
    """A tiny structurally valid PE32 GUI image (DOS header → PE → optional header → 1 section)."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    opt = bytearray(0xE0)
    for fmt, off, val in (
        ("<H", 0, 0x10B),
        ("<I", 16, 0x1000),
        ("<I", 28, 0x400000),
        ("<I", 32, 0x1000),
        ("<I", 36, 0x200),
        ("<I", 56, 0x2000),
        ("<I", 60, 0x200),
        ("<H", 68, 2),
        ("<I", 92, 16),
    ):
        struct.pack_into(fmt, opt, off, val)
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<IIII", section, 8, 0x1000, 0x1000, 0x200, 0x200)
    return bytes(dos) + b"PE\x00\x00" + file_header + bytes(opt) + bytes(section)


def test_windows_screensaver_entry(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "Demo.scr").write_bytes(_minimal_pe())
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["path"] == "Demo.scr"
    assert ep.detail["kind"] == "windows-screensaver"
    assert "/s" in ep.evidence and "/c" in ep.evidence and "/p" in ep.evidence
    assert any(f.kind == "toolchain" for f in binary_parse(str(tmp_path / "Demo.scr"), kb))


def test_msi_is_an_installer_only_with_its_suffix(tmp_path: Path) -> None:
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504
    (tmp_path / "setup.msi").write_bytes(ole)
    (tmp_path / "letter.doc").write_bytes(ole)
    assert installer_kind(tmp_path / "setup.msi") == "msi"
    assert installer_kind(tmp_path / "letter.doc") is None


# --------------------------------------------------------------------------- base VM


def _macho_kb(*slices: dict[str, object], entry_kind: str | None = None) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))
    kb.findings.append(
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary="Demo: MACHO binary",
            detail={
                "format": "macho",
                "arch": "ppc",
                "path": "/w/disc.iso.unpacked/A.saver/Contents/MacOS/Demo",
                "slices": list(slices),
            },
            evidence="test",
            source_tool="lief",
        )
    )
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="required runtime: Mac OS X native",
            detail={"module_id": "macosx_native", "base_vm": "osx-legacy"},
            evidence="test",
            source_tool="test",
        )
    )
    if entry_kind is not None:
        kb.entry_point = EntryPoint(
            path="x", kind=entry_kind, authority=Authority.DETERMINISTIC, evidence="t"
        )
    return kb


def _carrier(kb: IntakeReport) -> None:
    kb.findings.append(
        Finding(
            kind="fork-carrier",
            layer=Layer.HOST,
            summary="._Demo AppleDouble",
            detail={"carrier": "appledouble"},
            evidence="test",
            source_tool="mac_resource",
        )
    )


def test_ppc_macho_selects_ppc_os_x_not_os_9() -> None:
    """A Mach-O ppc slice is Mac OS X: AppleDouble carriers and arch=ppc never force Mac OS 9."""
    kb = _macho_kb({"cpu": "ppc", "file_type": "bundle", "min_os": None})
    _carrier(kb)
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"
    assert "ppc slice" in (kb.layers.host.base_vm_rationale or "")


def test_minimum_os_beyond_every_base_is_a_requirement_not_an_id() -> None:
    kb = _macho_kb({"cpu": "ppc", "file_type": "execute", "min_os": "10.5"})
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None
    assert "10.5" in (kb.layers.host.base_vm_rationale or "")


def test_plist_minimum_raises_the_slice_minimum() -> None:
    kb = _macho_kb({"cpu": "ppc", "file_type": "execute", "min_os": None})
    kb.findings.append(
        Finding(
            kind="macos-bundle",
            layer=Layer.GUEST,
            summary="b",
            detail={
                "min_os": "10.5.0",
                "executable_path": "/w/disc.iso.unpacked/A.saver/Contents/MacOS/Demo",
            },
            evidence="t",
            source_tool="macos_bundle",
        )
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None


def test_universal_binary_prefers_the_intel_slice() -> None:
    kb = _macho_kb(
        {"cpu": "ppc", "file_type": "execute", "min_os": "10.3"},
        {"cpu": "i386", "file_type": "execute", "min_os": "10.4"},
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "macos-10.6"


def test_hybrid_disc_follows_the_entry_platform() -> None:
    """Windows .scr + OS X .saver on one disc: the autorun entry is Windows, so the pick stays
    Windows and the OS X variant is named; an OS X entry flips it."""
    pe = Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary="Demo.scr: PE",
        detail={"format": "pe", "machine": 0x14C},
        evidence="t",
        source_tool="lief",
    )
    win = _macho_kb(
        {"cpu": "ppc", "file_type": "bundle", "min_os": None}, entry_kind="windows-autorun"
    )
    win.findings.append(pe)
    win.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="native_pe",
            detail={"module_id": "native_pe", "base_vm": "windows-xp"},
            evidence="t",
            source_tool="t",
        )
    )
    win.layers.host.base_os = "windows"
    _project_base_vm(win)
    assert win.layers.host.base_os == "windows-xp"
    assert "mac-os-x-tiger" in (win.layers.host.base_vm_rationale or "")

    mac = _macho_kb(
        {"cpu": "ppc", "file_type": "bundle", "min_os": None}, entry_kind="macosx-hosted-bundle"
    )
    mac.findings.append(pe)
    mac.layers.host.base_os = "windows"
    _project_base_vm(mac)
    assert mac.layers.host.base_os == "mac-os-x-tiger"


# --------------------------------------------------------------------------- hybrid-disc baseline faults


@pytest.mark.parametrize("disc", ["", "Disc.iso.unpacked/"])
def test_autorun_installer_is_an_install_step_not_the_entry(
    tmp_path: Path, kb: IntakeReport, disc: str
) -> None:
    """The disc root may sit below the bundle root (an unpacked ISO); autorun paths are disc-relative."""
    root = tmp_path / disc
    (root / "windows").mkdir(parents=True)
    (root / "autorun.inf").write_text("[autorun]\nshellexecute=windows\\Setup.msi\n")
    (root / "windows" / "Setup.msi").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504)
    (root / "windows" / "Demo.scr").write_bytes(_minimal_pe())
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["path"] == f"{disc}windows/Demo.scr"
    assert ep.detail["kind"] == "windows-screensaver"
    assert "install step" in ep.evidence and "Setup.msi" in ep.evidence


def test_autorun_installer_alone_stays_the_entry(tmp_path: Path, kb: IntakeReport) -> None:
    (tmp_path / "autorun.inf").write_text("[autorun]\nopen=Setup.msi\n")
    (tmp_path / "Setup.msi").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504)
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["kind"] == "windows-autorun"


def test_plist_doctype_is_not_a_network_endpoint(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    (tmp_path / "readme.txt").write_text("see http://example.org/demo for the project page")
    graph = build_run_graph(kb, tmp_path)
    net = {n.id for n in graph.nodes if n.role is NodeRole.NETWORK}
    assert not any("PropertyList" in u or "apple.com" in u for u in net)
    assert any("example.org" in u for u in net)


def test_wildcard_text_is_not_hypercard() -> None:
    from autopsy.readers.content_scan import _FINGERPRINTS

    hc = next(fp for fp in _FINGERPRINTS if fp.runtime_id == "hypercard")
    blob = "removefile: wildcardfilename may contain the '*' or '?' wildcards"
    assert not any(n in blob for n in hc.needles)


def test_bare_disk_image_carrier_is_not_classic_mac() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))
    kb.findings.append(
        Finding(
            kind="fork-carrier",
            layer=Layer.HOST,
            summary="resource-fork / disk-image carrier: disc.iso",
            detail={"path": "disc.iso", "macosx_cruft": False},
            evidence="t",
            source_tool="unpack",
        )
    )
    kb.structure.fork_carriers = ["disc.iso"]
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="native_pe",
            detail={"module_id": "native_pe", "base_vm": "windows-xp"},
            evidence="t",
            source_tool="t",
        )
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "windows-xp"


def test_content_scan_runtime_needles_ignore_common_words() -> None:
    from autopsy.readers.content_scan import _FINGERPRINTS

    blob = "initcommunity() failed; no such community! opportunity; extra: arguments"
    hits = {
        fp.runtime_id
        for fp in _FINGERPRINTS
        if fp.kind == "runtime" and any(n in blob for n in fp.needles)
    }
    assert not hits & {"unity", "director", "hypercard"}


def test_mac_os_x_label_is_not_classic_mac() -> None:
    from autopsy.domain.graph.projection import canon_runtime

    assert canon_runtime("Mac OS X native code (Mach-O app / bundle)") == "Mac OS X native"
    assert canon_runtime("macosx_native") == "Mac OS X native"
    assert canon_runtime("Classic Mac OS (forks / HyperCard / carriers)") == "Classic Mac OS"


def test_hfs_image_runtime_hit_does_not_block_the_os_x_pick() -> None:
    """classic_mac fires on an image's HFS+ volume signature — a carrier, not a classic executable —
    so the Mach-O player on that disc still decides the platform."""
    kb = _macho_kb({"cpu": "ppc", "file_type": "execute", "min_os": None})
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="classic_mac",
            detail={"module_id": "classic_mac", "base_vm": "mac-os-9"},
            evidence="t",
            source_tool="t",
            target_path="disc.iso",
        )
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"


def _toolchain(name: str, *slices: dict[str, object], path: str = "") -> Finding:
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: MACHO binary",
        detail={
            "from": name,
            "format": "macho",
            "path": path or f"/w/d.unpacked/{name}",
            "slices": list(slices),
        },
        evidence="t",
        source_tool="lief",
    )


def test_slices_are_alternatives_not_cumulative() -> None:
    """i386 >= 10.6 runs on the 10.6 base even though the x86_64 slice wants 10.7."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    kb.findings.append(
        _toolchain(
            "App",
            {"cpu": "x86_64", "file_type": "execute", "min_os": "10.7"},
            {"cpu": "i386", "file_type": "execute", "min_os": "10.6"},
        )
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "macos-10.6"


def test_an_unrelated_bundle_minimum_does_not_apply() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    kb.findings.append(_toolchain("Old", {"cpu": "ppc", "file_type": "execute", "min_os": "10.3"}))
    kb.findings.append(_toolchain("New", {"cpu": "arm64", "file_type": "execute", "min_os": None}))
    kb.findings.append(
        Finding(
            kind="macos-bundle",
            layer=Layer.GUEST,
            summary="b",
            detail={"executable_path": "/w/d.unpacked/New", "min_os": "11.0"},
            evidence="t",
            source_tool="macos_bundle",
        )
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"


def test_a_deterministic_non_mac_entry_keeps_the_platform() -> None:
    kb = _macho_kb(
        {"cpu": "ppc", "file_type": "execute", "min_os": None}, entry_kind="elf-executable"
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os != "mac-os-x-tiger"
    assert "Mac OS X code" in (kb.layers.host.base_vm_rationale or "")


def test_an_unsupported_entry_is_not_rescued_by_a_bundled_library() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    kb.findings.append(
        _toolchain(
            "App",
            {"cpu": "x86_64", "file_type": "execute", "min_os": "10.9"},
            path="/w/d.unpacked/App.app/Contents/MacOS/App",
        )
    )
    kb.findings.append(
        _toolchain(
            "libx.dylib",
            {"cpu": "x86_64", "file_type": "dylib", "min_os": "10.5"},
            path="/w/d.unpacked/App.app/Contents/Frameworks/libx.dylib",
        )
    )
    kb.entry_point = EntryPoint(
        path="App.app/Contents/MacOS/App",
        kind="macosx-app",
        authority=Authority.DETERMINISTIC,
        evidence="t",
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None
    assert "10.9" in (kb.layers.host.base_vm_rationale or "")


def test_same_basename_bundles_keep_their_own_minimum() -> None:
    """Two bundles both ship ``MacOS/Saver``; only B's manifest needs 10.7."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    for b, mn in (("A", None), ("B", "10.7")):
        exe = f"/w/d.unpacked/{b}.saver/Contents/MacOS/Saver"
        kb.findings.append(
            _toolchain("Saver", {"cpu": "ppc", "file_type": "bundle", "min_os": None}, path=exe)
        )
        kb.findings.append(
            Finding(
                kind="macos-bundle",
                layer=Layer.GUEST,
                summary=b,
                detail={"executable_path": exe, "min_os": mn},
                evidence="t",
                source_tool="macos_bundle",
            )
        )
    kb.entry_point = EntryPoint(
        path="A.saver/Contents/MacOS/Saver",
        kind="macosx-hosted-bundle",
        authority=Authority.DETERMINISTIC,
        evidence="t",
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"
    kb.entry_point = kb.entry_point.model_copy(update={"path": "B.saver/Contents/MacOS/Saver"})
    kb.layers.host.base_os = None
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None and "10.7" in (kb.layers.host.base_vm_rationale or "")


@pytest.mark.parametrize("order", [("two", "one"), ("one", "two")])
def test_identical_bundle_paths_on_two_nested_images_keep_their_own_minimum(
    order: tuple[str, str],
) -> None:
    """Two nested disc images both hold ``App.app/Contents/MacOS/App``; only disc two's manifest
    needs 10.9. Disc one's 10.4 must neither overwrite it nor stand in for the entry (keyed per
    OUTER-bundle path, the entry's nested-image prefix included), in either finding order."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    for disc in order:
        mn = {"one": "10.4", "two": "10.9"}[disc]
        exe = f"/w/d.zip.unpacked/{disc}.iso.unpacked/App.app/Contents/MacOS/App"
        kb.findings.append(
            _toolchain("App", {"cpu": "ppc", "file_type": "execute", "min_os": None}, path=exe)
        )
        kb.findings.append(
            Finding(
                kind="macos-bundle",
                layer=Layer.GUEST,
                summary=disc,
                detail={"executable_path": exe, "min_os": mn},
                evidence="t",
                source_tool="macos_bundle",
                target_path=exe,
            )
        )
    kb.entry_point = EntryPoint(
        path="two.iso.unpacked/App.app/Contents/MacOS/App",
        kind="macosx-app",
        authority=Authority.DETERMINISTIC,
        evidence="t",
    )
    _project_base_vm(kb)
    assert kb.layers.host.base_os is None and "10.9" in (kb.layers.host.base_vm_rationale or "")


@pytest.mark.parametrize(
    ("kind", "path", "installs"),
    [
        ("macosx-hosted-bundle", "osx/Demo.saver/Contents/MacOS/Demo", "osx/Demo.saver"),
        ("windows-screensaver", "windows/Demo.scr", "windows/Demo.scr"),
    ],
)
def test_runbook_installs_host_loaded_entries(kind: str, path: str, installs: str) -> None:
    from autopsy.domain.runbook import build_runbook

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="d.zip"))
    kb.entry_point = EntryPoint(
        path=path, kind=kind, authority=Authority.DETERMINISTIC, evidence="loaded by HOST-X"
    )
    texts = [st.text for st in build_runbook(kb).steps]
    assert not any("launch ENTRY POINT" in t for t in texts)
    step = next(t for t in texts if "INSTALL" in t)
    assert installs in step and "HOST-X" in step


def test_macos_bundle_finding_carries_the_executable_member_path(
    tmp_path: Path, kb: IntakeReport
) -> None:
    contents = _saver(tmp_path)
    (finding,) = macos_bundle(str(contents / "Info.plist"), kb)
    assert finding.detail["executable_path"] == str(contents / "MacOS" / "Demo")
    tc = next(
        f for f in binary_parse(str(contents / "MacOS" / "Demo"), kb) if f.kind == "toolchain"
    )
    assert tc.detail["path"] == finding.detail["executable_path"]


# --------------------------------------------------------------------------- cross-branch: HFS discs


def _sidecar(*, finder: bytes, fork: bytes = b"") -> bytes:
    from tests.test_mac_resource import _build_appledouble

    return _build_appledouble(
        {9: finder + b"\x00" * (32 - len(finder)), **({2: fork} if fork else {})}
    )


def _runtime(module_id: str, base_vm: str, *, arch: str = "") -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=module_id,
        detail={"module_id": module_id, "base_vm": base_vm, **({"arch": arch} if arch else {})},
        evidence="t",
        source_tool="t",
    )


@pytest.mark.parametrize("kind", ["hyperstudio-stack", "director-movie", "flash-movie"])
def test_a_document_entry_does_not_veto_its_os_x_player(kind: str) -> None:
    """A stack / movie is platform-neutral data: the Mach-O player beside it decides the base."""
    kb = _macho_kb({"cpu": "ppc", "file_type": "execute", "min_os": None}, entry_kind=kind)
    kb.findings.append(_runtime("hyperstudio", "any"))
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"


def test_a_document_entry_with_68k_code_stays_classic() -> None:
    """The same stack carrying 68k button-action code runs in classic Mac OS, not under OS X."""
    kb = _macho_kb(
        {"cpu": "ppc", "file_type": "execute", "min_os": None}, entry_kind="hyperstudio-stack"
    )
    kb.findings.append(_runtime("classic_mac", "mac-os-9", arch="68k"))
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-9"


def test_finder_info_only_sidecar_is_not_classic_mac(tmp_path: Path) -> None:
    """A ``._name`` with FinderInfo and no resource fork (modern HFS+ content) never fires
    classic_mac, so it cannot flip an OS X player's disc to Mac OS 9. A real fork still does."""
    (tmp_path / "HOME").write_bytes(b"\x00" * 64)
    (tmp_path / "._HOME").write_bytes(_sidecar(finder=b"StakHSTU"))
    kb = _macho_kb({"cpu": "ppc", "file_type": "execute", "min_os": None})
    comp = dispatch(_members(tmp_path), kb)
    assert "classic_mac" not in comp.module_ids
    kb.findings.extend(comp.findings)
    _project_base_vm(kb)
    assert kb.layers.host.base_os == "mac-os-x-tiger"

    from tests.test_mac_resource import _build_resource_fork

    (tmp_path / "._HOME").write_bytes(
        _sidecar(finder=b"StakHSTU", fork=_build_resource_fork([b"NBAs"]))
    )
    assert "classic_mac" in dispatch(_members(tmp_path), _macho_kb()).module_ids


def test_appl_finder_info_on_a_bundle_executable_is_not_a_classic_app(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """HFS extraction writes ``Contents/MacOS/._Player`` with type APPL: the Mach-O it describes is
    the OS X bundle's executable, resolved from Info.plist — never a classic-Mac application."""
    app = tmp_path / "Player.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "MacOS" / "Player").write_bytes(_thin(_CPU_PPC, filetype=_MH_EXECUTE))
    (app / "MacOS" / "._Player").write_bytes(_sidecar(finder=b"APPLHSTU"))
    (app / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleExecutable": "Player", "CFBundlePackageType": "APPL"})
    )
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["kind"] == "macosx-app"
    assert ep.detail["path"] == "Player.app/Contents/MacOS/Player"


def test_a_standalone_appl_macho_is_an_os_x_entry(tmp_path: Path, kb: IntakeReport) -> None:
    """A Finder-typed APPL Mach-O with no bundle manifest is still the work's OS X application."""
    (tmp_path / "Player").write_bytes(_thin(_CPU_PPC, filetype=_MH_EXECUTE))
    (tmp_path / "._Player").write_bytes(_sidecar(finder=b"APPLHSTU"))
    (ep,) = entry_point(str(tmp_path), kb)
    assert (ep.detail["kind"], ep.detail["path"]) == ("macosx-app", "Player")


def test_a_classic_executable_inside_a_bundle_stays_classic(
    tmp_path: Path, kb: IntakeReport
) -> None:
    """A classic-only bundle: the PPC code in ``Contents/MacOSClassic`` (cfrg fork) is the entry."""
    from tests.test_mac_resource import _build_resource_fork

    app = tmp_path / "Work.app" / "Contents"
    (app / "MacOSClassic").mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "Work"}))
    (app / "MacOSClassic" / "Work").write_bytes(b"Joy!peffpwpc")
    (app / "MacOSClassic" / "._Work").write_bytes(
        _sidecar(finder=b"APPLWORK", fork=_build_resource_fork([b"cfrg"]))
    )
    (ep,) = entry_point(str(tmp_path), kb)
    assert ep.detail["kind"] == "classic-mac-app"
    assert ep.detail["path"] == "Work.app/Contents/MacOSClassic/Work"


def test_a_standalone_launcher_beats_a_host_loaded_bundle(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    (tmp_path / "Player").write_bytes(_thin(_CPU_PPC, filetype=_MH_EXECUTE))
    (tmp_path / "._Player").write_bytes(_sidecar(finder=b"APPLHSTU"))
    (ep,) = entry_point(str(tmp_path), kb)
    assert (ep.detail["kind"], ep.detail["path"]) == ("macosx-app", "Player")


def _two_same_name_apps(root: Path) -> list[Path]:
    plists = []
    for d in ("old", "new"):
        contents = root / d / "Demo.app" / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "MacOS" / "Demo").write_bytes(_thin(_CPU_PPC))
        info = {"CFBundleExecutable": "Demo", "CFBundlePackageType": "APPL"}
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        plists.append(contents / "Info.plist")
    return plists


def test_same_named_bundles_keep_one_manifest_each(tmp_path: Path, kb: IntakeReport) -> None:
    """``old/Demo.app`` and ``new/Demo.app``: the content-dedup key must tell the manifests apart."""
    from autopsy.domain.pipeline import _add_findings

    found = [f for p in _two_same_name_apps(tmp_path) for f in macos_bundle(str(p), kb)]
    assert _add_findings(kb, found) == 2
    assert all(f.target_path == f.detail["executable_path"] for f in found)


def test_bundle_manifest_folds_past_a_full_finding_cap(
    tmp_path: Path, kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bundle's manifest is identity (its minimum OS picks the base VM next to the toolchain
    finding): a phase whose budget is already spent must still keep it."""
    import autopsy.domain.pipeline as P

    monkeypatch.setattr(P, "_DEFAULT_MAX_FINDINGS", 3)
    filler = [
        Finding(kind="metadata", layer=Layer.GUEST, summary=f"m{i}", evidence="e", source_tool="t")
        for i in range(10)
    ]
    P._add_findings(kb, filler)
    (manifest,) = macos_bundle(str(_two_same_name_apps(tmp_path)[0]), kb)
    assert P._add_findings(kb, [manifest]) == 1
