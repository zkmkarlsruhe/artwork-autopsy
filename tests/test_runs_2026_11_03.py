"""Regressions from the 2026-11-03 runs of three classic CD-ROMs (a 68k Director 4 disc, a disc of
fat Director 6.5 projectors, a hybrid Windows/OS X screen saver). Synthetic fixtures shaped like the
runs' own records.

1. a 68k-only work gets the 68k catalog base, a PowerPC/fat one the PowerPC base
2. a fat projector (cfrg + 68k CODE) is PowerPC for the base pick, not "68k, ppc"
3. the entry movie's Director stage is the display requirement; the Finder extent a layout hint
4. a binary pages by string; a repeat at another offset with the same answer is folded; a missed
   path gets the near names
5. an installer of the work's own program is no runtime installer (preflight, scoping, runbook)
6. the verdict names only the entry platform's runtimes
7. the drive identity is named field by field
8. "To Your System Folder" is work-provided system additions, not a runtime to install
"""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

from autopsy.ai.investigate import tools as tools_mod
from autopsy.ai.investigate.deps import InvestigationDeps
from autopsy.ai.investigate.tools import navigation
from autopsy.domain.context import context_findings
from autopsy.domain.graph import project
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    JobContext,
    Layer,
    OpaqueSubtreeRecord,
    SourceInfo,
)
from autopsy.domain.preflight import preflight
from autopsy.domain.runbook import base_vm_label, build_runbook, build_suggestions
from autopsy.domain.scoping import (
    SYSTEM_ADDITIONS,
    WORK_INSTALLER,
    detect_opaque_subtrees,
    work_provided_kind,
)
from autopsy.static.tools.mac_resource import carrier_verdict

_DISC = "disc.iso.unpacked"


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.iso"))


def _mac_app(name: str, arch: str, **extra: object) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.HOST,
        summary=f"{name}: classic Mac appledouble carrier — arch={arch}, kind=application",
        detail={
            "module_id": "classic_mac",
            "carrier": "appledouble",
            "arch": arch,
            "kind": "application",
            "type_code": "APPL",
            **extra,
        },
        evidence="appledouble header parse",
        source_tool="mac_resource (python/struct)",
        target_path=f"/drives/p/unpacked/{_DISC}/{name}",
    )


def _code_map(name: str) -> Finding:
    return Finding(
        kind="code-map",
        layer=Layer.GUEST,
        summary=f"{name}: 164 68k function(s)",
        detail={"from": name, "arch": "68k", "resources": ["CODE 1"]},
        evidence="capstone",
        source_tool="mac_code (capstone m68k)",
        target_path=f"/drives/p/unpacked/{_DISC}/._{name}",
    )


def _mac_disc(*apps: Finding) -> IntakeReport:
    kb = _kb()
    kb.structure.fork_carriers = [f"{_DISC}/._x"]
    kb.findings.extend(apps)
    project(kb)
    return kb


# -- 1. the 68k base -------------------------------------------------------------------------------


def test_68k_only_work_gets_the_68k_catalog_base() -> None:
    kb = _mac_disc(_mac_app("Work Navigator", "68k"))
    assert kb.layers.host.base_os == "system-7.5.3"
    sug = build_suggestions(kb).suggested_base_vm
    assert sug.pick == "system-7.5.3" and sug.alternatives == ["mac-os-9"]
    rb = "\n".join(s.text for s in build_runbook(kb).steps)
    assert "Base VM: system-7.5.3 (68k)" in rb
    assert "no matching base" not in rb and "no catalog base" not in rb


def test_ppc_or_mixed_work_keeps_the_ppc_base() -> None:
    assert _mac_disc(_mac_app("A", "ppc")).layers.host.base_os == "mac-os-9"
    assert _mac_disc(_mac_app("A", "68k"), _mac_app("B", "ppc")).layers.host.base_os == "mac-os-9"


def test_documented_system_7_agrees_with_the_68k_base_and_8_5_needs_ppc() -> None:
    def _doc(version: str) -> Finding:
        return Finding(
            kind="authored-documentation",
            layer=Layer.GUEST,
            summary="Read Me",
            detail={
                "requirements": [
                    {
                        "requirement": True,
                        "sentence": f"Use System {version} or later.",
                        "os": [{"family": "classic-mac", "versions": [version]}],
                    }
                ]
            },
            evidence="doc",
            source_tool="authored_docs",
            target_path=f"{_DISC}/Read Me 1st",
        )

    kb = _mac_disc(_mac_app("Vol", "68k"), _doc("7.1"))
    assert kb.layers.host.base_os == "system-7.5.3"
    assert "agrees" in (kb.layers.host.base_vm_rationale or "")
    assert _mac_disc(_mac_app("Vol", "68k"), _doc("8.6")).layers.host.base_os == "mac-os-9"


def test_base_label_on_a_68k_base_running_ppc_code() -> None:
    from autopsy.domain.model.layers import HostLayer

    label = base_vm_label(HostLayer(base_os="system-7.5.3", arch="ppc"))
    assert label.startswith("system-7.5.3 (68k) does not run ppc code natively")
    assert "mac-os-9" in label


# -- 2. fat projectors -----------------------------------------------------------------------------


def _fork(res: tuple[tuple[bytes, bytes], ...]) -> bytes:
    data = b"".join(struct.pack(">I", len(body)) + body for _t, body in res)
    n = len(res)
    types = struct.pack(">H", n - 1)
    refs = b""
    off = 0
    for i, (t, body) in enumerate(res):
        types += struct.pack(">4sHH", t, 0, 2 + n * 8 + 12 * i)
        refs += struct.pack(">hhB", 128 + i, -1, 0) + off.to_bytes(3, "big") + b"\0" * 4
        off += 4 + len(body)
    rmap = b"\0" * 24 + struct.pack(">HH", 28, 28 + len(types) + len(refs)) + types + refs
    return (
        struct.pack(">4I", 256, 256 + len(data), len(data), len(rmap)) + b"\0" * 240 + data + rmap
    )


def test_cfrg_plus_real_68k_code_is_a_fat_ppc_application(tmp_path: Path) -> None:
    fat = tmp_path / "fat.rsrc"
    fat.write_bytes(_fork(((b"cfrg", b"\0" * 64), (b"CODE", b"\x4e\x75" * 8192))))
    stub = tmp_path / "ppc.rsrc"
    stub.write_bytes(_fork(((b"cfrg", b"\0" * 64), (b"CODE", b"\x4e\x75" * 100))))
    v_fat, v_stub = carrier_verdict(str(fat)), carrier_verdict(str(stub))
    assert v_fat is not None and v_stub is not None
    assert (v_fat["arch"], v_fat.get("fat")) == ("ppc", True)
    assert (v_stub["arch"], v_stub.get("fat")) == ("ppc", None)


def test_68k_disassembly_of_a_ppc_projector_is_not_a_second_work_cpu() -> None:
    kb = _mac_disc(
        *(_mac_app(n, "ppc", fat=True) for n in ("proj-1", "proj-2")), _code_map("proj-1")
    )
    assert kb.layers.host.arch == "ppc"
    assert kb.layers.host.base_os == "mac-os-9"
    rb = "\n".join(s.text for s in build_runbook(kb).steps)
    assert "68k" not in rb.split("\n")[0] and "System 7.x-8.1" not in rb


# -- 3. display: the entry's stage wins over the Finder extent -------------------------------------


def _stage(path: str, w: int, h: int) -> Finding:
    return Finding(
        kind="director-config",
        layer=Layer.HOST,
        summary="movie config",
        detail={"stage_width": w, "stage_height": h, "color_depth": 8},
        evidence="DRCF",
        source_tool="director",
        target_path=path,
    )


def _finder_volume(fit: str) -> Finding:
    return Finding(
        kind="finder-layout",
        layer=Layer.GUEST,
        summary="Finder layer",
        detail={
            "scope": "volume",
            "volume": "Vol",
            "screen": {"extent": [734, 879], "smallest_standard_fit": fit},
            "custom_icons": {"dominate": True, "by_design": []},
        },
        evidence="catalog",
        source_tool="finder_layout",
    )


def test_entry_stage_is_the_display_and_finder_extent_a_hint() -> None:
    kb = _kb()
    kb.entry_point = EntryPoint(
        path=f"{_DISC}/Work Navigator",
        kind="director-projector",
        evidence="e",
        authority=Authority.DETERMINISTIC,
    )
    kb.findings += [
        _stage(f"{_DISC}/Work Navigator.director-cast-0.dir", 640, 480),
        _stage(f"{_DISC}/Files/H_HOME00.DIR", 640, 480),
        _finder_volume("1024x768"),
    ]
    project(kb)
    res = next(r for r in kb.layers.host.requirements if r.property == "resolution")
    assert res.value == "640x480"
    assert "entry movie" in res.source and "layout hint, not a requirement: 1024x768" in res.source
    from autopsy.domain.phases.synthesis import finder_layer_facts

    assert any("layout hint, not the display the work needs" in f for f in finder_layer_facts(kb))


def test_without_an_entry_the_finder_layout_still_sets_the_screen() -> None:
    kb = _kb()
    kb.findings += [_stage(f"{_DISC}/a.dir", 640, 480), _finder_volume("1024x768")]
    project(kb)
    res = next(r for r in kb.layers.host.requirements if r.property == "resolution")
    assert res.value == "1024x768"


# -- 4. analyst: binary paging, folded repeats, near names -----------------------------------------


def _nav_ctx(root: Path) -> SimpleNamespace:
    return SimpleNamespace(deps=InvestigationDeps(kb=_kb(), roots=[("unpacked", root.resolve())]))


def test_binary_read_pages_by_string(tmp_path: Path) -> None:
    (tmp_path / "cast.dir").write_bytes(
        b"\0".join(f"string-{i:04d}".encode() for i in range(200)) + b"\0\xff"
    )
    ctx = _nav_ctx(tmp_path)
    first = navigation.read_slice(ctx, "unpacked:cast.dir")
    assert first["strings"][0] == "string-0000" and first["next_start_line"] == 81
    second = navigation.read_slice(ctx, "unpacked:cast.dir", start_line=81)
    assert second["strings"][0] == "string-0080"
    last = navigation.read_slice(ctx, "unpacked:cast.dir", start_line=161)
    assert last["next_start_line"] is None


def test_same_answer_at_another_offset_is_a_folded_repeat(tmp_path: Path) -> None:
    (tmp_path / "cast.dir").write_bytes(b"only-one-string\0\xff")
    ctx = _nav_ctx(tmp_path)
    read = tools_mod.repeat_guard(navigation.read_slice)
    read(ctx, path="unpacked:cast.dir", start_line=1)
    assert "strings" in read(ctx, path="unpacked:cast.dir", start_line=2)  # page 2: empty
    folded = read(ctx, path="unpacked:cast.dir", start_line=3)
    assert folded["status"] == "repeat"


def test_missing_mac_name_gets_the_near_names(tmp_path: Path) -> None:
    folder = tmp_path / "Desktop Folder"
    folder.mkdir()
    for n in ("•• •••••", "proj-1", "%20"):
        (folder / n).write_bytes(b"x")
    out = navigation.read_slice(_nav_ctx(tmp_path), "unpacked:Desktop Folder/•• ••••")
    assert out["error"].startswith("no such workspace file")
    assert out["did_you_mean"] == ["unpacked:Desktop Folder/•• •••••"]


# -- 5. the work's own installer -------------------------------------------------------------------

_MSI = f"{_DISC}/windows/Some_Saver.msi.unpacked"
_HYBRID_SAVER = [
    f"{_DISC}/readme.html",
    f"{_DISC}/windows/Some Saver.scr",
    f"{_DISC}/windows/Some_Saver.msi",
    f"{_MSI}/Some_Saver.scr",
    f"{_MSI}/Some_Saver.scr_1",
    f"{_MSI}/readme.html",
]


def test_installer_of_the_works_own_program_does_not_pause_the_job() -> None:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="tree",
            layer=Layer.GUEST,
            summary="unpacked",
            detail={"dest": f"/state/jobs/j/{_MSI}", "members": 3, "container": "installer:msi"},
            evidence="e",
            source_tool="unpack",
        )
    )
    pf = preflight(kb, _HYBRID_SAVER)
    assert pf.needs_confirmation is False and pf.message == ""
    assert pf.work_installers == {"windows/Some_Saver.msi": "Some_Saver.scr, Some_Saver.scr_1"}


def test_work_installer_is_classified_and_never_install_runtime() -> None:
    assert work_provided_kind(_MSI, _HYBRID_SAVER) == WORK_INSTALLER
    assert [s.kind for s in detect_opaque_subtrees(_HYBRID_SAVER)] == [WORK_INSTALLER]
    assert (
        work_provided_kind("x/setup.exe.unpacked", ["x/setup.exe.unpacked/sw.exe", "x/a.exe"])
        is None
    )


# -- 6. verdict per platform -----------------------------------------------------------------------


def test_verdict_names_only_the_entry_platforms_runtimes() -> None:
    kb = _kb()
    scr = f"{_DISC}/windows/Some Saver.scr"
    kb.entry_point = EntryPoint(
        path=scr, kind="windows-screensaver", evidence="e", authority=Authority.DETERMINISTIC
    )
    kb.findings += [
        Finding(
            kind="toolchain",
            layer=Layer.HOST,
            summary="PE",
            detail={"format": "pe", "machine": 0x14C},
            evidence="e",
            source_tool="binary_parse",
            target_path=f"/drives/p/unpacked/{scr}",
        ),
        *(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=rt,
                detail={"module_id": mid, "runtime": rt},
                evidence="e",
                source_tool="runtime-dispatch",
            )
            for mid, rt in (
                ("macosx_native", "Mac OS X native"),
                ("native_pe", "Native Windows executable (PE)"),
            )
        ),
    ]
    project(kb)
    assert "Mac OS X native" in kb.layers.guest.runtime  # the hybrid disc still has both versions
    assert "Mac OS X native" not in kb.verdict
    assert "Native Windows executable (PE)" in kb.verdict


# -- 7. identity -----------------------------------------------------------------------------------


def test_artist_without_title_is_not_read_as_the_title() -> None:
    [f] = [
        f
        for f in context_findings(JobContext(artist="Some Collective"))
        if f.detail.get("artist") == "Some Collective"
    ]
    assert f.summary == "work identity: title not given; artist 'Some Collective'"


# -- 8. system additions ---------------------------------------------------------------------------

_SYS = f"{_DISC}/To Your System Folder "
_MAC_DISC = [
    f"{_SYS}/QuickTime™",
    f"{_SYS}/._QuickTime™",
    f"{_SYS}/Sound Manager",
    f"{_SYS}/Icon",
    f"{_DISC}/Work Navigator",
]


def test_system_additions_are_work_provided_not_a_runtime() -> None:
    assert work_provided_kind(_SYS, _MAC_DISC) == SYSTEM_ADDITIONS
    assert (
        work_provided_kind("d/System Folder", ["d/System Folder/System", "d/System Folder/Finder"])
        is None
    )
    kb = _kb()
    kb.opaque_subtrees = [
        OpaqueSubtreeRecord(
            root=_SYS,
            kind=SYSTEM_ADDITIONS,
            label="To Your System Folder ",
            member_count=6,
            items=["QuickTime™", "Sound Manager"],
        )
    ]
    kb.layers.guest.runtime = ["QuickTime"]
    text = "\n".join(s.text for s in build_runbook(kb).steps)
    assert "Install runtime" not in text
    assert "Runtime QuickTime: shipped by the work in 'To Your System Folder' (QuickTime™)" in text
    assert "System additions shipped by the work" in text
