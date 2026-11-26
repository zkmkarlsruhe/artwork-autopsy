"""Classic-Mac Director projectors: runtime dispatch from the data fork / Finder codes, and the entry
point on a volume with several applications (decided only by on-disc evidence, else candidates).

Every volume is synthetic: classic HFS written by ``machfs`` and extracted by the ``_hfs`` worker, so
the catalog dump the resolver reads is the real one.
"""

from __future__ import annotations

import shutil
import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.runtime.dispatch import dispatch
from autopsy.static.tools import _hfs
from autopsy.static.tools.entry_point import entry_point

machfs = pytest.importorskip("machfs")
macresources = pytest.importorskip("macresources")

_PPC_RSRC = macresources.make_file([macresources.Resource(b"cfrg", 0, data=b"\x00" * 8)])


def _kb() -> IntakeReport:
    return IntakeReport(job_id="job-proj", source=SourceInfo(key="local", filename="disc.zip"))


def _projector(movies: int = 1, *, salt: bytes = b"", tag: bytes = b"PJ95") -> bytes:
    """A PPC projector data fork: ``PJnn`` + BE offset, PEF code, the APPL container, MV93 movies."""
    pef = b"\x00" * 8 + b"Joy!peffpwpc" + salt + b"\x00" * 16
    off = 8 + len(pef)
    body = b"RIFX" + struct.pack(">I", 4) + b"APPL"
    body += b"".join(
        b"RIFX" + struct.pack(">I", 120) + b"MV93" + b"\x00" * 116 for _ in range(movies)
    )
    return tag + struct.pack(">I", off) + pef + body


def _file(data: bytes = b"", *, rsrc: bytes = b"", tc: bytes = b"APPL", cc: bytes = b"PJ97"):
    f = machfs.File()
    f.data, f.rsrc, f.type, f.creator = data, rsrc, tc, cc
    return f


def _volume(
    tmp_path: Path,
    files: dict[str, object],
    *,
    autostart: bytes = b"",
    bless: str = "",
    startup_app: bytes = b"",
) -> Path:
    """Write ``files`` ({"Folder/Name": machfs.File}) to an HFS image, extract it like ``unpack``
    does into ``disc.iso.unpacked/`` and return the ``disc.iso`` target path. ``bless`` names the
    folder recorded as the System Folder (volume Finder info word 0); ``startup_app`` writes a
    bootable boot block naming a root-level startup application (Finder info word 1 = root)."""
    vol = machfs.Volume()
    vol.name = "Disc"
    for path, f in files.items():
        *dirs, leaf = path.split("/")
        cur = vol
        for d in dirs:
            if d not in cur:
                cur[d] = machfs.Folder()
            cur = cur[d]
        cur[leaf] = f
    img = bytearray(vol.write(4 * 1024 * 1024))
    if autostart:  # QuickTime AutoStart: tag @106 + Pascal name @110 in the boot blocks
        img[106:110] = b"\x00\x6a\x70\x68"
        img[110] = len(autostart)
        img[111 : 111 + len(autostart)] = autostart
    if startup_app:
        img[0:2] = b"LK"
        img[0x5A] = len(startup_app)
        img[0x5B : 0x5B + len(startup_app)] = startup_app
        img[1024 + 96 : 1024 + 100] = struct.pack(">I", 2)  # the root folder's directory ID
    image = tmp_path / "disc.img"
    image.write_bytes(bytes(img))
    dest = tmp_path / "disc.iso.unpacked"
    dest.mkdir()
    dump = _hfs.extract(image, dest, 1 << 30, 100_000)
    if bless:  # second pass: the folder's directory ID is only known once the catalog is written
        cnid = next(e["cnid"] for e in dump["entries"] if e["path"] == bless)
        img[1024 + 92 : 1024 + 96] = struct.pack(">I", cnid)
        image.write_bytes(bytes(img))
        shutil.rmtree(dest)
        dest.mkdir()
        _hfs.extract(image, dest, 1 << 30, 100_000)
    return tmp_path / "disc.iso"


def _dispatched(target: Path) -> list[str]:
    root = Path(f"{target}.unpacked")
    members = [
        (p.relative_to(root).as_posix(), str(p))
        for p in root.rglob("*")
        if p.is_file() and p.name != _hfs.CATALOG_NAME
    ]
    return dispatch(members, _kb()).module_ids


# -- dispatch ------------------------------------------------------------------------------------


def test_ppc_projector_data_fork_dispatches_director_without_finder_info(tmp_path: Path) -> None:
    """The PJnn header + offset to a RIFX/XFIR container decides it — Finder metadata not needed."""
    (tmp_path / "Projector").write_bytes(_projector())
    comp = dispatch([("Projector", str(tmp_path / "Projector"))], _kb())
    assert "director" in comp.module_ids
    run = next(
        f for f in comp.findings if f.kind == "runtime" and f.detail["module_id"] == "director"
    )
    assert run.detail["basis"] == "container"


def test_pj_tag_with_a_stray_offset_is_not_director(tmp_path: Path) -> None:
    data = bytearray(_projector())
    data[4:8] = struct.pack(">I", 12)  # points into the PEF header, not at a container
    (tmp_path / "x").write_bytes(bytes(data))
    assert "director" not in dispatch([("x", str(tmp_path / "x"))], _kb()).module_ids


def test_finder_codes_dispatch_director(tmp_path: Path) -> None:
    """APPL/PJnn projectors and MVnn movies are Director by their Finder type/creator alone."""
    target = _volume(
        tmp_path,
        {
            "Player": _file(b"\x00" * 64, rsrc=_PPC_RSRC, cc=b"PJ93"),
            "Scene": _file(b"\x00" * 64, tc=b"MV95", cc=b"XXXX"),
        },
    )
    assert "director" in _dispatched(target)
    target2 = tmp_path / "b"
    target2.mkdir()
    assert "director" not in _dispatched(
        _volume(target2, {"App": _file(b"\x00" * 64, rsrc=_PPC_RSRC, cc=b"ABCD")})
    )


def test_projector_disc_dispatches_director_and_classic_mac(tmp_path: Path) -> None:
    target = _volume(tmp_path, {"Desktop Folder/Show": _file(_projector(), rsrc=_PPC_RSRC)})
    ids = _dispatched(target)
    assert "director" in ids and "classic_mac" in ids


# -- entry point ---------------------------------------------------------------------------------


def _candidates(target: Path) -> dict:
    out = entry_point(str(target), _kb())
    assert not any(f.kind == "entry-point" for f in out)
    return next(f for f in out if f.kind == "entry-candidates").detail


def test_several_projectors_yield_candidates_with_content_groups(tmp_path: Path) -> None:
    """Three copies of one projector + one other, side by side: nothing on the disc picks one."""
    a, b = _projector(2, salt=b"a"), _projector(1, salt=b"b")
    target = _volume(
        tmp_path,
        {
            "Desktop Folder/one": _file(a, rsrc=_PPC_RSRC),
            "Desktop Folder/one'": _file(a, rsrc=_PPC_RSRC),
            "Desktop Folder/one;": _file(a, rsrc=_PPC_RSRC),
            "Desktop Folder/two": _file(b, rsrc=_PPC_RSRC),
        },
    )
    detail = _candidates(target)
    rows = {r["path"]: r for r in detail["applications"]}
    assert len(rows) == 4
    one = rows["Desktop Folder/one"]
    two = rows["Desktop Folder/two"]
    assert one["copies_in_group"] == 3 and two["copies_in_group"] == 1
    assert one["content_group"] != two["content_group"]
    assert (one["director_movies"], two["director_movies"]) == (2, 1)
    assert one["depth"] == 2 and one["hfs_name"] == "one" and one["invisible"] is False
    assert isinstance(one["icon_location"], list)


def test_a_single_top_level_application_is_decided(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "Start": _file(_projector(), rsrc=_PPC_RSRC),
            "Extras/Other": _file(_projector(salt=b"x"), rsrc=_PPC_RSRC),
        },
    )
    (ep,) = entry_point(str(target), _kb())
    assert ep.kind == "entry-point" and ep.detail["path"] == "Start"
    assert "depth 1" in ep.evidence


def test_quicktime_autostart_decides(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "A": _file(_projector(), rsrc=_PPC_RSRC),
            "B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
        },
        autostart=b"B",
    )
    (ep,) = entry_point(str(target), _kb())
    assert ep.detail["path"] == "B" and "AutoStart" in ep.evidence


def _alias(target: bytes, *, volume: bytes = b"Disc", parent: int = 0, file_id: int = 0):
    """A Finder alias file: alias record v2 (Str27 volume @10, parent ID @46, Str63 name @50,
    file number @114) in an ``alis`` resource."""
    alis = bytearray(150)
    alis[10] = len(volume)
    alis[11 : 11 + len(volume)] = volume
    struct.pack_into(">I", alis, 46, parent)
    alis[50] = len(target)
    alis[51 : 51 + len(target)] = target
    struct.pack_into(">I", alis, 114, file_id)
    f = _file(
        rsrc=macresources.make_file([macresources.Resource(b"alis", 0, data=bytes(alis))]),
        tc=b"adrp",
    )
    f.flags = 0x8000
    return f


def _two_root_apps() -> dict[str, object]:
    return {
        "A": _file(_projector(), rsrc=_PPC_RSRC),
        "B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
    }


def test_startup_items_alias_decides(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {**_two_root_apps(), "System Folder/Startup Items/B alias": _alias(b"B", parent=2)},
        bless="System Folder",
    )
    (ep,) = entry_point(str(target), _kb())
    assert ep.detail["path"] == "B" and "Startup Items" in ep.evidence


@pytest.mark.parametrize(
    "alias",
    [
        {"volume": b"Other Disc"},  # an alias to a file of the same name on ANOTHER volume
        {"parent": 999},  # same volume, a different folder
        {"file_id": 999},  # same volume, a different file number
    ],
)
def test_an_alias_not_into_this_file_decides_nothing(tmp_path: Path, alias: dict) -> None:
    target = _volume(
        tmp_path,
        {**_two_root_apps(), "System Folder/Startup Items/B alias": _alias(b"B", **alias)},
        bless="System Folder",
    )
    assert len(_candidates(target)["applications"]) == 2


@pytest.mark.parametrize("dump", ["[]", "null", '{"volume": [], "entries": {}}'])
def test_a_non_object_catalog_dump_degrades_to_no_catalog(tmp_path: Path, dump: str) -> None:
    target = _volume(tmp_path, _two_root_apps())
    (Path(f"{target}.unpacked") / _hfs.CATALOG_NAME).write_text(dump)
    assert len(_candidates(target)["applications"]) == 2


def test_applications_past_the_hash_bound_stay_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.static.tools import entry_point as E

    monkeypatch.setattr(E, "_MAX_MAC_APPS", 1)
    files = {**_two_root_apps(), "C": _file(_projector(salt=b"c"), rsrc=_PPC_RSRC)}
    detail = _candidates(_volume(tmp_path, files))
    rows = detail["applications"]
    assert len(rows) == 3
    assert (detail["content_compared"], detail["content_not_compared"]) == (1, 2)
    assert [r["content_group"] for r in rows].count(None) == 2


def test_startup_items_outside_the_blessed_system_folder_decide_nothing(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "A": _file(_projector(), rsrc=_PPC_RSRC),
            "C": _file(_projector(salt=b"c"), rsrc=_PPC_RSRC),
            "Docs/Startup Items/B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
            "System Folder/Startup Items/A alias": _alias(b"A"),
        },
    )  # no blessed folder: not a startup volume
    assert len(_candidates(target)["applications"]) == 3


def test_an_app_and_an_alias_in_startup_items_both_start(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
            "C": _file(_projector(salt=b"c"), rsrc=_PPC_RSRC),
            "System Folder/Startup Items/A": _file(_projector(), rsrc=_PPC_RSRC),
            "System Folder/Startup Items/B alias": _alias(b"B"),
        },
        bless="System Folder",
    )
    # both open at boot: undecided (A, inside the System Folder subtree, is not itself a candidate)
    assert {r["path"] for r in _candidates(target)["applications"]} == {"B", "C"}


def test_boot_block_startup_application_decides(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "A": _file(_projector(), rsrc=_PPC_RSRC),
            "B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
        },
        startup_app=b"b",  # HFS names compare case-blind
    )
    (ep,) = entry_point(str(target), _kb())
    assert ep.detail["path"] == "B" and "startup application" in ep.evidence


def test_hfs_dump_records_no_autostart_by_default(tmp_path: Path) -> None:
    target = _volume(tmp_path, {"A": _file(_projector(), rsrc=_PPC_RSRC)})
    import json

    dump = json.loads((Path(f"{target}.unpacked") / _hfs.CATALOG_NAME).read_text())
    assert dump["volume"]["autostart"] is None


def test_entry_candidates_reach_the_analyst_leads(tmp_path: Path) -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads

    target = _volume(
        tmp_path,
        {
            "A": _file(_projector(), rsrc=_PPC_RSRC),
            "B": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
        },
    )
    kb = _kb()
    kb.findings.extend(entry_point(str(target), kb))
    leads = _deterministic_leads(kb)
    assert "ENTRY UNDECIDED" in leads and "B" in leads


def test_appledouble_sidecar_of_a_movie_is_not_a_decompile_target() -> None:
    """``._Scene.DIR`` inherits the movie's extension but holds Finder info + resource fork only."""
    from autopsy.domain.graph.build import _is_decompile_container
    from autopsy.domain.phases.codesem import _routes_to_deep_reader
    from autopsy.domain.runtime_graph import NodeRole

    assert _is_decompile_container("disc/Scene.DIR")
    assert not _is_decompile_container("disc/._Scene.DIR")
    assert _routes_to_deep_reader("disc/Scene.DIR", NodeRole.ASSET)
    assert not _routes_to_deep_reader("disc/._Scene.DIR", NodeRole.ASSET)


def test_same_data_fork_different_resource_fork_is_not_a_copy(tmp_path: Path) -> None:
    """A 68k projector keeps its code + movie in the resource fork: equal data forks are not copies."""
    other = macresources.make_file([macresources.Resource(b"CODE", 0, data=b"\x4e\x75")])
    target = _volume(
        tmp_path,
        {"A": _file(_projector(), rsrc=_PPC_RSRC), "B": _file(_projector(), rsrc=other)},
    )
    rows = _candidates(target)["applications"]
    assert {r["copies_in_group"] for r in rows} == {1}
    assert rows[0]["content_group"] != rows[1]["content_group"]


def test_an_alias_naming_two_candidates_decides_nothing(tmp_path: Path) -> None:
    target = _volume(
        tmp_path,
        {
            "One/Show": _file(_projector(), rsrc=_PPC_RSRC),
            "Two/Show": _file(_projector(salt=b"b"), rsrc=_PPC_RSRC),
            "System Folder/Startup Items/Show alias": _alias(b"Show"),
        },
        bless="System Folder",
    )
    assert len(_candidates(target)["applications"]) == 2


def test_resource_forks_differing_only_in_finder_scratch_are_copies(tmp_path: Path) -> None:
    """The Finder writes the file's own name into the fork's reserved header on copy: still a copy."""
    from autopsy.static.tools.entry_point import _fork_content

    fork = bytearray(_PPC_RSRC)
    other = bytearray(fork)
    other[48:60] = b"x copy 1 abc"
    assert bytes(fork) != bytes(other)
    assert _fork_content(bytes(fork)) == _fork_content(bytes(other))
    changed = bytearray(fork)
    changed[-1] ^= 0xFF
    assert _fork_content(bytes(changed)) != _fork_content(bytes(fork))


def test_a_shipped_catalog_dump_cannot_name_paths_outside_the_volume(tmp_path: Path) -> None:
    """The dump is a file an artwork archive can carry itself: absolute or climbing entry paths
    would aim the Startup Items walk at the host, so they never reach the resolver."""
    import json

    from autopsy.static.tools.entry_point import _catalog

    entries = [{"path": p, "kind": "folder"} for p in ("", "ok/x", "/etc", "../up", "a/../../b")]
    (tmp_path / _hfs.CATALOG_NAME).write_text(json.dumps({"volume": {}, "entries": entries}))
    assert set(_catalog(tmp_path)[1]) == {"", "ok/x"}
