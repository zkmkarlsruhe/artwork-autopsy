"""Classic HFS / HFS+ extraction (``unpack`` + the ``_hfs`` worker) and the path from the generated
AppleDouble sidecars into analysis (mac_resource, the deep-read seam, the static-1 sampler).

Every image is synthetic: classic HFS via ``machfs`` (an independent writer, so fork bytes are
checked against a second implementation), HFS+ via a minimal in-test catalog builder.
"""

from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import IntakeReport
from autopsy.static.tools import _hfs
from autopsy.static.tools import unpack as U

machfs = pytest.importorskip("machfs")
macresources = pytest.importorskip("macresources")

_RSRC = macresources.make_file([macresources.Resource(b"CODE", 0, data=b"\x4e\x56\x00\x00")])
_ICON_RSRC = macresources.make_file([macresources.Resource(b"icl8", -16455, data=b"\x01" * 64)])
#: Folder window rect (t, l, b, r), Finder flags, location (v, h), view — patched into the catalog.
_DINFO = struct.pack(">4hHhhh", 40, 50, 300, 400, 0x0400, 7, 9, 0x0100)


def _hfs_image(tmp_path: Path, name: str = "disc.hfs") -> Path:
    vol = machfs.Volume()
    vol.name = "Vol"
    app = machfs.File()
    app.data, app.rsrc = b"data fork", _RSRC
    app.type, app.creator, app.flags, app.x, app.y = b"APPL", b"TEST", 0x2000, 10, 20
    vol["App"] = app
    sub = machfs.Folder()
    vol["Sub"] = sub
    icon = machfs.File()  # a folder's custom icon: resource fork only, invisible
    icon.rsrc, icon.type, icon.creator, icon.flags = _ICON_RSRC, b"\x00" * 4, b"\x00" * 4, 0x4000
    sub["Icon\r"] = icon
    deep = machfs.Folder()
    sub["Deep"] = deep
    pict = machfs.File()
    pict.data, pict.type, pict.creator = b"\x00\x11" * 8, b"PICT", b"ttxt"
    deep["001"] = pict
    for hostile in ("a/b", "._x", "_._x", "..", "Caf\xe9"):
        f = machfs.File()
        f.data = hostile.encode("utf-8")
        sub[hostile] = f
    img = bytearray(vol.write(800 * 1024))
    key = b"\x00\x00\x00\x02\x03Sub"  # catalog key of the folder record (parent = root, cnid 2)
    rec = img.index(key) - 2
    data = rec + ((img[rec] + 2) & ~1)
    assert img[data] == 1  # a folder record; machfs writes zero DInfo — give it a window
    img[data + 22 : data + 38] = _DINFO
    out = tmp_path / name
    out.write_bytes(bytes(img))
    return out


def _appledouble(path: Path) -> dict[int, bytes]:
    raw = path.read_bytes()
    assert raw[:4] == b"\x00\x05\x16\x07"
    entries = {}
    for i in range(struct.unpack_from(">H", raw, 24)[0]):
        eid, off, ln = struct.unpack_from(">III", raw, 26 + 12 * i)
        entries[eid] = raw[off : off + ln]
    return entries


def _tree(findings: list) -> dict:
    trees = [f for f in findings if f.kind == "tree"]
    assert len(trees) == 1, [f.summary for f in findings]
    return trees[0].detail


def test_hfs_image_keeps_forks_finder_info_and_folder_metadata(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    img = _hfs_image(tmp_path)
    findings = U.unpack(str(img), empty_kb)
    detail = _tree(findings)
    assert detail["container"] == "disk-image:hfs"
    assert detail["extractor"] == "_x_hfs"
    out = Path(detail["dest"])

    assert (out / "App").read_bytes() == b"data fork"
    ad = _appledouble(out / "._App")
    assert ad[2] == _RSRC  # resource fork byte-identical to what machfs wrote
    assert ad[9][:8] == b"APPLTEST" and len(ad[9]) == 32
    # flags + fdLocation Point; machfs writes its .x/.y in field order (v, h)
    assert struct.unpack_from(">Hhh", ad[9], 8) == (0x2000, 10, 20)

    # Resource-fork-only file: an empty data fork + the sidecar carrying the fork.
    assert (out / "Sub" / "Icon\r").read_bytes() == b""
    assert _appledouble(out / "Sub" / "._Icon\r")[2] == _ICON_RSRC
    # A data-fork-only file still gets its type/creator.
    assert _appledouble(out / "Sub" / "Deep" / "._001")[9][:8] == b"PICTttxt"

    # Hostile names: '/' -> ':', '..' and '._*' prefixed, MacRoman decoded, a clash suffixed — and
    # the file that needed no mapping keeps its own name.
    sub = out / "Sub"
    assert (sub / "a:b").read_bytes() == b"a/b"
    assert (sub / "_..").read_bytes() == b".."
    assert (sub / "_._x").read_bytes() == b"_._x"
    assert (sub / "_._x~1").read_bytes() == b"._x"
    assert (sub / "Café").read_bytes() == "Caf\xe9".encode()
    assert not any(p.name == "._x" for p in sub.iterdir())

    dump = json.loads((out / _hfs.CATALOG_NAME).read_text(encoding="utf-8"))
    assert detail["hfs_catalog"].endswith(_hfs.CATALOG_NAME)
    assert dump["filesystem"] == "hfs" and dump["volume"]["name"] == "Vol"
    by_path = {e["path"]: e for e in dump["entries"]}
    folder = by_path["Sub"]
    assert folder["kind"] == "folder"
    assert folder["window"] == [40, 50, 300, 400]
    assert folder["finder_flags"] == 0x0400 and folder["location"] == [7, 9]
    assert folder["view"] == 0x0100
    assert by_path["App"]["type"] == "APPL" and by_path["App"]["rsrc_size"] == len(_RSRC)
    assert by_path["Sub/_._x~1"]["name"] == "._x"
    assert "Desktop" in by_path  # nothing is dropped, the Finder's own files included

    carriers = [f for f in findings if f.kind == "fork-carrier"]
    assert len(carriers) == 1 and carriers[0].detail["macosx_cruft"] is False
    assert carriers[0].detail["sidecars"] >= 9


def test_hfs_extraction_is_reentrant(tmp_path: Path, empty_kb: IntakeReport) -> None:
    img = _hfs_image(tmp_path)
    out = Path(_tree(U.unpack(str(img), empty_kb))["dest"])
    first = sorted(p.relative_to(out).as_posix() for p in out.rglob("*"))
    U.unpack(str(img), empty_kb)
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*")) == first


def test_hfs_entry_cap_refuses_and_leaves_no_tree(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(U, "_MAX_UNPACK_ENTRIES", 3)
    img = _hfs_image(tmp_path)
    findings = U.unpack(str(img), empty_kb)
    assert len(findings) == 1 and findings[0].detail.get("bomb_guard") is True
    assert not (tmp_path / "disc.hfs.unpacked").exists()


def test_hfs_worker_timeout_degrades_to_note(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(U, "_CONTAINER_TIMEOUT", 0.001)
    img = _hfs_image(tmp_path)
    findings = U.unpack(str(img), empty_kb)
    assert len(findings) == 1 and "extractor failed" in findings[0].summary
    assert not (tmp_path / "disc.hfs.unpacked").exists()


def _catalog_offset(img: bytes) -> int:
    mdb = img[1024:1536]
    alblk, alst = struct.unpack_from(">I", mdb, 20)[0], struct.unpack_from(">H", mdb, 28)[0]
    return alst * 512 + struct.unpack_from(">H", mdb, 150)[0] * alblk


def test_cyclic_catalog_leaf_chain_is_a_note_not_a_hang(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    img = _hfs_image(tmp_path)
    raw = bytearray(img.read_bytes())
    cat = _catalog_offset(raw)
    first_leaf = struct.unpack_from(">I", raw, cat + 24)[0]
    struct.pack_into(">I", raw, cat + first_leaf * 512, first_leaf)  # fLink -> itself
    img.write_bytes(bytes(raw))
    detail = _tree(U.unpack(str(img), empty_kb))
    assert any("cycles back" in n for n in detail["volume_notes"])
    assert (Path(detail["dest"]) / "App").is_file()


def test_corrupt_catalog_stops_without_trying_the_next_recipe(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = _hfs_image(tmp_path)
    raw = bytearray(img.read_bytes())
    struct.pack_into(">H", raw, _catalog_offset(raw) + 32, 3)  # nonsense B-tree node size
    img.write_bytes(bytes(raw))
    called: list[Path] = []
    fallback = ((), lambda a, d: called.append(a))
    monkeypatch.setitem(U._DISK_IMAGE_RECIPES, "hfs", (((), U._x_hfs), fallback))
    findings = U.unpack(str(img), empty_kb)
    assert len(findings) == 1 and "corrupt" in findings[0].detail["reason"]
    assert called == []
    assert not (tmp_path / "disc.hfs.unpacked").exists()


def test_unreadable_format_falls_through_to_the_next_recipe(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recipe that cannot read the input (no HFS volume behind the signature / a CLI exiting
    non-zero) hands over to the next one instead of ending the extraction."""
    img = tmp_path / "odd.hfs"
    body = bytearray(4096)
    body[1024:1026] = b"BD"  # a signature with no plausible volume behind it
    img.write_bytes(bytes(body))

    def _cli_fails(archive: Path, dest: Path) -> None:
        raise subprocess.CalledProcessError(2, "7z")

    def _works(archive: Path, dest: Path) -> None:
        (dest / "payload").write_bytes(b"ok")

    monkeypatch.setitem(
        U._DISK_IMAGE_RECIPES, "hfs", (((), U._x_hfs), ((), _cli_fails), ((), _works))
    )
    detail = _tree(U.unpack(str(img), empty_kb))
    assert detail["extractor"] == "_works"
    assert (Path(detail["dest"]) / "payload").read_bytes() == b"ok"

    monkeypatch.setitem(U._DISK_IMAGE_RECIPES, "hfs", (((), U._x_hfs), ((), _cli_fails)))
    img2 = tmp_path / "odd2.hfs"
    img2.write_bytes(bytes(body))
    findings = U.unpack(str(img2), empty_kb)
    assert (
        "_x_hfs" in findings[0].detail["reason"]
        and "_cli_fails: exit 2" in (findings[0].detail["reason"])
    )


def test_hybrid_disc_routes_to_the_mac_view(tmp_path: Path) -> None:
    def img(name: str, at1024: bytes, at0: bytes = b"") -> Path:
        buf = bytearray(0x8800)
        buf[: len(at0)] = at0
        buf[1024 : 1024 + len(at1024)] = at1024
        buf[0x8001:0x8006] = b"CD001"
        p = tmp_path / name
        p.write_bytes(bytes(buf))
        return p

    assert U._disk_image_kind(hfs := img("a.bin", b"BD")) == "hfs"
    assert U._disk_image_kind(img("b.bin", b"H+")) == "hfsplus"
    assert U._disk_image_kind(img("c.bin", b"", b"ER")) == "apm"  # partitioned hybrid
    assert U._disk_image_kind(img("d.bin", b"")) == "iso"
    assert U._iso9660_view(hfs)


# --- HFS+ ------------------------------------------------------------------------------------


def _btree(records: list[bytes], node: int = 512) -> bytes:
    """A header node + ONE leaf node holding ``records`` (TN1150 node layout)."""
    head = bytearray(node)
    head[8] = 1  # header node
    struct.pack_into(">HIIIIHHII", head, 14, 1, 1, len(records), 1, 1, node, 516, 2, 0)
    leaf = bytearray(node)
    leaf[8], leaf[9] = 0xFF, 1
    struct.pack_into(">H", leaf, 10, len(records))
    offs, pos = [], 14
    assert sum(map(len, records)) + 2 * (len(records) + 1) + 14 <= node, "records overflow node"
    for r in records:
        offs.append(pos)
        leaf[pos : pos + len(r)] = r
        pos += len(r)
    offs.append(pos)
    for i, o in enumerate(offs):
        struct.pack_into(">H", leaf, node - 2 * (i + 1), o)
    return bytes(head + leaf)


def _key(parent: int, name: str) -> bytes:
    raw = name.encode("utf-16-be")
    return struct.pack(">HIH", 6 + len(raw), parent, len(raw) // 2) + raw


def _fork(size: int, extents: list[tuple[int, int]]) -> bytes:
    ext = b"".join(struct.pack(">II", *e) for e in extents).ljust(64, b"\x00")
    return struct.pack(">QII", size, 0, sum(c for _, c in extents)) + ext


def _folder(parent: int, name: str, cnid: int, dinfo: bytes = bytes(16)) -> bytes:
    rec = bytearray(88)
    struct.pack_into(">hHII", rec, 0, 1, 0, 0, cnid)
    rec[48:64] = dinfo
    return _key(parent, name) + bytes(rec)


def _file(parent: int, name: str, cnid: int, finfo: bytes, data: bytes, rsrc: bytes) -> bytes:
    rec = bytearray(248)
    struct.pack_into(">hHII", rec, 0, 2, 0, 0, cnid)
    rec[48:64] = finfo.ljust(16, b"\x00")
    rec[88:168], rec[168:248] = data, rsrc
    return _key(parent, name) + bytes(rec)


def _hfsplus_image(tmp_path: Path) -> Path:
    """Blocks of 4096: 0 = volume header, 1-2 = catalog, 3 = extents overflow, 4/6 = the two halves
    of a fragmented data fork (the second reached only through the overflow file), 5 = its
    resource fork, 7/8 = symlink targets."""
    bs = 4096
    stack = b"A" * bs + b"tail!"
    catalog = _btree(
        [
            _folder(1, "Vol", 2),
            _file(2, "Stack", 16, b"StakHSTU", _fork(len(stack), [(4, 1)]), _fork(3, [(5, 1)])),
            _folder(2, "Sub", 17, _DINFO),
            _file(17, "a/b", 18, b"TEXTttxt", _fork(0, []), _fork(0, [])),
            _file(17, "Café", 19, b"TEXTttxt", _fork(0, []), _fork(0, [])),
            _file(2, "link", 20, b"slnkrhap", _fork(5, [(7, 1)]), _fork(0, [])),
            _file(2, "nfd", 22, b"slnkrhap", _fork(10, [(9, 1)]), _fork(0, [])),
            _file(2, "dot", 23, b"slnkrhap", _fork(2, [(10, 1)]), _fork(0, [])),
            _file(17, "escape", 21, b"slnkrhap", _fork(8, [(8, 1)]), _fork(0, [])),
        ],
        node=4096,
    )
    # extents-overflow record: (fork 0 = data, cnid 16, from fork block 1) -> block 6
    overflow = _btree([struct.pack(">HBBII", 10, 0, 0, 16, 1) + _fork(0, [(6, 1)])[16:]])
    img = bytearray(11 * bs)
    vh = bytearray(512)
    vh[0:2], vh[2:4] = b"H+", struct.pack(">H", 4)
    struct.pack_into(">II", vh, 40, bs, 11)
    vh[192:272] = _fork(len(overflow), [(3, 1)])
    vh[272:352] = _fork(len(catalog), [(1, 2)])
    img[1024:1536] = vh
    img[bs : bs + len(catalog)] = catalog
    img[3 * bs : 3 * bs + len(overflow)] = overflow
    img[4 * bs : 5 * bs] = stack[:bs]
    img[5 * bs : 5 * bs + 3] = b"RSC"
    img[6 * bs : 6 * bs + 5] = stack[bs:]
    img[7 * bs : 7 * bs + 5] = b"Stack"
    img[8 * bs : 8 * bs + 8] = b"../Stack"
    img[9 * bs : 9 * bs + 10] = "Sub/Cafe\u0301".encode()
    img[10 * bs : 10 * bs + 2] = b"./"
    out = tmp_path / "plus.img"
    out.write_bytes(bytes(img))
    return out


def test_hfsplus_catalog_gives_finder_info_and_overflow_extents(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    detail = _tree(U.unpack(str(_hfsplus_image(tmp_path)), empty_kb))
    assert detail["container"] == "disk-image:hfsplus" and detail["filesystem"] == "hfsplus"
    out = Path(detail["dest"])
    assert (out / "Stack").read_bytes() == b"A" * 4096 + b"tail!"  # 2nd extent via overflow
    ad = _appledouble(out / "._Stack")
    assert ad[9][:8] == b"StakHSTU" and ad[2] == b"RSC"
    assert (out / "Sub" / "a:b").is_file()
    assert (out / "Sub" / "Café").is_file()  # NFD on disk -> NFC
    assert (out / "link").is_symlink() and (out / "link").read_bytes() == (
        out / "Stack"
    ).read_bytes()
    assert (out / "nfd").resolve() == (
        out / "Sub" / "Café"
    ).resolve()  # target follows the NFC name
    assert (out / "dot").is_symlink() and (out / "dot").resolve() == out.resolve()
    escape = out / "Sub" / "escape"  # a target that climbs is NOT recreated as a link
    assert not escape.is_symlink() and escape.read_bytes() == b"../Stack"
    dump = json.loads((out / _hfs.CATALOG_NAME).read_text(encoding="utf-8"))
    sub = next(e for e in dump["entries"] if e["path"] == "Sub")
    assert sub["window"] == [40, 50, 300, 400] and dump["notes"] == []


def test_7z_rsrc_streams_become_appledouble(tmp_path: Path) -> None:
    (tmp_path / "Doc").write_bytes(b"data")
    (tmp_path / "Doc:rsrc").write_bytes(b"fork")
    (tmp_path / "Only:rsrc").write_bytes(b"rsrc-only")
    assert _hfs.forks_to_appledouble(tmp_path) == 2
    assert _appledouble(tmp_path / "._Doc")[2] == b"fork"
    assert (tmp_path / "Only").read_bytes() == b""
    assert _appledouble(tmp_path / "._Only")[2] == b"rsrc-only"
    assert not list(tmp_path.glob("*:rsrc"))


# --- sidecars reach analysis -----------------------------------------------------------------


def test_finder_info_sidecar_is_read_by_magic_and_lands_on_its_data_fork(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    from autopsy.domain.phases.static import _tool_applies
    from autopsy.static.registry import REGISTRY
    from autopsy.static.tools.mac_resource import mac_resource

    (tmp_path / "Stack").write_bytes(b"stack data")
    side = tmp_path / "._Stack"
    side.write_bytes(_hfs.appledouble_header(b"StakHSTU", 0))
    spec = REGISTRY.get("mac_resource")
    assert _tool_applies(str(side), spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS)

    findings = mac_resource(str(side), empty_kb)
    # a type/creator label is the member's format — not a classic-Mac carrier / platform evidence
    assert [f.kind for f in findings] == ["format"]
    assert "carrier" not in findings[0].detail
    assert findings[0].target_path == str(tmp_path / "Stack")
    assert findings[0].detail["type_code"] == "Stak"
    assert findings[0].detail["creator_code"] == "HSTU"
    assert findings[0].detail["carrier_path"] == "._Stack"


def test_generated_finder_info_sidecars_are_not_cruft(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    findings = U.unpack(str(_hfs_image(tmp_path)), empty_kb)
    assert not any(f.detail.get("macosx_cruft") for f in findings if f.kind == "fork-carrier")


def test_deep_read_carrier_redirects_an_empty_data_fork_to_its_appledouble(
    tmp_path: Path,
) -> None:
    from autopsy.domain.phases._shared import deep_read_carrier

    husk = tmp_path / "Projector"
    husk.write_bytes(b"")
    side = tmp_path / "._Projector"
    side.write_bytes(_hfs.appledouble_header(b"APPLPJ93", 4) + b"CODE")
    assert deep_read_carrier(str(husk)) == str(side)


def test_sampling_keeps_fork_pairs_together_and_executables(tmp_path: Path) -> None:
    from autopsy.domain.phases.scope import _sample_members

    members = []
    for i in range(40):
        (tmp_path / f"f{i:02d}").write_bytes(b"x")
        (tmp_path / f"._f{i:02d}").write_bytes(_hfs.appledouble_header(b"PICTttxt", 0))
        members += [f"f{i:02d}", f"._f{i:02d}"]
    (tmp_path / "zz-app").write_bytes(b"")
    (tmp_path / "._zz-app").write_bytes(_hfs.appledouble_header(b"APPLPJ97", 0))
    (tmp_path / "zz-macho").write_bytes(b"\xfe\xed\xfa\xce" + bytes(28))
    members += ["zz-app", "._zz-app", "zz-macho"]

    kept, skipped = _sample_members(members, cap=50, root=tmp_path)
    assert skipped == 0  # 43 files on the disc, under the cap — the sidecars don't double it

    kept, skipped = _sample_members(members, cap=10, root=tmp_path)
    assert {"zz-app", "._zz-app", "zz-macho"} <= set(kept)
    for m in kept:  # never half a pair
        pair = m[2:] if m.startswith("._") else f"._{m}"
        assert pair in kept or pair not in members
    assert skipped == len(members) - len(kept)


def test_modern_finder_info_only_sidecar_is_no_mac_evidence(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    from autopsy.static.tools.mac_resource import mac_resource

    (tmp_path / "index.html").write_text("<html>")
    side = tmp_path / "._index.html"
    side.write_bytes(_hfs.appledouble_header(b"", 0))  # zero FinderInfo, no fork (a macOS zip)
    assert mac_resource(str(side), empty_kb) == []


def test_finder_info_only_volume_is_no_classic_mac_evidence(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """An HFS volume whose files carry type/creator but NO resource fork (modern macOS content)
    yields sidecars, but no fork-carrier finding — that would vote for a classic-Mac base VM."""
    vol = machfs.Volume()
    vol.name = "Vol"
    doc = machfs.File()
    doc.data, doc.type, doc.creator = b"text", b"TEXT", b"ttxt"
    vol["Doc"] = doc
    img = tmp_path / "plain.hfs"
    img.write_bytes(vol.write(800 * 1024, desktopdb=False))  # its Desktop file has a fork
    findings = U.unpack(str(img), empty_kb)
    assert _tree(findings)["sidecars"] >= 1
    assert not [f for f in findings if f.kind == "fork-carrier"]


def test_truncated_resource_fork_is_flagged_not_silent(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    from autopsy.static.tools.mac_resource import mac_resource

    side = tmp_path / "._Prog"
    side.write_bytes(_hfs.appledouble_header(b"APPLTEST", 4096) + b"\x00" * 10)  # 10 of 4096
    findings = mac_resource(str(side), empty_kb)
    notes = [f for f in findings if f.kind == "note"]
    assert notes and "declared 4096" in notes[0].summary
    assert any(f.kind == "fork-carrier" for f in findings)  # the fork exists, just cut short
