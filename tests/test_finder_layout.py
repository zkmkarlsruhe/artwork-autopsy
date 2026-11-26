"""Finder layout reader: the classic-Mac Finder layer (icon positions, folder windows, custom icon
designs) extracted from a synthetic HFS volume built with ``machfs`` — and from AppleDouble
FinderInfo when no catalog dump exists."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from autopsy.ai.investigate.leads import _deterministic_leads
from autopsy.domain.model import IntakeReport
from autopsy.domain.phases.findings import _is_identity_finding
from autopsy.static.tools import _hfs
from autopsy.static.tools.finder_layout import finder_layout

machfs = pytest.importorskip("machfs")
macresources = pytest.importorskip("macresources")

_ID = -16455  # kCustomIconResource


def _family(row: int) -> bytes:
    """A custom icon family whose ICN# repeats one 32-bit row as both image and mask."""
    icn = struct.pack(">I", row) * 32 * 2
    icl8 = bytes(255 if (row >> (31 - i % 32)) & 1 else 0 for i in range(1024))
    return macresources.make_file(
        [
            macresources.Resource(b"ICN#", _ID, data=icn),
            macresources.Resource(b"icl8", _ID, data=icl8),
        ]
    )


_LINES = _family(0xAAAAAAAA)  # 1-px vertical lines, 2-px pitch
_SOLID = _family(0xFFFFFFFF)


def _file(v: int, h: int, rsrc: bytes = _LINES, kind: bytes = b"PICT") -> object:
    f = machfs.File()
    f.data, f.rsrc, f.type, f.creator = b"\x00" * 10, rsrc, kind, b"ttxt"
    f.flags, f.x, f.y = 0x0400, v, h  # machfs packs (x, y) into fdLocation's (v, h) words
    return f


def _patch_folder(img: bytearray, parent: int, name: bytes, rect: tuple, scroll=(0, 0)) -> None:
    """Give a folder record a window (machfs writes a zero DInfo): rect (t, l, b, r), the
    hasCustomIcon flag, icon view, and the DXInfo scroll position."""
    rec = img.index(struct.pack(">IB", parent, len(name)) + name) - 2
    data = rec + ((img[rec] + 2) & ~1)
    assert img[data] == 1
    img[data + 22 : data + 38] = struct.pack(">4hHhhh", *rect, 0x0400, 0, 0, 0x0100)
    img[data + 38 : data + 42] = struct.pack(">hh", *scroll)


def _volume(tmp_path: Path) -> Path:
    vol = machfs.Volume()
    vol.name = "Vol"
    grid = machfs.Folder()
    vol["Grid"] = grid
    icon = machfs.File()  # the folder's custom icon: resource fork only, invisible
    icon.rsrc, icon.type, icon.creator, icon.flags = _SOLID, b"\x00" * 4, b"\x00" * 4, 0x4000
    grid["Icon\r"] = icon
    for r in range(5):
        for c in range(6):
            grid[f"g{r}{c}"] = _file(10 + 25 * r, 10 + 25 * c)
    grid["apart"] = _file(160, 180)  # one icon placed away from the figure
    desk = machfs.Folder()
    vol["Desktop Folder"] = desk
    for c, h in enumerate((100, 200, 300)):
        for k in range(24):
            desk[f"d{c}-{k:02}"] = _file(20 + 31 * k, h)
    for n in range(3):  # three applications on one desktop position
        desk[f"app{n}"] = _file(20, 960, _SOLID, b"APPL")
    vol["Empty"] = machfs.Folder()
    img = bytearray(vol.write(4 * 1024 * 1024))
    _patch_folder(img, 1, b"Vol", (40, 10, 400, 600))
    _patch_folder(img, 2, b"Grid", (50, 50, 250, 250), scroll=(0, 0))
    _patch_folder(img, 2, b"Empty", (300, 300, 400, 400))
    image = tmp_path / "disc.hfs"
    image.write_bytes(bytes(img))
    (tmp_path / "disc.hfs.unpacked").mkdir()
    _hfs.extract(image, tmp_path / "disc.hfs.unpacked", 1 << 30, 100_000)
    return image


def _ihdr(png: Path) -> tuple[int, int]:
    raw = png.read_bytes()
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"
    at = raw.index(b"IDAT")
    zlib.decompress(raw[at + 4 : at + 4 + struct.unpack_from(">I", raw, at - 4)[0]])
    return struct.unpack_from(">II", raw, 16)


def test_finder_layout_reads_windows_desktop_and_icon_designs(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    image = _volume(tmp_path)
    out = finder_layout(str(image), empty_kb)
    by = {f.detail.get("path", f.detail["scope"]): f for f in out}
    vol = by["volume"].detail
    # Custom icons grouped by CONTENT: 31 grid files + 75 desktop items, 2 designs (+ folder icon).
    ci = vol["custom_icons"]
    assert ci["designs"] == 2 and ci["dominate"] is True
    assert [d["items"] for d in ci["by_design"]] == [103, 4]
    assert ci["by_design"][0]["icn_ascii"][0] == "# " * 16
    assert vol["data_forks"]["under_1k"] == 106
    assert vol["data_forks"]["resource_fork_is_only_icon"] == 106
    assert vol["screen"] == {
        "extent": [765, 992],
        "extent_set_by": [vol["screen"]["extent_set_by"][0], "Desktop Folder/app0"],
        "smallest_standard_fit": "1024x768",
    }
    assert vol["open_on_mount"]["desktop_folder"] == "Desktop Folder"
    assert vol["needs_live_run"] and vol["empty_folders_with_window"] == 1

    grid = by["Grid"].detail
    assert grid["lattice"] | {"origin": None} == {
        "rows": 5,
        "cols": 6,
        "pitch_v": 25,
        "pitch_h": 25,
        "fill": 1.0,
        "origin": None,
        "size": [132, 157],
        "overlap_px": [7, 7],
        "apart": 1,
    }
    assert grid["window_rect"] == [50, 50, 250, 250] and grid["view"] == "0x0100"
    assert 0.5 < grid["coverage"] < 0.55 and "outside_canvas" not in grid
    assert _ihdr(Path(grid["schematic_file"])) == (200, 200)
    assert grid["schematic"].startswith("finder-layout/")

    desk = by["Desktop Folder"].detail
    assert desk["scope"] == "desktop"
    assert desk["vertical_bands"] == {"count": 3, "longest_px": 745, "spanning_canvas": 3}
    assert desk["stacked"] == {"positions": 1, "items": 3, "max_depth": 3}
    assert _ihdr(Path(desk["schematic_file"])) == (1024, 768)
    assert "Empty" not in by  # no placed items: summary-only

    assert all(_is_identity_finding(f) for f in out)  # never evicted by the finding cap
    empty_kb.findings.extend(out)
    leads = _deterministic_leads(empty_kb)
    assert "FINDER LAYER" in leads and "1024x768" in leads


def test_finder_layout_report_embeds_schematics(tmp_path: Path, empty_kb: IntakeReport) -> None:
    from autopsy.report.report_html import _finder_layout_html

    empty_kb.findings.extend(finder_layout(str(_volume(tmp_path)), empty_kb))
    html = _finder_layout_html(empty_kb)
    assert html.count("data:image/png;base64,") == 2 and "Finder layer" in html


def test_finder_layout_from_appledouble_without_catalog(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    root = tmp_path / "bundle.zip.unpacked" / "work"
    root.mkdir(parents=True)
    (tmp_path / "bundle.zip").write_bytes(b"")
    for r in range(3):
        for c in range(4):
            name = f"i{r}{c}"
            (root / name).write_bytes(b"")
            info = b"PICTttxt" + struct.pack(">Hhh", 0, 40 + 40 * r, 30 + 50 * c) + bytes(18)
            (root / f"._{name}").write_bytes(_hfs.appledouble_header(info, 0))
    (root / "no-sidecar").write_bytes(b"x" * 2000)  # counted, its Finder metadata unknown
    out = finder_layout(str(tmp_path / "bundle.zip"), empty_kb)
    forks = out[0].detail["data_forks"]
    assert (forks["files"], forks["empty"], forks["finder_info_unknown"]) == (13, 12, 1)
    win = next(f.detail for f in out if f.detail.get("path") == "work")
    assert (win["lattice"]["rows"], win["lattice"]["cols"]) == (3, 4)
    assert (win["lattice"]["pitch_v"], win["lattice"]["pitch_h"]) == (40, 50)
    assert {f.detail["carrier"] for f in out} == {"appledouble"}  # Finder metadata, no volume


def test_finder_layout_skips_member_targets(tmp_path: Path, empty_kb: IntakeReport) -> None:
    _volume(tmp_path)
    assert finder_layout(str(tmp_path / "disc.hfs.unpacked" / "Grid" / "g00"), empty_kb) == []


def test_appledouble_fallback_desktop_without_own_sidecar(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """FinderInfo stored AFTER a large resource fork is still read; a ``Desktop Folder`` with no
    sidecar of its own is still the desktop; invisible custom-icon items stay out of the stats."""
    desk = tmp_path / "b.zip.unpacked" / "Desktop Folder"
    desk.mkdir(parents=True)
    (tmp_path / "b.zip").write_bytes(b"")
    fork = bytes(8192)
    for k in range(8):
        (desk / f"i{k}").write_bytes(b"")
        flags = 0x4400 if k == 7 else 0
        info = b"PICTttxt" + struct.pack(">Hhh", flags, 20 + 31 * k, 600) + bytes(18)
        head = struct.pack(">II16sH", 0x00051607, 0x00020000, b"", 2)
        head += struct.pack(">III", 2, 50, len(fork)) + struct.pack(">III", 9, 50 + len(fork), 32)
        (desk / f"._i{k}").write_bytes(head + fork + info)
    out = finder_layout(str(tmp_path / "b.zip"), empty_kb)
    vol = out[0].detail
    assert vol["open_on_mount"]["desktop_folder"] == "Desktop Folder"
    assert vol["visible_items"] == 8 and vol["custom_icons"]["items"] == 0
    assert vol["screen"]["extent"] == [20 + 31 * 6 + 32, 632]
    assert out[1].detail["scope"] == "desktop"
    assert out[1].detail["vertical_bands"]["count"] == 1


def _ad_tree(tmp_path: Path, folders: dict[str, tuple[int, int]]) -> Path:
    """AppleDouble-only bundle: per root folder (flags, put-away dir ID of its 4 items)."""
    root = tmp_path / "c.zip.unpacked"
    for name, (flags, put) in folders.items():
        d = root / name
        d.mkdir(parents=True)
        dinfo = struct.pack(">4hHhhh", 40, 40, 300, 300, flags, 0, 0, 0x0100) + bytes(16)
        (root / f"._{name}").write_bytes(_hfs.appledouble_header(dinfo, 0))
        for k in range(4):
            (d / f"i{k}").write_bytes(b"")
            info = b"PICTttxt" + struct.pack(">Hhh", 0, 20, 40 + 40 * k) + bytes(14)
            (d / f"._i{k}").write_bytes(_hfs.appledouble_header(info + struct.pack(">I", put), 0))
    (tmp_path / "c.zip").write_bytes(b"")
    return tmp_path / "c.zip"


@pytest.mark.parametrize(
    ("folders", "want"),
    [
        # a Finder-made (name-locked) folder whose items were put away onto the desktop: any name
        ({"Zz": (0x1000, 99), "Other": (0, 0)}, ("Zz", "structure")),
        # a localized name with no structural signal: the name list is the fallback
        ({"Schreibtisch": (0, 0), "Other": (0, 0)}, ("Schreibtisch", "name")),
        # two structural candidates (desktop + a trash): the localized name decides
        ({"Bureau": (0x1000, 99), "Corbeille": (0x4000, 99)}, ("Bureau", "structure+name")),
        # two candidates, no known name: undecided rather than a guess
        ({"Aa": (0x1000, 99), "Bb": (0x4000, 99)}, (None, None)),
        # a populated Trash (put-away IDs too) never displaces a recognised desktop...
        ({"Desktop Folder": (0, 0), "Trash": (0x4000, 99)}, ("Desktop Folder", "name")),
        # ...and is never the desktop on its own
        ({"Aa": (0, 0), "Papierkorb": (0x4000, 99)}, (None, None)),
    ],
)
def test_desktop_folder_found_by_structure_then_name(
    tmp_path: Path, empty_kb: IntakeReport, folders: dict, want: tuple
) -> None:
    vol = finder_layout(str(_ad_tree(tmp_path, folders)), empty_kb)[0].detail["open_on_mount"]
    assert (vol["desktop_folder"], vol["desktop_folder_by"]) == want


def test_web_report_card_shows_finder_layer_with_served_schematic() -> None:
    from tests.test_web_report_card import _render

    finding = {
        "kind": "finder-layout",
        "summary": "Finder layout of the desktop: 3 placed icon(s)",
        "detail": {"scope": "desktop", "schematic": "finder-layout/0123456789.png"},
    }
    html = _render(manifest={"verdict": "x", "findings": [finding]})
    assert "Finder layer" in html and "3 placed icon(s)" in html
    assert 'src="/ui/jobs/j/finder-layout/0123456789.png"' in html


async def test_web_schematic_route_serves_only_tool_names(tmp_path: Path) -> None:
    from fastapi import HTTPException

    from autopsy.web.routes.pages import ui_job_finder_layout

    class _Storage:
        def reports_path(self, job_id: str) -> str:
            return str(tmp_path / job_id)

    for job in ("j", "work.v1"):  # drive job ids carry dots
        (tmp_path / job / "finder-layout").mkdir(parents=True, exist_ok=True)
        (tmp_path / job / "finder-layout" / "0123456789.png").write_bytes(b"\x89PNG")
        resp = await ui_job_finder_layout(job, "0123456789.png", _Storage())  # type: ignore[arg-type]
        assert resp.media_type == "image/png"
    for job, name in (("j", "manifest.json"), ("..", "0123456789.png"), ("j", "aaaaaaaaaa.png")):
        with pytest.raises(HTTPException):
            await ui_job_finder_layout(job, name, _Storage())  # type: ignore[arg-type]


@pytest.mark.parametrize(("budget", "partial"), [(109, False), (5, True)])
def test_icon_read_budget_counts_only_custom_icon_reads(
    tmp_path: Path,
    empty_kb: IntakeReport,
    monkeypatch: pytest.MonkeyPatch,
    budget: int,
    partial: bool,
) -> None:
    """Only the 109 flagged custom-icon items (107 readable + the volume and one folder flagged
    without an icon file) spend the read budget — not the folders, invisible files and Finder
    databases around them; running out marks the icon statistics partial."""
    import autopsy.static.tools.finder_layout as fl

    monkeypatch.setattr(fl, "_MAX_ICON_READS", budget)
    ci = finder_layout(str(_volume(tmp_path)), empty_kb)[0].detail["custom_icons"]
    assert ci["partial"] is partial
    assert ci["items"] == 107 if not partial else ci["items"] <= budget
