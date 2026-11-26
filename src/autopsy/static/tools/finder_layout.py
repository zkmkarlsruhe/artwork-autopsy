"""Finder layout reader — the classic-Mac Finder state of an unpacked volume, read as content.

On a classic Mac OS disc the Finder draws what the catalog records: every folder's window rect,
view and scroll, every item's icon position, and (``hasCustomIcon``) the item's own icon family in
its resource fork. A work can be made of exactly that — icons placed on tight lattices so a window
becomes a drawing, a ``Desktop Folder`` that floods the desktop on mount, nearly empty files whose
only content is their icon. None of it is in a data fork, so no other tool sees it.

This tool EXTRACTS the layer; the analyst JUDGES whether it is authored. Per folder window: rect,
view, scroll, item count and positions, and the structure the positions form (lattice: rows x
cols, pitch, fill; continuous bands; items stacked on one position; coverage of the window; items
placed outside it). Per volume: custom icons grouped by icon CONTENT (distinct designs and their
use), data-fork sizes, a screen-size hint from the union of desktop/window extents, and what the
disc records about windows opening on mount. A PNG schematic (the real icons at their positions)
is written for the notable windows.

Input: the unpack tool's catalog dump (``.hfs-catalog.json``); without one, the FinderInfo of the
AppleDouble sidecars (``._name``) found in the tree. Runs ONCE per bundle (the bundle pass).
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from bisect import bisect_right
from collections import Counter
from itertools import pairwise
from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped
from autopsy.static.tools._hfs import CATALOG_NAME
from autopsy.static.tools.entry_point import _catalog, _finder_word, _workspace_root
from autopsy.static.tools.mac_resource import (
    _parse_resource_fork,
    _resource_body,
    appledouble_finder_info,
    resource_fork,
)

_SRC = "finder_layout (HFS catalog / FinderInfo)"

#: Large-icon cell (px) — what a Finder icon-view position anchors (top-left of the 32x32 icon).
_ICON = 32
#: kCustomIconResource: the ID of the icon family a ``hasCustomIcon`` item carries.
_CUSTOM_ICON_ID = -16455
_ICON_TYPES = ("ICN#", "icl8", "icl4", "ics#", "ics8", "ics4")
_FF_CUSTOM_ICON = 0x0400
_FF_INVISIBLE = 0x4000
#: Names of the root-level folder whose items the Finder shows ON THE DESKTOP (global coordinates),
#: as localized Mac OS releases name it (en/de/fr/nl/ja). The volume header records no desktop
#: folder (HFS drFndrInfo / HFS+ finderInfo words: blessed System Folder, startup app, open-on-
#: mount folder, OS 8/9 + OS X System Folder, volume ID), so the name is a FALLBACK behind the
#: structural signal (``_desktop_folder``). The catalog dump decodes names as MacRoman, so a
#: Japanese (Shift-JIS) name is matched in that decoding.
_DESKTOP_NAMES = frozenset(
    {
        "desktop folder",
        "schreibtisch",
        "schreibtischordner",
        "dossier bureau",
        "bureau",
        "bureaubladmap",
        "bureaublad",
        "デスクトップフォルダ".encode("shift_jis").decode("mac_roman").lower(),
    }
)
#: ...and of the Trash, which also keeps put-away IDs on its items and must never pass as desktop.
_TRASH_NAMES = frozenset(
    {
        "trash",
        "papierkorb",
        "corbeille",
        "prullenmand",
        "ゴミ箱".encode("shift_jis").decode("mac_roman").lower(),
    }
)
_FF_ON_DESK = 0x0001  # kIsOnDesk (System 6: an item shown on the desktop)
_FF_NAME_LOCKED = 0x1000  # set by the Finder on its own special folders
#: Standard classic-Mac screen sizes (w, h), smallest first — the screen-size hint picks from these.
_SCREENS = (
    (512, 342),
    (640, 480),
    (800, 600),
    (832, 624),
    (1024, 768),
    (1152, 870),
    (1280, 1024),
    (1600, 1200),
)
#: fdLocation values meaning "never placed" (the Finder auto-places such an item).
_UNPLACED = ([0, 0], [-1, -1])
#: Coordinates within this many px fall on one row / column (hand-placed lattices drift by 1-2 px).
_TOL = 3
#: A window with fewer placed items is only counted in the volume summary.
_MIN_ITEMS = 6
_MAX_VOLUMES = 8
_MAX_ICON_READS = 20000  # per volume: icon hashing reads one resource fork per custom-icon item
_MAX_WINDOW_FINDINGS = 12
_MAX_RENDERS = 8
_MAX_CANVAS = 2048
_MAX_RENDER_ITEMS = 5000  # ponytail: per-pixel Python loop; numpy/Pillow if windows get bigger
_MAX_ICON_FORK = 1024 * 1024  # an icon family is ~3 KB; an application's fork is read up to this
_MAX_SIDECAR_DIRS = 5000  # AppleDouble fallback walk bound
#: Static facts vs what only a running Finder can show (carried on the volume summary).
_NEEDS_LIVE = [
    "whether the Finder keeps the stored positions on mount or re-snaps them ('Always snap to "
    "grid' / Clean Up are host Finder preferences, not stored with the files)",
    "how item names render under the icons (labels at pitches under ~40 px collide)",
    "which windows actually open on mount and their stacking order",
    "the desktop pattern and colours behind transparent icon areas",
    "the Finder's draw order for overlapping icons (the schematic uses catalog order)",
]


def _placed(loc: object) -> bool:
    """A real stored position: two ints (the dump is a file in the tree — never trust its types)."""
    return (
        isinstance(loc, list)
        and len(loc) == 2
        and all(type(x) is int for x in loc)
        and loc not in _UNPLACED
    )


def _s16(info: bytes, off: int, n: int) -> list[int]:
    return list(struct.unpack_from(f">{n}h", info, off)) if len(info) >= off + 2 * n else []


# ── icon content ────────────────────────────────────────────────────────────────────────────────


def _mac_clut8() -> list[tuple[int, int, int]]:
    """The standard Mac OS 8-bit system palette (what ``icl8`` indexes)."""
    lv = (0xFF, 0xCC, 0x99, 0x66, 0x33, 0x00)
    pal = [(r, g, b) for r in lv for g in lv for b in lv][:215]
    ramp = (0xEE, 0xDD, 0xBB, 0xAA, 0x88, 0x77, 0x55, 0x44, 0x22, 0x11)
    pal += [(x, 0, 0) for x in ramp] + [(0, x, 0) for x in ramp] + [(0, 0, x) for x in ramp]
    return pal + [(x, x, x) for x in ramp] + [(0, 0, 0)]


_CLUT8 = _mac_clut8()


class _Icons:
    """Custom icon families grouped by content: one hash per distinct design."""

    def __init__(self) -> None:
        self.bodies: dict[str, dict[str, bytes]] = {}  # design hash -> {type: body}
        self.use: Counter[str] = Counter()
        self.samples: dict[str, list[str]] = {}
        self.icon_only_forks = 0  # custom-icon files whose resource fork holds nothing else
        self.partial = False  # the read budget ran out: the icon stats cover only part

    def read(self, sidecar: Path, item: str, count_fork: bool = False) -> str | None:
        try:
            fork = resource_fork(str(sidecar)) if sidecar.stat().st_size <= _MAX_ICON_FORK else b""
        except OSError:
            return None
        if count_fork and fork:
            try:
                if set(_parse_resource_fork(fork)) <= set(_ICON_TYPES):
                    self.icon_only_forks += 1
            except (ValueError, struct.error):
                pass
        fam = {t: _resource_body(fork, t, 1024, _CUSTOM_ICON_ID) for t in _ICON_TYPES}
        if not any(fam.values()):
            return None
        h = hashlib.sha1(b"".join(t.encode() + b for t, b in fam.items())).hexdigest()[:12]
        self.bodies.setdefault(h, fam)
        self.use[h] += 1
        self.samples.setdefault(h, [])
        if len(self.samples[h]) < 3:
            self.samples[h].append(item)
        return h

    def pixels(self, h: str) -> list[tuple[int, int, int] | None] | None:
        """32x32 RGB (None = transparent) from ``icl8`` (else 1-bit ``ICN#``) under the ICN# mask."""
        fam = self.bodies.get(h, {})
        icn, icl8 = fam.get("ICN#", b""), fam.get("icl8", b"")
        if len(icn) < 256:
            return None
        out: list[tuple[int, int, int] | None] = []
        for i in range(1024):
            if not (icn[128 + i // 8] >> (7 - i % 8)) & 1:
                out.append(None)
            elif len(icl8) >= 1024:
                out.append(_CLUT8[icl8[i]])
            else:
                out.append((0, 0, 0) if (icn[i // 8] >> (7 - i % 8)) & 1 else (255, 255, 255))
        return out

    def designs(self, items: int) -> list[dict]:
        rows = []
        for n, (h, used) in enumerate(self.use.most_common(16)):
            fam = self.bodies[h]
            icn, icl8 = fam.get("ICN#", b""), fam.get("icl8", b"")
            row: dict = {"design": h, "items": used, "share": round(used / max(items, 1), 3)}
            row["sample"] = self.samples[h]
            row["types"] = [t for t in _ICON_TYPES if fam[t]]
            if len(icn) >= 256:
                bits = [(icn[i // 8] >> (7 - i % 8)) & 1 for i in range(2048)]
                row["ink"] = round(sum(bits[:1024]) / 1024, 3)
                row["mask"] = round(sum(bits[1024:]) / 1024, 3)
                if n < 4:  # the ICN# itself, so the analyst can SEE the design ('#' ink, '.' paper)
                    row["icn_ascii"] = [
                        "".join(
                            (
                                " "
                                if not bits[1024 + y * 32 + x]
                                else "#"
                                if bits[y * 32 + x]
                                else "."
                            )
                            for x in range(32)
                        )
                        for y in range(32)
                    ]
            if len(icl8) >= 1024:
                row["icl8_colours"] = len(set(icl8[:1024]))
            rows.append(row)
        return rows


# ── layout structure ────────────────────────────────────────────────────────────────────────────


def _axis(vals: list[int]) -> list[int]:
    """Row/column starts: sorted distinct values, neighbours within ``_TOL`` merged."""
    out: list[int] = []
    last = None
    for v in sorted(set(vals)):
        if last is None or v - last > _TOL:
            out.append(v)
        last = v
    return out


def _idx(axis: list[int], v: int) -> int:
    return bisect_right(axis, v) - 1


def _pitch(axis: list[int]) -> tuple[int, float]:
    """(typical step, share of steps within ``_TOL`` of it) along one axis."""
    steps = [b - a for a, b in pairwise(axis)]
    if not steps:
        return 0, 0.0
    mode = Counter(steps).most_common(1)[0][0]
    near = sorted(s for s in steps if abs(s - mode) <= _TOL)
    return near[len(near) // 2], len(near) / len(steps)


def _lattice(pts: list[tuple[int, int]]) -> dict | None:
    """Rows x cols lattice the (v, h) positions sit on, or None when they form none. An item alone
    in both its row and its column (one icon placed apart from the figure) is not part of it."""
    ys, xs = _axis([p[0] for p in pts]), _axis([p[1] for p in pts])
    rows, cols = Counter(_idx(ys, p[0]) for p in pts), Counter(_idx(xs, p[1]) for p in pts)
    apart = {p for p in pts if rows[_idx(ys, p[0])] == 1 and cols[_idx(xs, p[1])] == 1}
    if apart and len(pts) - len(apart) >= 4:
        pts = [p for p in pts if p not in apart]
        ys, xs = _axis([p[0] for p in pts]), _axis([p[1] for p in pts])
    if len(xs) < 2 or len(ys) < 2:
        return None
    cells = {(_idx(ys, v), _idx(xs, h)) for v, h in pts}
    fill = len(cells) / (len(xs) * len(ys))
    (px, sx), (py, sy) = _pitch(xs), _pitch(ys)
    if fill < 0.5 or min(sx, sy) < 0.6:
        return None
    return {
        "rows": len(ys),
        "cols": len(xs),
        "pitch_v": py,
        "pitch_h": px,
        "fill": round(fill, 2),
        "origin": [ys[0], xs[0]],
        "size": [ys[-1] + _ICON - ys[0], xs[-1] + _ICON - xs[0]],
        # Icons closer than their own size touch/overlap: the window shows one continuous figure.
        "overlap_px": [max(0, _ICON - py), max(0, _ICON - px)],
        "apart": len(apart),
    }


def _bands(pts: list[tuple[int, int]], vertical: bool, span: int) -> dict | None:
    """Continuous runs of >=3 abutting/overlapping icons along one column (vertical) or row."""
    key, run = (1, 0) if vertical else (0, 1)
    axis = _axis([p[key] for p in pts])
    lines: dict[int, list[int]] = {}
    for p in pts:
        lines.setdefault(_idx(axis, p[key]), []).append(p[run])
    lengths: list[int] = []
    for vals in lines.values():
        vals = sorted(set(vals))
        start = prev = vals[0]
        n = 1
        for v in [*vals[1:], None]:
            if v is not None and v - prev <= _ICON:
                prev, n = v, n + 1
                continue
            if n >= 3:
                lengths.append(prev + _ICON - start)
            if v is not None:
                start = prev = v
                n = 1
    if not lengths:
        return None
    return {
        "count": len(lengths),
        "longest_px": max(lengths),
        "spanning_canvas": sum(n >= 0.9 * span for n in lengths) if span else 0,
    }


def _structure(pts: list[tuple[int, int]], canvas: tuple[int, int, int, int] | None) -> dict:
    """Deterministic layout signals for one window's placed (v, h) icon positions. ``canvas`` =
    (top, left, height, width) of the visible area in the same coordinates, when known."""
    out: dict = {
        "bbox": [
            min(p[0] for p in pts),
            min(p[1] for p in pts),
            max(p[0] for p in pts) + _ICON,
            max(p[1] for p in pts) + _ICON,
        ]
    }
    stacks = [n for n in Counter(pts).values() if n > 1]
    if stacks:
        out["stacked"] = {"positions": len(stacks), "items": sum(stacks), "max_depth": max(stacks)}
    if lat := _lattice(pts):
        out["lattice"] = lat
    t, left, hgt, wid = canvas or (0, 0, 0, 0)
    for name, vertical, span in (("vertical_bands", True, hgt), ("horizontal_bands", False, wid)):
        if b := _bands(pts, vertical, span):
            out[name] = b
    if canvas and 0 < hgt * wid <= _MAX_CANVAS * _MAX_CANVAS:
        cover = bytearray(hgt * wid)
        for v, h in set(pts):
            y0, y1 = max(v - t, 0), min(v - t + _ICON, hgt)
            x0, x1 = max(h - left, 0), min(h - left + _ICON, wid)
            for y in range(y0, y1) if x0 < x1 else ():
                cover[y * wid + x0 : y * wid + x1] = b"\x01" * (x1 - x0)
        out["coverage"] = round(sum(cover) / (hgt * wid), 3)
        outside = sum(
            1
            for v, h in pts
            if v + _ICON <= t or v >= t + hgt or h + _ICON <= left or h >= left + wid
        )
        if outside:
            out["outside_canvas"] = outside
    return out


def _describe(s: dict, canvas_name: str) -> str:
    bits = []
    if lat := s.get("lattice"):
        ov = max(lat["overlap_px"])
        bits.append(
            f"{lat['cols']}x{lat['rows']} lattice at {lat['pitch_h']}x{lat['pitch_v']} px pitch"
            + (f" (icons overlap by up to {ov} px)" if ov else "")
        )
    for key, word in (("vertical_bands", "vertical"), ("horizontal_bands", "horizontal")):
        if b := s.get(key):
            bits.append(
                f"{b['count']} continuous {word} band(s)"
                + (
                    f", {b['spanning_canvas']} spanning the {canvas_name}"
                    if b["spanning_canvas"]
                    else ""
                )
            )
    if st := s.get("stacked"):
        bits.append(f"{st['items']} items stacked on {st['positions']} shared position(s)")
    if "coverage" in s:
        bits.append(f"icons cover {round(100 * s['coverage'])}% of the {canvas_name}")
    if s.get("outside_canvas"):
        bits.append(f"{s['outside_canvas']} item(s) placed outside the {canvas_name}")
    return "; ".join(bits) or "no regular structure"


def _notable(s: dict, placed: int) -> bool:
    return placed >= _MIN_ITEMS and bool(
        s.keys() & {"lattice", "vertical_bands", "horizontal_bands", "stacked", "outside_canvas"}
        or s.get("coverage", 0) >= 0.2
    )


# ── PNG schematic (stdlib: zlib + struct) ───────────────────────────────────────────────────────


def _png(width: int, height: int, rgb: bytearray) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    stride = width * 3
    raw = b"".join(b"\x00" + rgb[y * stride : (y + 1) * stride] for y in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _render(
    items: list[tuple[int, int, str | None]], canvas: tuple[int, int, int, int], icons: _Icons
) -> bytes:
    """The visible canvas with every item's icon (or an outline when it has no readable custom
    icon) at its stored position, drawn in catalog order over a neutral grey."""
    t, left, hgt, wid = canvas
    img = bytearray(b"\x99\x99\x99" * (wid * hgt))
    cache: dict[str | None, list | None] = {}
    for v, h, design in items[:_MAX_RENDER_ITEMS]:
        px = cache.setdefault(design, icons.pixels(design) if design else None)
        for i in range(1024):
            y, x = v - t + i // 32, h - left + i % 32
            if not (0 <= y < hgt and 0 <= x < wid):
                continue
            if px is None:
                c: tuple[int, int, int] | None = (
                    (0x33, 0x33, 0x33) if i // 32 in (0, 31) or i % 32 in (0, 31) else None
                )
            else:
                c = px[i]
            if c is not None:
                o = (y * wid + x) * 3
                img[o : o + 3] = bytes(c)
    return _png(wid, hgt, img)


# ── catalog sources ─────────────────────────────────────────────────────────────────────────────


def _sidecar(vol: Path, rel: str) -> Path:
    p = vol / rel
    return p.parent / f"._{p.name}"


def _from_appledouble(root: Path) -> dict[str, dict]:
    """Catalog-shaped entries from the FinderInfo of AppleDouble sidecars (no catalog dump)."""
    entries: dict[str, dict] = {}
    for n, d in enumerate(p for p in [root, *root.rglob("*")] if p.is_dir()):
        if n >= _MAX_SIDECAR_DIRS:
            break
        rel_d = "" if d == root else d.relative_to(root).as_posix()
        # every directory is a folder entry, sidecar or not (its window is then simply unknown)
        entries.setdefault(
            rel_d, {"path": rel_d, "name": d.name, "kind": "folder", "finder_flags": 0}
        )
        for f in d.iterdir():
            if f.is_file() and not f.name.startswith("._"):
                # every file counts, its Finder metadata unknown until a sidecar supplies it
                rel_f = f.relative_to(root).as_posix()
                entries.setdefault(
                    rel_f,
                    {"path": rel_f, "name": f.name, "kind": "file", "finder_flags": 0}
                    | {"data_size": f.stat().st_size, "finder_info_known": False},
                )
        for side in d.glob("._*"):
            target = d / side.name[2:]
            try:
                # the FinderInfo entry may sit after a resource fork: read up to the icon-fork cap
                info = appledouble_finder_info(read_capped(side, _MAX_ICON_FORK))
            except OSError:
                continue
            if len(info) < 16 or not target.exists():
                continue
            rel = target.relative_to(root).as_posix()
            e: dict = {
                "path": rel,
                "name": target.name,
                "kind": "folder" if target.is_dir() else "file",
                "finder_flags": struct.unpack_from(">H", info, 8)[0],
                "location": _s16(info, 10, 2),
                "finder_info": info.hex(),
            }
            if target.is_dir():
                e.update(window=_s16(info, 0, 4), view=_s16(info, 14, 1)[0])
            else:
                e.update(type=info[:4].decode("mac_roman"), data_size=target.stat().st_size)
            entries[rel] = e
    return entries


# ── per volume ──────────────────────────────────────────────────────────────────────────────────


def _screen_hint(extent_v: int, extent_h: int) -> str | None:
    return next((f"{w}x{h}" for w, h in _SCREENS if w >= extent_h and h >= extent_v), None)


def _desktop_folder(folders: dict[str, dict], entries: dict[str, dict]) -> tuple[str | None, str]:
    """(path, how) of the volume's desktop folder — a root-level folder.

    Structural signal first: a Finder-made folder (name-locked or invisible) at the root whose
    items mostly record being put on the desktop — ``kIsOnDesk``, or an ``fdPutAway``/``frPutAway``
    (FXInfo/DXInfo bytes 12-16) naming another folder, which the Finder writes when an item is
    moved onto the desktop. A recognised localized desktop name wins over the signal; a folder
    with a Trash name never qualifies (trashed items keep their put-away IDs too); several
    unnamed candidates leave the desktop undecided."""
    roots = {r: e for r, e in folders.items() if r and "/" not in r}
    kids: dict[str, list[dict]] = {}
    for rel, e in entries.items():
        if "/" in rel and rel.split("/", 1)[0] in roots and rel.count("/") == 1:
            kids.setdefault(rel.split("/", 1)[0], []).append(e)

    def _on_desk(e: dict, parent: object) -> bool:
        info = bytes.fromhex(str(e.get("finder_info") or ""))
        put = struct.unpack_from(">I", info, 28)[0] if len(info) >= 32 else 0
        return bool(int(e.get("finder_flags") or 0) & _FF_ON_DESK) or put not in (0, parent)

    structural = [
        r
        for r, e in roots.items()
        if int(e.get("finder_flags") or 0) & (_FF_NAME_LOCKED | _FF_INVISIBLE)
        and r.lower() not in _TRASH_NAMES
        and (items := kids.get(r))
        and sum(_on_desk(k, e.get("cnid")) for k in items) * 2 >= len(items)
    ]
    named = next((r for r in roots if r.lower() in _DESKTOP_NAMES), None)
    if named is not None:  # a recognised desktop is never displaced by another candidate
        return named, "structure+name" if named in structural else "name"
    if len(structural) == 1:
        return structural[0], "structure"
    return None, ""


def _volume(
    vol: Path, record: dict, entries: dict[str, dict], out_dir: Path, *, carrier: str
) -> list[Finding]:
    """``carrier``: ``hfs-catalog`` (a volume's own catalog — the copy IS a disc/volume) or
    ``appledouble`` (sidecars a Mac left in a folder or zip — Finder metadata, no volume)."""
    evidence = (
        "HFS catalog FinderInfo" if carrier == "hfs-catalog" else "AppleDouble sidecar FinderInfo"
    )
    icons = _icons_for(vol, entries)
    kids: dict[str, list[dict]] = {}
    for rel, e in entries.items():
        if rel and not (int(e.get("finder_flags") or 0) & _FF_INVISIBLE):
            kids.setdefault(rel.rsplit("/", 1)[0] if "/" in rel else "", []).append(e)
    visible = sum(len(v) for v in kids.values())
    if not visible:
        return []
    folders = {rel: e for rel, e in entries.items() if e.get("kind") == "folder"}
    desktop, desktop_by = _desktop_folder(folders, entries)

    # Screen extents: desktop icons (global coordinates) and every stored folder window rect.
    ext: dict[str, tuple[int, str]] = {"v": (0, ""), "h": (0, "")}

    def _grow(axis: str, val: int, what: str) -> None:
        if val > ext[axis][0]:
            ext[axis] = (val, what)

    for e in kids.get(desktop, []) if desktop is not None else []:
        loc = e.get("location") or []
        if _placed(loc):
            _grow("v", loc[0] + _ICON, e["path"])
            _grow("h", loc[1] + _ICON, e["path"])
    rects = {r: e["window"] for r, e in folders.items() if len(e.get("window") or []) == 4}
    for r, w in rects.items():
        if any(w):
            _grow("v", w[2], r or "(root window)")
            _grow("h", w[3], r or "(root window)")
    hint = _screen_hint(ext["v"][0], ext["h"][0]) if ext["v"][0] else None
    sw, sh = (int(x) for x in hint.split("x")) if hint else (0, 0)

    windows: list[dict] = []
    for rel, items in kids.items():
        e = folders.get(rel, {})
        placed = [it for it in items if _placed(it.get("location"))]
        if not placed:
            continue
        pts = [(it["location"][0], it["location"][1]) for it in placed]
        info = bytes.fromhex(str(e.get("finder_info") or ""))
        rect = rects.get(rel) or []
        scroll = _s16(info, 16, 2) if rel != desktop else [0, 0]
        if rel == desktop:
            scope, canvas = "desktop", ((0, 0, sh, sw) if hint else None)
        else:
            scope = "root" if rel == "" else "window"
            canvas = (
                (scroll[0], scroll[1], rect[2] - rect[0], rect[3] - rect[1])
                if len(rect) == 4 and rect[2] > rect[0] and rect[3] > rect[1] and len(scroll) == 2
                else None
            )
        s = _structure(pts, canvas)
        designs = Counter(it.get("_design") for it in placed if it.get("_design"))
        w = {
            "scope": scope,
            "path": rel,
            "items": len(items),
            "placed": len(placed),
            "window_rect": rect or None,
            "view": f"0x{int(e['view']):04x}" if isinstance(e.get("view"), int) else None,
            "scroll": scroll or None,
            **s,
            "custom_icon_designs": dict(designs.most_common(8)),
            "custom_icon_share": round(sum(designs.values()) / len(placed), 3),
            "_items": [(it["location"][0], it["location"][1], it.get("_design")) for it in placed],
            "_canvas": canvas,
        }
        w["notable"] = scope == "desktop" or _notable(s, len(placed))
        windows.append(w)

    notable = sorted(
        (w for w in windows if w["notable"]), key=lambda w: (w["scope"] != "desktop", -w["placed"])
    )[:_MAX_WINDOW_FINDINGS]
    findings: list[Finding] = []
    for n, w in enumerate(notable):
        canvas = w.pop("_canvas")
        items = w.pop("_items")
        if n < _MAX_RENDERS:
            if canvas is None:  # no stored window: draw the items' own bounding box
                b = w["bbox"]
                canvas = (b[0], b[1], b[2] - b[0], b[3] - b[1])
            if 0 < canvas[2] <= _MAX_CANVAS and 0 < canvas[3] <= _MAX_CANVAS:
                out_dir.mkdir(parents=True, exist_ok=True)
                key = f"{vol}/{w['path']}".encode("utf-8", "surrogateescape")
                name = f"{hashlib.sha1(key).hexdigest()[:10]}.png"
                (out_dir / name).write_bytes(_render(items, canvas, icons))
                w["schematic"] = f"finder-layout/{name}"
                w["schematic_file"] = str(out_dir / name)
                w["schematic_canvas"] = list(canvas)
        where = {"desktop": "the desktop (Desktop Folder)", "root": "the volume's root window"}
        canvas_name = "screen" if w["scope"] == "desktop" else "window"
        findings.append(
            Finding(
                kind="finder-layout",
                layer=Layer.GUEST,
                summary=f"Finder layout of {where.get(w['scope'], repr(w['path']))}: "
                f"{w['placed']} placed icon(s) — {_describe(w, canvas_name)}",
                detail={k: v for k, v in w.items() if k != "notable"} | {"carrier": carrier},
                evidence=f"{evidence} (fdLocation / frRect / frScroll / frView)",
                source_tool=_SRC,
                target_path=str(vol / w["path"]) if w["path"] else str(vol),
            )
        )
    for w in windows:
        w.pop("_items", None)
        w.pop("_canvas", None)

    files = [  # the visible files: the Finder's own databases and icon files are not content
        e
        for e in entries.values()
        if e.get("kind") == "file" and not int(e.get("finder_flags") or 0) & _FF_INVISIBLE
    ]
    custom = sum(icons.use.values())
    by_type: dict[str, list[int]] = {}
    for e in files:
        by_type.setdefault(str(e.get("type") or ""), []).append(int(e.get("data_size") or 0))
    empty_windows = [r for r in folders if r not in kids and any(rects.get(r) or [])]
    mount_folder = _finder_word(record, 2)
    ofl = next(
        (e for r, e in entries.items() if "/" not in r and r.lower().startswith("openfolderlist")),
        None,
    )
    summary = {
        "scope": "volume",
        "carrier": carrier,
        "volume": str(record.get("name") or vol.name),
        "visible_items": visible,
        "folders": len(folders) - 1,
        "windows_with_placed_items": len(windows),
        "notable_windows": [w["path"] for w in notable],
        "empty_folders_with_window": len(empty_windows),
        "screen": {
            "extent": [ext["v"][0], ext["h"][0]],
            "extent_set_by": [ext["v"][1], ext["h"][1]],
            "smallest_standard_fit": hint,
        },
        # What the disc itself records about windows opening on mount (a live run decides).
        "open_on_mount": {
            "volume_open_folder_id": mount_folder or None,
            "volume_open_folder": next(
                (
                    r or "(root)"
                    for r, e in folders.items()
                    if mount_folder and e.get("cnid") == mount_folder
                ),
                None,
            ),
            "open_folder_list": {"path": ofl["path"], "rsrc_size": ofl.get("rsrc_size")}
            if ofl
            else None,
            "desktop_folder": desktop,
            "desktop_folder_by": desktop_by or None,
        },
        "static_facts": "positions, window rects, view, scroll, icon bitmaps and fork sizes are "
        "read from the catalog and resource forks",
        "needs_live_run": _NEEDS_LIVE,
        "data_forks": {
            "files": len(files),
            "empty": sum(1 for e in files if not e.get("data_size")),
            "under_1k": sum(1 for e in files if 0 < int(e.get("data_size") or 0) < 1024),
            "resource_fork_is_only_icon": icons.icon_only_forks,
            "finder_info_unknown": sum(1 for e in files if e.get("finder_info_known") is False),
            "by_type": [
                {"type": t, "files": len(s), "median_data": sorted(s)[len(s) // 2]}
                for t, s in sorted(by_type.items(), key=lambda kv: -len(kv[1]))[:8]
            ],
        },
        "custom_icons": {
            "items": custom,
            "share": round(custom / visible, 3),
            "designs": len(icons.use),
            "dominate": custom >= 10 and custom / visible >= 0.5,
            "partial": icons.partial,
            "by_design": icons.designs(visible),
        },
        "windows": [
            {k: w.get(k) for k in ("path", "scope", "placed", "window_rect", "coverage")}
            | {"lattice": bool(w.get("lattice")), "stacked": bool(w.get("stacked"))}
            for w in sorted(windows, key=lambda w: -w["placed"])[:40]
        ],
    }
    ci = summary["custom_icons"]
    findings.insert(
        0,
        Finding(
            kind="finder-layout",
            layer=Layer.GUEST,
            summary=f"Finder layer of volume {summary['volume']!r}: {visible} visible item(s), "
            f"{ci['items']} with a custom icon in {ci['designs']} distinct design(s)"
            + (" — custom icons dominate" if ci["dominate"] else "")
            + f"; {len(notable)} window(s) with structured icon layouts"
            + (
                f"; layout extent {ext['h'][0]}x{ext['v'][0]} (layout hint — smallest standard screen showing it whole: {hint})"
                if hint
                else ""
            ),
            detail=summary,
            evidence=f"{evidence} + custom icon families (resource ID -16455)",
            source_tool=_SRC,
            target_path=str(vol),
        ),
    )
    return findings


def _icons_for(vol: Path, entries: dict[str, dict]) -> _Icons:
    """Hash every visible ``hasCustomIcon`` item's icon family; tags the entry with ``_design``."""
    icons = _Icons()
    reads = 0
    for rel, e in entries.items():
        flags = int(e.get("finder_flags") or 0)
        if flags & _FF_INVISIBLE or not flags & _FF_CUSTOM_ICON:
            continue
        if reads >= _MAX_ICON_READS:
            icons.partial = True
            break
        reads += 1
        if e.get("kind") == "file":
            design = icons.read(_sidecar(vol, rel), rel, count_fork=True)
        else:  # a folder's (and the volume's) custom icon lives in its invisible 'Icon\r' file
            design = icons.read(
                _sidecar(vol, f"{rel}/Icon\r" if rel else "Icon\r"), rel or "(volume)"
            )
        if design:
            e["_design"] = design
    return icons


@register_tool(
    name="finder_layout",
    phases=(1,),
    description="Classic-Mac Finder layer as content: folder windows, icon positions and their "
    "structure, custom icon designs, screen-size hint, PNG schematics (from the HFS catalog dump).",
)
def finder_layout(target: str, context: IntakeReport) -> list[Finding]:
    """Read the Finder layer of every unpacked classic-Mac volume in the bundle (bundle pass only)."""
    if any(part.endswith(".unpacked") for part in Path(target).parts):
        return []
    root = _workspace_root(target)
    if not root.is_dir():
        return []
    tp = Path(target)
    out_dir = (tp.parent if tp.is_file() else tp) / "finder-layout"
    findings: list[Finding] = []
    dumps = sorted(root.rglob(CATALOG_NAME))[:_MAX_VOLUMES]
    for dump in dumps:
        record, entries = _catalog(dump.parent)
        if entries:
            findings += _volume(dump.parent, record, entries, out_dir, carrier="hfs-catalog")
    if not dumps:
        entries = _from_appledouble(root)
        if any(e.get("location") for e in entries.values()):
            findings += _volume(root, {}, entries, out_dir, carrier="appledouble")
    return findings
