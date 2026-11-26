"""Classic HFS / HFS+ volume extractor — the OUT-OF-PROCESS worker behind ``unpack``'s Mac recipes.

7z cannot read classic HFS at all and drops type/creator on HFS+; unar fails on real classic-HFS
CDs. This reads the volume itself: locate the volume header (bare, behind a partition map, or an
HFS+ volume embedded in an HFS wrapper), walk the catalog B-tree leaf chain, and stream every fork
through its extents (incl. the extents-overflow file). Stdlib only, so ``unpack`` runs it BY PATH
(``python -I _hfs.py <image> <dest> <max_bytes> <max_entries>``) under a timeout and an
address-space rlimit, without importing the tools package.

Output contract (consumed by ``mac_resource``, ``entry_point``, the deep-read seam):
  * data fork -> ``<name>`` (always written, may be 0 bytes);
  * resource fork + 32-byte FinderInfo -> AppleDouble v2 sidecar ``._<name>`` (entry 9 FinderInfo,
    entry 2 resource fork), written whenever either is non-empty;
  * ``.hfs-catalog.json`` at the root (``CATALOG_NAME``): the catalog as data — every file AND
    folder with its original name, mapped path, type/creator, Finder flags, icon location, folder
    window rect/view, raw FinderInfo hex, dates — plus the volume record (incl. the QuickTime
    AutoStart name and a bootable volume's startup application from the boot blocks) and any
    degradation notes.
    Nothing is dropped: the Desktop files and invisible files are extracted like any other file.

Names: MacRoman (HFS) / UTF-16 -> NFC (HFS+). ``/`` -> ``:`` (the macOS POSIX convention; ``:``
cannot occur in an HFS name, so the swap is injective), NUL -> ``_``, ``.``/``..``/``._*`` get a
``_`` prefix (``._`` is the sidecar namespace), capped at 240 UTF-8 bytes, and a name that still
collides gets ``~N``. The dump records ``name`` (on disk) next to ``path`` (extracted).

Exit codes: 0 extracted (possibly with notes), 3 no readable HFS volume (``unpack`` tries its next
recipe), 4 corrupt catalog (``unpack`` stops with a note), 5 over the byte/entry caps (stdout carries
``{"bytes": n, "entries": n}``). A malformed or cyclic B-tree is not fatal: the walk stops where the
chain breaks and the dump says so.
"""

from __future__ import annotations

import json
import resource
import struct
import sys
import unicodedata
from collections.abc import Iterator
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import BinaryIO

CATALOG_NAME = ".hfs-catalog.json"
EXIT_UNSUPPORTED, EXIT_CORRUPT, EXIT_BUDGET = 3, 4, 5

#: Window searched for a volume header (bare, or behind an Apple partition map / ISO hybrid header).
#: ponytail: a partition starting deeper than this is not found; parse the partition map if one is.
_SCAN = 64 * 1024 * 1024
#: Ceiling on a catalog / extents B-tree held in memory (a real CD catalog is a few MB).
_MAX_TREE = 256 * 1024 * 1024
_CHUNK = 1 << 20
#: Address-space ceiling the worker sets on itself: it streams forks but holds the B-trees.
_MEMORY = 2 * 1024**3
_NAME_MAX = 240
_MAC_EPOCH = datetime(1904, 1, 1)
_APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
_DATA, _RSRC = 0x00, 0xFF


class Unsupported(Exception):
    """No HFS/HFS+ volume this reader can open — another extractor may still read the image."""


class Corrupt(Exception):
    """An HFS volume whose catalog cannot be read at all."""


class OverBudget(Exception):
    def __init__(self, nbytes: int, entries: int) -> None:
        super().__init__(f"{nbytes} byte(s) / {entries} entry(s)")
        self.nbytes, self.entries = nbytes, entries


def appledouble_header(finder_info: bytes, rsrc_len: int) -> bytes:
    """AppleDouble v2 header with FinderInfo (entry 9, 32 bytes); the resource fork (entry 2,
    ``rsrc_len`` bytes) is written straight after these bytes by the caller."""
    head = _APPLEDOUBLE_MAGIC + b"\x00\x02\x00\x00" + bytes(16) + struct.pack(">H", 2)
    fi_off = len(head) + 24
    head += struct.pack(">III", 9, fi_off, 32) + struct.pack(">III", 2, fi_off + 32, rsrc_len)
    return head + finder_info.ljust(32, b"\x00")[:32]


def forks_to_appledouble(root: Path) -> int:
    """Turn 7z's ``name:rsrc`` resource-fork files into ``._name`` AppleDouble sidecars (7z keeps the
    fork but no FinderInfo, so entry 9 is zero). Returns how many were converted; an existing
    ``._name`` is never overwritten."""
    done = 0
    for fork in sorted(root.rglob("*:rsrc")):
        if not fork.is_file() or fork.is_symlink():
            continue
        base = fork.name[: -len(":rsrc")]
        side = fork.with_name("._" + base)
        if not base or side.exists():
            continue
        data_fork = fork.with_name(base)
        if not data_fork.exists():
            data_fork.touch()  # the contract: a data fork always exists, maybe empty
        with fork.open("rb") as src, side.open("xb") as out:
            out.write(appledouble_header(b"", fork.stat().st_size))
            while chunk := src.read(_CHUNK):
                out.write(chunk)
        fork.unlink()
        done += 1
    return done


def _u16(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 2], "big")


def _u32(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 4], "big")


def _s16s(b: bytes, o: int, n: int) -> list[int]:
    return list(struct.unpack_from(f">{n}h", b, o))


def _date(secs: int) -> str | None:
    return (_MAC_EPOCH + timedelta(seconds=secs)).isoformat() if secs else None


def _four_cc(raw: bytes) -> str:
    return raw.decode("mac_roman")


def _autostart(boot: bytes) -> str | None:
    """The QuickTime AutoStart file name in the volume's boot blocks, if the disc carries one.

    The only "autorun" classic Mac OS has: QuickTime 2.0+ opens the root-level file named here when
    the volume mounts (Apple Technical Q&A QTPC12: tag 0x006A7068 at byte 106, then a Pascal string
    of up to 11 MacRoman characters at byte 110)."""
    if boot[106:110] != b"\x00\x6a\x70\x68" or not 0 < boot[110] <= 11:
        return None
    return boot[111 : 111 + boot[110]].decode("mac_roman")


def _startup_app(boot: bytes) -> str | None:
    """The startup application a BOOTABLE volume's boot blocks name (``LK`` signature, Str15 at
    0x5A — the Finder's "Set Startup"); its folder's directory ID is volume Finder info word 1."""
    if boot[:2] != b"LK" or not 0 < boot[0x5A] <= 15:
        return None
    return boot[0x5B : 0x5B + boot[0x5A]].decode("mac_roman")


def _find_volume(fh: BinaryIO) -> tuple[str, int]:
    """(kind, byte offset) of the first plausible volume: ``hfs`` or ``hfsplus``."""
    fh.seek(0)
    head = fh.read(_SCAN + 2048)
    for off in range(0, max(0, len(head) - 2048) + 1, 512):
        vh = head[off + 1024 : off + 1536]
        if vh[:2] == b"BD":
            alblk, alst = _u32(vh, 20), _u16(vh, 28)
            if not (_u16(vh, 18) and alblk and alblk % 512 == 0 and _u32(vh, 146)):
                continue
            if vh[124:126] == b"H+":  # HFS wrapper around an embedded HFS+ volume (drEmbedExtent)
                return "hfsplus", off + alst * 512 + _u16(vh, 126) * alblk
            return "hfs", off
        if vh[:2] in (b"H+", b"HX"):
            bs = _u32(vh, 40)
            if _u16(vh, 2) in (4, 5) and bs >= 512 and bs & (bs - 1) == 0 and _u32(vh, 276):
                return "hfsplus", off
    raise Unsupported("no HFS/HFS+ volume header found")


class _Volume:
    """One mounted-for-reading volume: fork streaming + catalog walk for HFS and HFS+."""

    def __init__(self, fh: BinaryIO, kind: str, off: int) -> None:
        self.fh, self.kind, self.off = fh, kind, off
        self.notes: list[str] = []
        self.overflow: dict[tuple[int, int, int], bytes] = {}
        fh.seek(off + 1024)
        vh = fh.read(512)
        if kind == "hfs":
            if vh[:2] != b"BD":
                raise Unsupported("HFS master directory block missing")
            self.blk, self.base = _u32(vh, 20), off + _u16(vh, 28) * 512
            ext = (_u32(vh, 130), vh[134:146], 3)
            cat = (_u32(vh, 146), vh[150:162], 4)
            self.vol = {"created": _date(_u32(vh, 2)), "modified": _date(_u32(vh, 6))}
            self.vol_finder_info = vh[92:124]
        else:
            if vh[:2] not in (b"H+", b"HX"):
                raise Unsupported("HFS+ volume header missing")
            self.blk, self.base = _u32(vh, 40), off
            ext = (int.from_bytes(vh[192:200], "big"), vh[208:272], 3)
            cat = (int.from_bytes(vh[272:280], "big"), vh[288:352], 4)
            self.vol = {"created": _date(_u32(vh, 16)), "modified": _date(_u32(vh, 20))}
            self.vol_finder_info = vh[80:112]
        if not self.blk or self.blk % 512:
            raise Unsupported(f"implausible allocation block size {self.blk}")
        self._load_overflow(self._tree(*ext, "extents"))
        self.catalog = self._tree(*cat, "catalog")

    # -- extents + forks ------------------------------------------------------------------------

    def _extent_list(self, raw: bytes) -> list[tuple[int, int]]:
        fmt, step = (">HH", 4) if self.kind == "hfs" else (">II", 8)
        return [struct.unpack_from(fmt, raw, i) for i in range(0, len(raw) - step + 1, step)]

    def _extents(self, size: int, first: bytes, cnid: int, fork: int) -> list[tuple[int, int]]:
        """Every (start, count) extent covering ``size`` bytes, following the overflow file. A chain
        that stops short (missing / zero-length overflow record) ends the fork early with a note,
        instead of looping on a record that makes no progress."""
        need = -(-size // self.blk)
        out: list[tuple[int, int]] = []
        have = 0
        raw: bytes | None = first
        while raw is not None and have < need:
            before = have
            for start, count in self._extent_list(raw):
                if count and have < need:
                    out.append((start, count))
                    have += count
            raw = self.overflow.get((cnid, fork, have)) if have > before else None
        if have < need:
            self.notes.append(f"cnid {cnid}: {'resource' if fork else 'data'} fork extents short")
        return out

    def read_fork(self, size: int, first: bytes, cnid: int, fork: int) -> Iterator[bytes]:
        left = size
        for start, count in self._extents(size, first, cnid, fork):
            pos, span = self.base + start * self.blk, min(left, count * self.blk)
            while span:
                self.fh.seek(pos)
                chunk = self.fh.read(min(span, _CHUNK))
                if not chunk:
                    self.notes.append(f"cnid {cnid}: fork runs past the end of the image")
                    return
                yield chunk
                pos, span, left = pos + len(chunk), span - len(chunk), left - len(chunk)
            if not left:
                return

    def _tree(self, size: int, first: bytes, cnid: int, what: str) -> bytes:
        if size > _MAX_TREE:
            raise Corrupt(f"{what} B-tree claims {size} bytes")
        return b"".join(self.read_fork(size, first, cnid, _DATA))

    # -- B-tree ---------------------------------------------------------------------------------

    def leaf_records(self, buf: bytes, what: str) -> Iterator[bytes]:
        """Records of every leaf node, following the leaf chain from the header's first leaf. A
        cycle, an out-of-range link or a non-leaf node stops the walk with a note."""
        if not buf:
            return
        if len(buf) < 512:
            raise Corrupt(f"{what} B-tree truncated")
        first, node_size = _u32(buf, 24), _u16(buf, 32)
        if node_size < 512 or node_size & (node_size - 1):
            raise Corrupt(f"{what} B-tree node size {node_size}")
        nodes, seen, node = len(buf) // node_size, set(), first
        while node:
            if node in seen or node >= nodes:
                why = "cycles back" if node in seen else "points past the file"
                self.notes.append(f"{what} B-tree leaf chain {why} at node {node}: read partially")
                return
            seen.add(node)
            n = buf[node * node_size : (node + 1) * node_size]
            if n[8] != 0xFF:
                self.notes.append(f"{what} B-tree node {node} is not a leaf: read partially")
                return
            nrec = min(_u16(n, 10), node_size // 2 - 8)
            offs = [_u16(n, node_size - 2 * (i + 1)) for i in range(nrec + 1)]
            for a, b in pairwise(offs):
                if 14 <= a < b <= node_size - 2 * (nrec + 1):
                    yield n[a:b]
            node = _u32(n, 0)

    def _load_overflow(self, buf: bytes) -> None:
        for rec in self.leaf_records(buf, "extents"):
            if self.kind == "hfs" and len(rec) >= 20 and rec[0] == 7:
                self.overflow[(_u32(rec, 2), rec[1], _u16(rec, 6))] = rec[8:20]
            elif self.kind == "hfsplus" and len(rec) >= 76 and _u16(rec, 0) == 10:
                self.overflow[(_u32(rec, 4), rec[2], _u32(rec, 8))] = rec[12:76]

    def records(self) -> Iterator[dict]:
        """File and folder records of the catalog (thread records skipped)."""
        for rec in self.leaf_records(self.catalog, "catalog"):
            if self.kind == "hfs":
                klen = rec[0]
                if klen < 6 or len(rec) < 1 + klen:
                    continue
                parent, name = _u32(rec, 2), rec[7 : 7 + rec[6]].decode("mac_roman")
                d = rec[(klen + 2) & ~1 :]
                if d[:1] == b"\x01" and len(d) >= 70:
                    yield {
                        "kind": "folder",
                        "parent": parent,
                        "name": name,
                        "cnid": _u32(d, 6),
                        "dates": (_u32(d, 10), _u32(d, 14)),
                        "info": d[22:38] + d[38:54],
                    }
                elif d[:1] == b"\x02" and len(d) >= 102:
                    yield {
                        "kind": "file",
                        "parent": parent,
                        "name": name,
                        "cnid": _u32(d, 20),
                        "dates": (_u32(d, 44), _u32(d, 48)),
                        "info": d[4:20] + d[56:72],
                        "data": (_u32(d, 26), d[74:86]),
                        "rsrc": (_u32(d, 36), d[86:98]),
                    }
            else:
                klen = _u16(rec, 0)
                if klen < 6 or len(rec) < 2 + klen:
                    continue
                parent = _u32(rec, 2)
                raw_name = rec[8 : 8 + 2 * _u16(rec, 6)]
                name = unicodedata.normalize("NFC", raw_name.decode("utf-16-be", "replace"))
                d = rec[2 + klen :]
                rtype = _u16(d, 0) if len(d) >= 2 else 0
                if rtype == 1 and len(d) >= 88:
                    yield {
                        "kind": "folder",
                        "parent": parent,
                        "name": name,
                        "cnid": _u32(d, 8),
                        "dates": (_u32(d, 12), _u32(d, 16)),
                        "info": d[48:80],
                    }
                elif rtype == 2 and len(d) >= 248:
                    if d[41] & 0x20:  # UF_COMPRESSED: content lives in a decmpfs attribute
                        self.notes.append(f"cnid {_u32(d, 8)}: HFS+-compressed, data not decoded")
                    yield {
                        "kind": "file",
                        "parent": parent,
                        "name": name,
                        "cnid": _u32(d, 8),
                        "dates": (_u32(d, 12), _u32(d, 16)),
                        "info": d[48:80],
                        "data": (int.from_bytes(d[88:96], "big"), d[104:168]),
                        "rsrc": (int.from_bytes(d[168:176], "big"), d[184:248]),
                    }


def _mapped(name: str) -> str:
    s = name.replace("/", ":").replace("\x00", "_")
    if s in ("", ".", "..") or s.startswith("._"):
        s = "_" + s
    while len(s.encode()) > _NAME_MAX:
        s = s[:-1]
    return s


def _safe_name(name: str, used: set[str]) -> str:
    s = _mapped(name)
    cand, n = s, 1
    while cand in used:
        cand, n = f"{s}~{n}", n + 1
    used.add(cand)
    return cand


def _meta(rec: dict, path: str) -> dict:
    """The dump entry for one catalog record — parsed Finder fields plus the raw 32 bytes."""
    info: bytes = rec["info"]
    out: dict = {
        "path": path,
        "name": rec["name"],
        "kind": rec["kind"],
        "cnid": rec["cnid"],
        "created": _date(rec["dates"][0]),
        "modified": _date(rec["dates"][1]),
        "finder_flags": _u16(info, 8),
        "location": _s16s(info, 10, 2),  # Point (v, h) in the parent window
        "finder_info": info.hex(),
    }
    if rec["kind"] == "file":
        out.update(
            type=_four_cc(info[0:4]),
            creator=_four_cc(info[4:8]),
            data_size=rec["data"][0],
            rsrc_size=rec["rsrc"][0],
        )
    else:
        out.update(window=_s16s(info, 0, 4), view=_s16s(info, 14, 1)[0])
    return out


class _Writer:
    def __init__(self, max_bytes: int, max_entries: int) -> None:
        self.max_bytes, self.max_entries = max_bytes, max_entries
        self.nbytes = self.entries = 0

    def charge(self, nbytes: int = 0, entries: int = 0) -> None:
        self.nbytes += nbytes
        self.entries += entries
        if self.nbytes > self.max_bytes or self.entries > self.max_entries:
            raise OverBudget(self.nbytes, self.entries)

    def write(self, path: Path, head: bytes, chunks: Iterator[bytes]) -> None:
        self.charge(entries=1)
        with path.open("xb") as out:
            self.charge(len(head))
            out.write(head)
            for chunk in chunks:
                self.charge(len(chunk))
                out.write(chunk)


def extract(image: Path, dest: Path, max_bytes: int, max_entries: int) -> dict:
    """Extract every file of the HFS/HFS+ volume in ``image`` into ``dest`` (which must be empty)."""
    w = _Writer(max_bytes, max_entries)
    with image.open("rb") as fh:
        kind, off = _find_volume(fh)
        vol = _Volume(fh, kind, off)
        fh.seek(off)
        boot = fh.read(1024)
        recs = {r["cnid"]: r for r in vol.records()}
        root = recs.get(2)
        if root is None or root["kind"] != "folder":
            raise Corrupt("catalog has no root folder record")
        children: dict[int, list[dict]] = {}
        for r in recs.values():
            if r["cnid"] != 2:
                children.setdefault(r["parent"], []).append(r)
        entries = [_meta(root, "")]
        # Walk DOWN from the root: every cnid is one record, so each is reached at most once, and a
        # record whose parent chain never meets the root (a cycle, a dangling parent) is counted.
        stack: list[tuple[int, Path, str]] = [(2, dest, "")]
        names: dict[
            tuple[str, str], str
        ] = {}  # (extracted dir, NFC catalog name) -> extracted name
        links: list[tuple[Path, str, str, dict]] = []  # created once every name is known
        while stack:
            cnid, out_dir, rel = stack.pop()
            used = {CATALOG_NAME} if cnid == 2 else set()
            # Names that need no mapping claim theirs first, so a remapped name never displaces one.
            kids = children.get(cnid, [])
            for r in sorted(kids, key=lambda r: (_mapped(r["name"]) != r["name"], r["name"])):
                name = _safe_name(r["name"], used)
                names[(rel, unicodedata.normalize("NFC", r["name"]))] = name
                path, sub = out_dir / name, f"{rel}/{name}" if rel else name
                entries.append(_meta(r, sub))
                if r["kind"] == "folder":
                    w.charge(entries=1)
                    path.mkdir()
                    stack.append((r["cnid"], path, sub))
                    continue
                if r["info"][:8] == b"slnkrhap" and 0 < r["data"][0] <= 1024:
                    link = b"".join(
                        vol.read_fork(r["data"][0], r["data"][1], r["cnid"], _DATA)
                    ).decode("utf-8", "replace")
                    # An HFS+ symlink (a framework's Versions/Current links). Only a relative target
                    # that never climbs ('..') is recreated: it stays inside the extracted tree
                    # whatever other links it passes through. Anything else stays a file holding
                    # the path text.
                    if link and not link.startswith("/") and ".." not in link.split("/"):
                        w.charge(entries=1)
                        links.append((path, rel, link, entries[-1]))
                        continue
                w.write(path, b"", vol.read_fork(r["data"][0], r["data"][1], r["cnid"], _DATA))
                rsrc_len = r["rsrc"][0]
                if rsrc_len or any(r["info"]):
                    fork = vol.read_fork(r["rsrc"][0], r["rsrc"][1], r["cnid"], _RSRC)
                    w.write(out_dir / f"._{name}", appledouble_header(r["info"], rsrc_len), fork)
        for path, rel, link, entry in links:
            # Follow the target through the same name mapping (NFC, '/'->':', collision suffixes) the
            # extraction applied, so the link points at the file as it was written.
            cur, parts = rel, []
            for comp in link.split("/"):
                if comp in ("", "."):
                    continue
                comp = unicodedata.normalize("NFC", comp)
                parts.append(names.get((cur, comp), comp))
                cur = f"{cur}/{parts[-1]}" if cur else parts[-1]
            path.symlink_to("/".join(parts) or ".")
            entry["symlink"] = link
        orphans = len(recs) - len(entries)
        if orphans:
            vol.notes.append(f"{orphans} catalog record(s) not reachable from the root folder")
    dump = {
        "format": "autopsy-hfs-catalog/1",
        "filesystem": kind,
        "volume": {
            "name": root["name"],
            "offset": off,
            "block_size": vol.blk,
            **vol.vol,
            "finder_info": vol.vol_finder_info.hex(),
            "autostart": _autostart(boot),
            "startup_app": _startup_app(boot),
            "files": sum(e["kind"] == "file" for e in entries),
            "folders": sum(e["kind"] == "folder" for e in entries) - 1,
        },
        "notes": vol.notes,
        "entries": entries,
    }
    (dest / CATALOG_NAME).write_text(
        json.dumps(dump, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return dump


def main(argv: list[str]) -> int:
    image, dest, max_bytes, max_entries = Path(argv[0]), Path(argv[1]), int(argv[2]), int(argv[3])
    resource.setrlimit(resource.RLIMIT_AS, (_MEMORY, _MEMORY))
    try:
        extract(image, dest, max_bytes, max_entries)
    except Unsupported as exc:
        print(exc, file=sys.stderr)
        return EXIT_UNSUPPORTED
    except Corrupt as exc:
        print(exc, file=sys.stderr)
        return EXIT_CORRUPT
    except OverBudget as exc:
        print(json.dumps({"bytes": exc.nbytes, "entries": exc.entries}))
        return EXIT_BUDGET
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
