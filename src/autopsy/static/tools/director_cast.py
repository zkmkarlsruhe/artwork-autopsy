"""Static tool: ``director_cast_extract`` — carve embedded Director movies out of a projector.

The classic-Mac Director *projector* (e.g. a PowerPC Director 8.5 projector work) ships the whole
movie *inside* the executable: the data fork is a ``PJ``-tagged projector header + PEF code + one or
more appended RIFX/XFIR Director movies. ProjectorRays — the Lingo decompiler this pipeline routes
Director works to (``reason/director.py``) — reads a *standalone* RIFX/XFIR movie only: its
``DirectorFile::read`` reads the FourCC at byte 0 and rejects anything that is not ``RIFX``/``XFIR``
with a movie/cast codec (``MV93``/``MC95``/``FGDM``/``FGDC``). Handed the raw projector it sees the
``PJ`` header (or ``MZ``/PEF) at byte 0 and bails. So the projector's Lingo — and the URLs the work
fetches — never reach the decompiler.

This tool is the bridge: it locates the appended movie(s) by their RIFX/XFIR magic + decompilable
codec and CARVES each into a standalone ``.dir``/``.dcr`` member next to the source. Those members
land in the ``*.unpacked/`` tree, so the next ``build_run_graph`` picks them up as decompile
containers (``domain/graph.py``'s ``_DECOMPILE_CONTAINER_EXTS``) and the deep-read router
(``reason/routing.py``) sends them to ProjectorRays. The carve is pure ``stdlib struct`` and byte
scanning — it works WITHOUT the ProjectorRays side-car; only the Lingo decompile of the carved movie
needs it (and that degrades to a flagged note when the side-car is absent, per the charter).

GENERAL, not work-specific: detection is driven by the projector-header structure (a ``PJnn`` tag + a
big-endian offset that points at a RIFX/XFIR container, a 68k ``APPL`` container at byte 0, or a PE
with an appended movie) and by a byte scan for RIFX/XFIR chunks carrying a ProjectorRays-decompilable
codec — no hardcoded filenames or offsets. Embedded movies address their chunks by ABSOLUTE projector
offsets, so each carved MV93/MC95 movie has its memory map rebased to its own start. Bounded and
guarded: a corrupt or hostile carrier degrades to a ``note``/nothing, never a crash (same discipline
as ``mac_resource``/``java_fingerprint``).

Lives in ``static/`` — pure Python, no side-car, no ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import cast

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

_SRC = "director_cast_extract (python/struct)"

#: Whole-file read cap — projectors are big but bounded; guards against a hostile huge carrier
#: (same discipline as ``mac_resource``/``content_scan``: never pull an unbounded file into memory).
_MAX_READ = 128 * 1024 * 1024  # 128 MiB
#: Max movies to carve out of one projector. A projector routinely embeds dozens of linked movies
#: (one per scene); the cap only bounds a hostile carrier, and hitting it is reported, never silent.
_MAX_CASTS = 256
#: Smallest plausible RIFX movie — a valid Director movie carries far more than the 12-byte header.
_MIN_MOVIE = 64

#: RIFX (big-endian) / XFIR (little-endian, 4CCs byte-reversed) container magics.
_RIFX_BE = b"RIFX"
_RIFX_LE = b"XFIR"

#: Codecs ProjectorRays' ``DirectorFile::read`` actually decompiles (dirfile.cpp): uncompressed
#: movie/cast (``MV93``/``MC95``) and afterburned/compressed movie/cast (``FGDM``/``FGDC``). The
#: projector-container codec ``APPL`` is NOT decompilable (it only wraps the real movie), so a RIFX
#: carrying it is skipped — the appended real movie is found separately by the same scan.
_UNCOMPRESSED_CODECS = frozenset({b"MV93", b"MC95"})
_AFTERBURNED_CODECS = frozenset({b"FGDM", b"FGDC"})
_MOVIE_CODECS = _UNCOMPRESSED_CODECS | _AFTERBURNED_CODECS
_PROJECTOR_CODEC = b"APPL"

#: Finder file types of Director movie / cast files (Director 4 / 5 / 6). A classic-Mac disc names
#: them freely — ``3:1_Book``, ``Dummy``, ``N_NVI.DIR`` — so the type, not the suffix, says what they are.
_DIRECTOR_FINDER_TYPES = frozenset({"MV93", "MV95", "MV97", "MC95"})


def looks_like_director_container(path: str) -> bool:
    """``path`` is a Director movie or cast ProjectorRays can decompile — by content, any name.

    A RIFX/XFIR container whose codec is a movie/cast (``_MOVIE_CODECS``; a projector's ``APPL``
    wrapper is not), else a Director Finder type in the AppleDouble sidecar. Never raises."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(12)
    except OSError:
        head = b""
    if head[:4] == _RIFX_BE:
        return head[8:12] in _MOVIE_CODECS
    if head[:4] == _RIFX_LE:
        return head[8:12][::-1] in _MOVIE_CODECS
    from autopsy.static.tools.mac_resource import finder_type

    return finder_type(path) in _DIRECTOR_FINDER_TYPES


#: Filename marker on carved members — so a re-run (phase 3) never re-carves its own output.
_CARVE_MARKER = ".director-cast-"


def _projector_movie_offset(head: bytes, filesize: int) -> int | None:
    """Cheap gate: the offset of a classic-Mac Director projector's RIFX container, or ``None``.

    Two data-fork layouts, as ScummVM's ``Window::loadMac`` reads them:

    * PowerPC / fat projector (D4 PPC .. D8.5): ``PJ93`` (stored byte-swapped, ``39JP``), ``PJ95``,
      ``PJ00`` … — a 4-byte ``PJnn`` tag + a big-endian u32 OFFSET to the projector's RIFX/XFIR
      container; the PEF code (``Joy!peffpwpc``) follows the header and the container sits after it.
    * 68k projector (D4): the data fork IS the container — a RIFX/XFIR with the ``APPL`` codec at 0,
      the code living in the resource fork.

    A file that already IS a bare RIFX/XFIR movie is skipped (nothing to carve; the router handles
    ``.dir``/``.dcr`` directly). Returns the candidate offset for the caller to CONFIRM (a RIFX/XFIR
    container must live there) before committing to a full read.
    """
    if len(head) < 12:
        return None
    if head[:4] in (_RIFX_BE, _RIFX_LE):
        probe = _codec_at(head, 0)
        return 0 if probe is not None and probe[0] == _PROJECTOR_CODEC else None
    tag = head[:4]
    if (tag[:2] == b"PJ" and tag[2:].isdigit()) or (tag[2:] == b"JP" and tag[:2].isdigit()):
        (off,) = struct.unpack_from(">I", head, 4)
        if 8 <= off < filesize:
            return off
    return None


#: Bounded window scanned for a RIFX/XFIR movie magic in a PE projector's confirm gate — the movie
#: is appended AFTER the PE, so it can sit deep; cap the confirm read so a plain (non-Director) .exe
#: is O(cap), not O(filesize). A hit only GATES the full ``_find_movies`` read (which is capped too).
_PE_CONFIRM_SCAN = 64 * 1024 * 1024


def _pe_has_appended_movie(path: Path, filesize: int) -> bool:
    """True if a RIFX/XFIR Director movie magic appears past the PE headers (a Director projector).

    Cheap gate for the Windows case: scan a bounded window for ``RIFX``/``XFIR``. A plain native .exe
    has none; a Director projector has the appended movie. Bounded + guarded (never raises)."""
    try:
        with path.open("rb") as fh:
            window = fh.read(min(filesize, _PE_CONFIRM_SCAN))
    except OSError:
        return False
    # skip the very start (PE headers) so ``MZ``/``PE\0\0`` don't false-match; movies are appended.
    return _RIFX_BE in window[64:] or _RIFX_LE in window[64:]


def _container_at(path: Path, off: int) -> bool:
    """True if a RIFX/XFIR projector container or decompilable movie starts at ``off`` — the
    projector-header confirm (magic AND codec, so a coincidental ``RIFX`` string is not enough)."""
    try:
        with path.open("rb") as fh:
            fh.seek(off)
            probe = _codec_at(fh.read(12), 0)
    except OSError:
        return False
    return probe is not None and (probe[0] == _PROJECTOR_CODEC or probe[0] in _MOVIE_CODECS)


def mac_projector_container(path: Path, head: bytes) -> int | None:
    """The CONFIRMED offset of a classic-Mac projector's RIFX/XFIR container, or ``None``.

    The one validated gate (``PJnn`` tag + an in-file offset that lands on a RIFX/XFIR container
    with a projector/movie codec, or a 68k ``APPL`` container at 0) — shared with the runtime
    dispatcher so a projector data fork is recognised the same way everywhere."""
    try:
        off = _projector_movie_offset(head, path.stat().st_size)
    except OSError:
        return None
    return off if off is not None and _container_at(path, off) else None


def embedded_movie_count(data: bytes) -> int:
    """How many decompilable Director movies (MV93/MC95/FGDM/FGDC) a projector carries."""
    return len(_find_movies(data))


def _codec_at(data: bytes, off: int) -> tuple[bytes, bool] | None:
    """The (normalized big-endian) 4CC codec of a RIFX/XFIR chunk at ``off``, plus its endianness.

    Returns ``(codec, big_endian)`` or ``None`` if ``off`` is not a RIFX/XFIR header. For XFIR the
    stored 4CCs are byte-reversed, so the codec is un-reversed to compare against the BE codec set.
    """
    if off + 12 > len(data):
        return None
    magic = data[off : off + 4]
    if magic == _RIFX_BE:
        return data[off + 8 : off + 12], True
    if magic == _RIFX_LE:
        return data[off + 8 : off + 12][::-1], False
    return None


def _find_movies(data: bytes) -> list[dict[str, object]]:
    """Scan ``data`` for every RIFX/XFIR chunk carrying a decompilable Director codec.

    Returns, per movie, ``{offset, length, codec, afterburned, endian}``. The chunk length is the
    RIFX size field (``+8`` for the magic+size header), clamped to the end of the buffer so a
    projector whose declared size overshoots the fork (observed on real works) still carves a valid
    prefix. The projector-container ``APPL`` codec is intentionally NOT matched.
    """
    movies: list[dict[str, object]] = []
    seen: set[int] = set()
    pos = 0
    while pos < len(data) - 12 and len(movies) < _MAX_CASTS:
        # Find the next RIFX or XFIR occurrence.
        be_at = data.find(_RIFX_BE, pos)
        le_at = data.find(_RIFX_LE, pos)
        cands = [c for c in (be_at, le_at) if c != -1]
        if not cands:
            break
        off = min(cands)
        pos = off + 4
        if off in seen:
            continue
        probe = _codec_at(data, off)
        if probe is None:
            continue
        codec, big_endian = probe
        if codec not in _MOVIE_CODECS:
            continue
        (raw_size,) = struct.unpack_from(">I" if big_endian else "<I", data, off + 4)
        length = min(raw_size + 8, len(data) - off)
        if length < _MIN_MOVIE:
            continue
        seen.add(off)
        movies.append(
            {
                "offset": off,
                "length": length,
                "codec": codec.decode("latin-1", "replace"),
                "afterburned": codec in _AFTERBURNED_CODECS,
                "endian": "big" if big_endian else "little",
            }
        )
        pos = off + length  # skip past this movie's body
    return movies


def _rebase_memory_map(movie: bytes, start: int, big_endian: bool) -> bytes:
    """Make an embedded MV93/MC95 movie's memory map relative to its own start.

    Inside a projector the ``imap`` → ``mmap`` offsets of an embedded movie are ABSOLUTE positions in
    the projector file; ProjectorRays (``readMemoryMap``) seeks them verbatim, so a carved copy at
    offset 0 points past its own end. Subtract ``start`` from ``imap.mmapOffset`` and every
    ``mmap`` entry offset — what ScummVM's ``RIFXArchive::readMemoryMap`` does when it dumps an
    embedded movie. A map that already resolves movie-relative, or resolves neither way, is left
    untouched (a movie we cannot validate is carved byte-exact, as before).
    """
    e = ">" if big_endian else "<"
    imap, mmap = (b"imap", b"mmap") if big_endian else (b"pami", b"pamm")

    def is_mmap(at: int) -> bool:
        return at >= 0 and at + 32 <= len(movie) and movie[at : at + 4] == mmap

    if start == 0 or len(movie) < 28 or movie[12:16] != imap:
        return movie
    (abs_mmap,) = struct.unpack_from(e + "I", movie, 24)
    rel = abs_mmap - start
    if is_mmap(abs_mmap) or not is_mmap(rel):
        return movie
    out = bytearray(movie)
    struct.pack_into(e + "I", out, 24, rel)
    (used,) = struct.unpack_from(e + "i", movie, rel + 16)
    first = rel + 32  # 8-byte chunk header + 24-byte mmap header (ProjectorRays MemoryMapChunk)
    for i in range(max(0, min(used, (len(movie) - first) // 20))):
        at = first + i * 20 + 8  # entry: fourCC, len, OFFSET, flags, unk, next
        (off,) = struct.unpack_from(e + "I", movie, at)
        if off >= start:
            struct.pack_into(e + "I", out, at, off - start)
    return bytes(out)


#: Bound on the projector's embedded-file directory (a hostile map must stay O(cap)).
_MAX_DICT_ENTRIES = 4096
_MAGIC_RE = re.compile(re.escape(_RIFX_BE) + b"|" + re.escape(_RIFX_LE))


def _appl_file_names(data: bytes) -> dict[int, str]:
    """``{offset of an embedded file: original file name}`` from a projector's ``APPL`` container.

    The projector's own RIFX map holds a ``Dict`` (name table) and a ``List`` (index → ``File`` chunk
    id) beside the ``File`` chunks that carry each embedded movie/cast/Xtra — the names the movie's
    Lingo uses (``go(1, "a.dir")``). Layout, as observed on Director 6.5 PPC projectors:

    * ``List``: u32 0, u32 0, u32 count, u32 count, u16 header size, u16 entry size, then entries
      ``(u32 mmap index of the File chunk, u32 kind)``.
    * ``Dict``: u32 string-table offset (relative to byte 8), u32 string-table length, then the same
      list header; entries ``(u32 name offset, u32 List index)``; a name is ``u32 length + bytes``.

    The map addresses chunks by ABSOLUTE projector offsets, and a ``File`` entry points straight at
    the embedded file's own RIFX header. Malformed or absent tables → ``{}``.
    """
    probe: tuple[bytes, bool] | None = None
    off = -1
    for hit in _MAGIC_RE.finditer(data):  # one linear pass over both magics
        probe = _codec_at(data, hit.start())
        if probe is not None and probe[0] == _PROJECTOR_CODEC:
            off = hit.start()
            break
    if off < 0 or probe is None:
        return {}
    be = probe[1]
    e = ">" if be else "<"

    def cc(at: int) -> bytes:
        return data[at : at + 4] if be else data[at : at + 4][::-1]

    try:
        (mmap_at,) = struct.unpack_from(e + "I", data, off + 24)
        if cc(mmap_at) != b"mmap":
            mmap_at += off
        if cc(mmap_at) != b"mmap":
            return {}
        hdr, ent = struct.unpack_from(e + "hh", data, mmap_at + 8)
        (used,) = struct.unpack_from(e + "i", data, mmap_at + 16)
        chunks: dict[int, tuple[bytes, int, int]] = {}  # mmap index -> (tag, length, offset)
        for i in range(max(0, min(used, _MAX_DICT_ENTRIES))):
            at = mmap_at + 8 + hdr + i * ent
            ln, co = struct.unpack_from(e + "II", data, at + 4)
            chunks[i] = (cc(at), ln, co)

        def payload(tag: bytes) -> bytes:
            hit = next((c for c in chunks.values() if c[0] == tag), None)
            return data[hit[2] + 8 : hit[2] + 8 + hit[1]] if hit else b""

        lst, dct = payload(b"List"), payload(b"Dict")
        if len(lst) < 20 or len(dct) < 36:
            return {}
        (n_list,) = struct.unpack_from(e + "I", lst, 8)
        l_hdr, l_ent = struct.unpack_from(e + "HH", lst, 16)
        file_ids = [
            struct.unpack_from(e + "I", lst, l_hdr + i * l_ent)[0]
            for i in range(min(n_list, _MAX_DICT_ENTRIES))
        ]
        (str_off,) = struct.unpack_from(e + "I", dct, 0)
        (n_dict,) = struct.unpack_from(e + "I", dct, 16)
        (d_hdr, d_ent) = struct.unpack_from(e + "HH", dct, 24)
        names: dict[int, str] = {}
        for i in range(min(n_dict, _MAX_DICT_ENTRIES)):
            name_off, idx = struct.unpack_from(e + "II", dct, 8 + d_hdr + i * d_ent)
            at = 8 + str_off + name_off
            (n_len,) = struct.unpack_from(e + "I", dct, at)
            name = dct[at + 4 : at + 4 + min(n_len, 1024)].decode("mac_roman")
            fid = file_ids[idx] if idx < len(file_ids) else -1
            if fid in chunks and chunks[fid][0] == b"File" and name:
                names[chunks[fid][2]] = name  # a File entry points AT the embedded RIFX
        return names
    except (struct.error, IndexError):
        return {}


def embedded_movie_names(data: bytes, projector: str) -> dict[str, str]:
    """``{carved member file name: original embedded file name}`` for the projector named
    ``projector`` — so a carved ``<projector>.director-cast-<i>.dir`` can be found by the name its
    siblings' Lingo uses. Mirrors the carve naming in :func:`director_cast_extract`; ``{}`` when the
    projector carries no name table."""
    by_offset = _appl_file_names(data)
    if not by_offset:
        return {}
    return {
        _carve_name(projector, i, bool(m["afterburned"])): by_offset[cast(int, m["offset"])]
        for i, m in enumerate(_find_movies(data))
        if cast(int, m["offset"]) in by_offset
    }


def _carve_name(projector: str, i: int, afterburned: bool) -> str:
    return f"{projector}{_CARVE_MARKER}{i}{_carve_ext(afterburned)}"


def _carve_ext(afterburned: bool) -> str:
    """Standalone-movie extension for a carved cast: ``.dcr`` for afterburned/compressed movies
    (published Shockwave), ``.dir`` for an uncompressed editable movie. Both route to ProjectorRays
    (``routing._EXT_RUNTIME`` / ``graph._DECOMPILE_CONTAINER_EXTS``)."""
    return ".dcr" if afterburned else ".dir"


@register_tool(
    name="director_cast_extract",
    phases=(1, 3),
    description="Carve embedded Director movies (RIFX/XFIR) out of a classic-Mac/Win Director "
    "projector into standalone .dir/.dcr members so ProjectorRays can decompile their Lingo.",
)
def director_cast_extract(target: str, context: IntakeReport) -> list[Finding]:
    """Detect a Director projector carrier and carve its appended movie(s) → standalone members.

    Runs on EVERY member (no ext filter — a Mac projector data fork has no extension), but returns
    immediately on the cheap ``_looks_like_projector`` gate, so it is O(head) on non-projectors.
    When a projector IS found, each embedded RIFX/XFIR movie with a ProjectorRays-decompilable codec
    is written next to the source as ``<name>.director-cast-<i>.dcr|.dir``; the next graph build
    routes those to the Director deep-reader. Never raises (charter guard): any read/parse/write
    failure degrades to a ``note`` Finding or is skipped.
    """
    p = Path(target)
    name = p.name
    if _CARVE_MARKER in name:
        return []  # our own output — never re-carve it
    try:
        if not p.is_file():
            return []
        head = read_capped(p, 32)
        filesize = p.stat().st_size
    except OSError:
        return []
    # A Windows Director PROJECTOR is a PE (``MZ``) with the movie APPENDED after the executable —
    # NOT a classic-Mac PJ header (2-alpha-tag + BE offset at byte 4). The Mac gate can't see it (a
    # PE's bytes[4:8] are DOS-header fields, not a movie offset), so ProjectorRays got the raw .exe
    # and carved nothing (a Windows Director projector work, live: the movie sits at XFIR offset ~239k, invisible to the Mac
    # gate). For a PE, CHEAP-CONFIRM a RIFX/XFIR movie magic exists past the headers, then let the
    # full ``_find_movies`` scan carve it — the same scan that handles the Mac case.
    if head[:2] == b"MZ":
        if not _pe_has_appended_movie(p, filesize):
            return []
    else:
        # CONFIRM the header actually points at a RIFX/XFIR container before the full read — rejects
        # a coincidental ``PJnn`` file whose bytes[4:8] happen to be a plausible offset.
        if mac_projector_container(p, head) is None:
            return []

    try:
        data = read_capped(p, _MAX_READ)
    except OSError as exc:
        return [_note(target, name, f"projector-like carrier but unreadable ({exc})")]

    try:
        movies = _find_movies(data)
    except (struct.error, ValueError) as exc:
        return [_note(target, name, f"projector movie scan failed ({exc})")]

    if not movies:
        # A projector-shaped header but no standalone decompilable movie (e.g. only an APPL
        # container whose chunks are not independently RIFX-framed). Flag it — the Lingo is present
        # but not carvable by the byte scan; ProjectorRays would need the container unpacked.
        return [
            _note(
                target,
                name,
                "Director projector header present but no standalone RIFX/XFIR movie with a "
                "decompilable codec (MV93/MC95/FGDM/FGDC) found to carve",
            )
        ]

    findings: list[Finding] = []
    carved: list[str] = []
    original = _appl_file_names(data)  # the projector's own names for its embedded files
    for i, m in enumerate(movies):
        out = p.with_name(_carve_name(name, i, bool(m["afterburned"])))
        off = cast(int, m["offset"])
        length = cast(int, m["length"])
        blob = data[off : off + length]
        if m["codec"] in ("MV93", "MC95"):
            blob = _rebase_memory_map(blob, off, m["endian"] == "big")
        try:
            # idempotent re-runs; compare CONTENT, not size — a stale carve from before the memory-map
            # rebase has the same length but unreadable absolute offsets.
            if not (out.is_file() and out.stat().st_size == length and out.read_bytes() == blob):
                out.write_bytes(blob)
        except OSError as exc:
            findings.append(_note(target, name, f"could not write carved movie {out.name} ({exc})"))
            continue
        carved.append(out.name)
        embedded_name = original.get(off, "")
        findings.append(
            Finding(
                kind="director-cast",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: carved embedded Director movie -> {out.name} "
                    + (f'(originally "{embedded_name}") ' if embedded_name else "")
                    + f"(codec {m['codec']}, {'afterburned' if m['afterburned'] else 'uncompressed'}) "
                    f"— routed to ProjectorRays"
                ),
                detail={
                    "from": name,
                    "carved": out.name,
                    "embedded_name": embedded_name or None,
                    "module_id": "director",
                    "codec": m["codec"],
                    "afterburned": m["afterburned"],
                    "endian": m["endian"],
                    "offset": off,
                    "length": length,
                    "deep_reader": "ProjectorRays (Lingo decompile)",
                    "via": "director-cast-extract",
                },
                evidence=f"RIFX/{m['endian']}-endian {m['codec']} chunk at offset {off} in {name}",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    if len(movies) >= _MAX_CASTS:
        findings.append(
            _note(target, name, f"carve cap reached: only the first {_MAX_CASTS} movies carved")
        )

    # A runtime verdict on the SOURCE projector so the report names it Director (not just a native
    # blob / content-scan hit) and the bundle is known to host the Director runtime.
    findings.insert(
        0,
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=(
                f"{name}: Director projector — {len(carved)} embedded movie(s) carved for "
                f"ProjectorRays (Lingo/URL decompile)"
            ),
            detail={
                "module_id": "director",
                "kind": "projector",
                "embedded_casts": carved,
                "projector_header": "MZ" if head[:2] == b"MZ" else head[:4].decode("latin-1"),
                "ppc_pef": b"Joy!peff" in head,
                "deep_reader": "ProjectorRays (Lingo decompile)",
                "via": "director-cast-extract",
            },
            evidence=f"{len(carved)} appended RIFX/XFIR Director movie(s) in the projector carrier",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        ),
    )
    return findings


def _note(target: str, name: str, reason: str) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: {reason}",
        detail={"target": name, "status": "degraded", "via": "director-cast-extract"},
        evidence="director-cast-extract (degraded)",
        source_tool=_SRC,
        confidence=Confidence.LOW,
        target_path=target,
    )


__all__ = ["director_cast_extract", "embedded_movie_names"]
