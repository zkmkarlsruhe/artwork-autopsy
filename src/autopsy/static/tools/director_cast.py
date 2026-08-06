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

GENERAL, not work-specific: detection is driven by the projector-header structure (a printable
2-char tag + a big-endian offset that points at a RIFX/XFIR movie) and by a byte scan for RIFX/XFIR
chunks carrying a ProjectorRays-decompilable codec — no hardcoded filenames or offsets. Bounded and
guarded: a corrupt or hostile carrier degrades to a ``note``/nothing, never a crash (same discipline
as ``mac_resource``/``java_fingerprint``).

Lives in ``static/`` — pure Python, no side-car, no ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import cast

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "director_cast_extract (python/struct)"

#: Whole-file read cap — projectors are big but bounded; guards against a hostile huge carrier
#: (same discipline as ``mac_resource``/``content_scan``: never pull an unbounded file into memory).
_MAX_READ = 128 * 1024 * 1024  # 128 MiB
#: Max movies to carve out of one projector (a bundle rarely appends more than a handful).
_MAX_CASTS = 8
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

#: Filename marker on carved members — so a re-run (phase 3) never re-carves its own output.
_CARVE_MARKER = ".director-cast-"


def _read_capped(path: Path, cap: int) -> bytes:
    with path.open("rb") as fh:
        return fh.read(cap)


def _projector_movie_offset(head: bytes, filesize: int) -> int | None:
    """Cheap gate: the big-endian offset a Director projector header points its movie at, or ``None``.

    A classic-Mac Director projector data fork begins with a printable 2-char tag (``PJ``…) followed
    by a big-endian u32 OFFSET to the appended RIFX/XFIR movie — that structural shape (tag + a
    plausible in-file offset) is the trigger, not any specific tag string. A file that already IS a
    bare RIFX/XFIR movie is skipped here (nothing to carve; the router handles ``.dir``/``.dcr``
    directly). Returns the candidate offset for the caller to CONFIRM (a RIFX/XFIR magic must live
    there) before committing to a full read — so a coincidental 2-letter text file is not scanned.
    """
    if len(head) < 8:
        return None
    if head[:4] in (_RIFX_BE, _RIFX_LE):
        return None  # already a standalone movie — not a projector to carve
    # Projector header: 2 printable/alpha tag bytes + a big-endian offset into the file.
    if head[0:1].isalpha() and head[1:2].isalpha():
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


def _magic_at(path: Path, off: int) -> bytes:
    """Read the 4-byte magic at ``off`` (empty on any read error) — the projector-header confirm."""
    try:
        with path.open("rb") as fh:
            fh.seek(off)
            return fh.read(4)
    except OSError:
        return b""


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
        head = _read_capped(p, 16)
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
        off = _projector_movie_offset(head, filesize)
        # CONFIRM the header actually points at a RIFX/XFIR movie before the full read — rejects a
        # coincidental 2-letter file whose bytes[4:8] happen to be a plausible offset.
        if off is None or _magic_at(p, off) not in (_RIFX_BE, _RIFX_LE):
            return []

    try:
        data = _read_capped(p, _MAX_READ)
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
    for i, m in enumerate(movies):
        ext = _carve_ext(bool(m["afterburned"]))
        out = p.with_name(f"{name}{_CARVE_MARKER}{i}{ext}")
        off = cast(int, m["offset"])
        length = cast(int, m["length"])
        try:
            if not (out.is_file() and out.stat().st_size == length):  # idempotent re-runs
                out.write_bytes(data[off : off + length])
        except OSError as exc:
            findings.append(_note(target, name, f"could not write carved movie {out.name} ({exc})"))
            continue
        carved.append(out.name)
        findings.append(
            Finding(
                kind="director-cast",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: carved embedded Director movie -> {out.name} "
                    f"(codec {m['codec']}, {'afterburned' if m['afterburned'] else 'uncompressed'}) "
                    f"— routed to ProjectorRays"
                ),
                detail={
                    "from": name,
                    "carved": out.name,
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


__all__ = ["director_cast_extract"]
