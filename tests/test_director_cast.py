"""Tests for ``director_cast_extract`` — carve embedded Director movies out of a projector.

Fixtures are built with ``struct`` here so the byte offsets match what the tool scans: a projector
carrier is a printable 2-char tag + a big-endian offset that points at one or more appended
RIFX/XFIR Director movies. The tool must carve only the ProjectorRays-decompilable codecs
(MV93/MC95/FGDM/FGDC), skip the projector-container codec (APPL), degrade (never raise) on junk,
and never re-carve its own output — all WITHOUT the ProjectorRays side-car.
"""

from __future__ import annotations

import struct

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.readers.director import build_director_deep_reader
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.director_cast import director_cast_extract


def _kb() -> IntakeReport:
    return IntakeReport(job_id="t", source=SourceInfo(key="local", filename="proj"))


def _movie(codec: bytes, body: bytes, *, big_endian: bool = True) -> bytes:
    """A standalone RIFX/XFIR movie: magic + size + codec + body (XFIR reverses stored 4CCs)."""
    assert len(codec) == 4
    payload = codec + body
    if big_endian:
        return b"RIFX" + struct.pack(">I", len(payload)) + payload
    # XFIR: little-endian, 4CCs byte-reversed on disk.
    rev = payload[:4][::-1] + payload[4:]
    return b"XFIR" + struct.pack("<I", len(payload)) + rev


def _projector(*movies: bytes, tag: bytes = b"PJ01", pad: bytes = b"PEFcode\x00" * 8) -> bytes:
    """A projector carrier: 4-byte tag + BE offset to the (concatenated) movies, with PEF-ish pad."""
    header_len = 8  # tag(4) + offset(4)
    offset = header_len + len(pad)
    return tag + struct.pack(">I", offset) + pad + b"".join(movies)


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


# ---------------------------------------------------------------------------
# Carving.
# ---------------------------------------------------------------------------


def test_carves_afterburned_movie_to_dcr(tmp_path) -> None:
    movie = _movie(b"FGDM", b"afterburned-lingo-body" * 4)
    p = _write(tmp_path, "MAC-WORK", _projector(movie))
    out = director_cast_extract(str(p), _kb())

    casts = [f for f in out if f.kind == "director-cast"]
    assert len(casts) == 1
    assert casts[0].detail["codec"] == "FGDM"
    assert casts[0].detail["afterburned"] is True
    assert casts[0].detail["module_id"] == "director"

    carved = tmp_path / str(casts[0].detail["carved"])
    assert carved.suffix == ".dcr"  # afterburned -> published-Shockwave extension
    assert carved.read_bytes() == movie  # byte-exact standalone movie

    runtime = [f for f in out if f.kind == "runtime"]
    assert runtime and runtime[0].detail["module_id"] == "director"
    assert runtime[0].detail["embedded_casts"] == [carved.name]


def test_carves_uncompressed_movie_to_dir(tmp_path) -> None:
    movie = _movie(b"MV93", b"uncompressed-movie-body" * 4)
    p = _write(tmp_path, "work.app", _projector(movie))
    out = director_cast_extract(str(p), _kb())
    cast = next(f for f in out if f.kind == "director-cast")
    carved = tmp_path / str(cast.detail["carved"])
    assert carved.suffix == ".dir"  # uncompressed -> editable-movie extension
    assert cast.detail["afterburned"] is False
    assert carved.read_bytes() == movie


def test_skips_appl_container_and_carves_real_movie(tmp_path) -> None:
    """The projector-container codec APPL is NOT decompilable and must be skipped; the real appended
    movie (FGDM) is what gets carved — mirrors mac-work's layout."""
    appl = _movie(b"APPL", b"\x00" * 200)  # projector container — must be skipped
    fgdm = _movie(b"FGDM", b"the-real-movie" * 8)
    p = _write(tmp_path, "MAC-WORK", _projector(appl, fgdm))
    out = director_cast_extract(str(p), _kb())
    casts = [f for f in out if f.kind == "director-cast"]
    assert len(casts) == 1
    assert casts[0].detail["codec"] == "FGDM"
    assert (tmp_path / str(casts[0].detail["carved"])).read_bytes() == fgdm


def test_carves_xfir_little_endian_movie(tmp_path) -> None:
    movie = _movie(b"MV93", b"le-body" * 8, big_endian=False)
    p = _write(tmp_path, "winproj", _projector(movie))
    out = director_cast_extract(str(p), _kb())
    cast = next(f for f in out if f.kind == "director-cast")
    assert cast.detail["codec"] == "MV93"
    assert cast.detail["endian"] == "little"
    assert (tmp_path / str(cast.detail["carved"])).read_bytes() == movie


def test_carves_multiple_movies(tmp_path) -> None:
    m1 = _movie(b"FGDM", b"first" * 20)
    m2 = _movie(b"MV93", b"second" * 20)
    p = _write(tmp_path, "multi", _projector(m1, m2))
    out = director_cast_extract(str(p), _kb())
    casts = [f for f in out if f.kind == "director-cast"]
    assert len(casts) == 2
    assert {c.detail["codec"] for c in casts} == {"FGDM", "MV93"}


# ---------------------------------------------------------------------------
# Gate: only real projectors are scanned.
# ---------------------------------------------------------------------------


def test_non_projector_text_returns_empty(tmp_path) -> None:
    p = _write(tmp_path, "readme.txt", b"Hello, this is just some text content here.\n" * 4)
    assert director_cast_extract(str(p), _kb()) == []


def test_bare_rifx_movie_is_not_recarved(tmp_path) -> None:
    """A file that already IS a RIFX movie is skipped (the router handles .dir/.dcr directly)."""
    p = _write(tmp_path, "movie.dir", _movie(b"MV93", b"body" * 20))
    assert director_cast_extract(str(p), _kb()) == []


def test_own_output_is_never_recarved(tmp_path) -> None:
    """A member carrying the carve marker in its name is our own output — never re-processed."""
    movie = _movie(b"FGDM", b"body" * 20)
    p = _write(tmp_path, "MAC-WORK.director-cast-0.dcr", _projector(movie))
    assert director_cast_extract(str(p), _kb()) == []


def test_projector_header_pointing_at_junk_is_skipped(tmp_path) -> None:
    """Two-letter start + a plausible offset that does NOT point at a RIFX/XFIR magic -> skipped
    (no spurious note on coincidental binaries)."""
    data = b"AB" + b"\x00\x00\x00\x10" + b"\x00" * 64  # offset 16 holds zeros, not RIFX
    p = _write(tmp_path, "blob.bin", data)
    assert director_cast_extract(str(p), _kb()) == []


# ---------------------------------------------------------------------------
# Degradation + edge cases (never raise).
# ---------------------------------------------------------------------------


def test_projector_with_no_decompilable_movie_flags_note(tmp_path) -> None:
    """A confirmed projector header (points at an APPL RIFX) but no standalone decompilable movie ->
    a single degraded note, not a crash and not a carve."""
    appl = _movie(b"APPL", b"\x00" * 200)
    p = _write(tmp_path, "container", _projector(appl))
    out = director_cast_extract(str(p), _kb())
    assert out and all(f.kind == "note" for f in out)
    assert not list(tmp_path.glob("*.director-cast-*"))


def test_idempotent_rerun(tmp_path) -> None:
    movie = _movie(b"FGDM", b"body" * 30)
    p = _write(tmp_path, "MAC-WORK", _projector(movie))
    first = director_cast_extract(str(p), _kb())
    carved = tmp_path / str(next(f for f in first if f.kind == "director-cast").detail["carved"])
    stat1 = carved.stat().st_mtime_ns
    second = director_cast_extract(str(p), _kb())  # re-run must not re-write, still reports
    assert [f.summary for f in first] == [f.summary for f in second]
    assert carved.stat().st_mtime_ns == stat1  # not rewritten


def test_missing_file_returns_empty(tmp_path) -> None:
    assert director_cast_extract(str(tmp_path / "does-not-exist"), _kb()) == []


def test_truncated_movie_is_carved_clamped(tmp_path) -> None:
    """A movie whose declared RIFX size overshoots the fork end (seen on real works) still carves a
    valid clamped prefix rather than raising."""
    body = b"partial-body" * 8
    movie = b"RIFX" + struct.pack(">I", len(body) + 4 + 999) + b"FGDM" + body  # size lies (too big)
    p = _write(tmp_path, "MAC-WORK", _projector(movie))
    out = director_cast_extract(str(p), _kb())
    cast = next(f for f in out if f.kind == "director-cast")
    carved = tmp_path / str(cast.detail["carved"])
    assert carved.exists()
    assert carved.read_bytes() == movie  # clamped to the available bytes, no overrun


# ---------------------------------------------------------------------------
# Registration + the bridge to the Director deep-reader.
# ---------------------------------------------------------------------------


def test_registered_for_phases_1_and_3() -> None:
    spec = next(s for s in REGISTRY.all() if s.name == "director_cast_extract")
    assert 1 in spec.phases and 3 in spec.phases
    assert spec.handles_ext == ()  # runs on every member (a Mac projector fork has no extension)


@pytest.mark.asyncio
async def test_carved_movie_reaches_director_deep_reader(tmp_path) -> None:
    """The carved .dcr is a real standalone RIFX movie: the Director deep-reader's pure-Python RIFX
    chunk-map reads it WITHOUT the side-car, and the Lingo decompile degrades to a flagged note
    (exactly what should stay gated on the ProjectorRays side-car)."""
    movie = _movie(b"FGDM", b"chunkbody" * 30)
    p = _write(tmp_path, "MAC-WORK", _projector(movie))
    cast = next(f for f in director_cast_extract(str(p), _kb()) if f.kind == "director-cast")
    carved = tmp_path / str(cast.detail["carved"])

    reader = build_director_deep_reader(None)  # no side-car configured
    out = await reader.deep_read_binary(str(carved), _kb())
    assert any(f.kind == "dependency" and "RIFX container" in f.summary for f in out)
    assert any(f.kind == "re-deep-read" and "ProjectorRays" in f.summary for f in out)


def test_carves_movie_from_windows_pe_projector(tmp_path) -> None:
    """A Windows Director PROJECTOR is a PE (MZ) with the movie APPENDED after the executable — NOT a
    classic-Mac PJ header. The Mac gate can't see it (a bundled Director projector: windir-work.exe carved nothing before
    this). A PE with an appended RIFX/XFIR movie must still carve."""
    movie = _movie(b"FGDM", b"appended-artwork-lingo-body" * 8)
    # a plausible PE stub: MZ header + DOS stub + "code" + the appended movie past the headers.
    pe = b"MZ" + b"\x90" * 62 + b"PE\x00\x00" + b"\x00" * 4096 + b"native-code" * 64 + movie
    p = _write(tmp_path, "windir-work.exe", pe)
    out = director_cast_extract(str(p), _kb())
    casts = [f for f in out if f.kind == "director-cast"]
    assert len(casts) == 1
    assert casts[0].detail["codec"] == "FGDM"
    carved = p.with_name(casts[0].detail["carved"])
    assert carved.is_file() and carved.read_bytes()[:4] in (b"RIFX", b"XFIR")


def test_plain_native_exe_carves_nothing(tmp_path) -> None:
    """A plain non-Director PE (no appended movie) must NOT trip the carve — O(cap) confirm, no
    false positive."""
    pe = b"MZ" + b"\x90" * 62 + b"PE\x00\x00" + b"\x00" * 2048 + b"just native code, no movie" * 32
    p = _write(tmp_path, "plain.exe", pe)
    assert director_cast_extract(str(p), _kb()) == []


# ---------------------------------------------------------------------------
# Classic-Mac PPC (PJnn + PEF) and 68k (APPL container at 0) projectors.
# Embedded movies address their chunks by ABSOLUTE projector-file offsets (imap -> mmap -> entries,
# as ProjectorRays' ``readMemoryMap`` seeks them verbatim); the carve must rebase them.
# ---------------------------------------------------------------------------


def _mapped_movie(start: int, payload: bytes = b"key-table-body" * 4) -> bytes:
    """An MV93 movie with a real imap/mmap whose offsets are absolute for a movie placed at ``start``
    (entries: RIFX, imap, mmap, KEY*), the way a projector stores its embedded movies."""
    n = 4
    imap_at, mmap_at = 12, 44
    key_at = mmap_at + 8 + 24 + 20 * n
    entries = [
        (b"RIFX", 0, 0),
        (b"imap", 24, imap_at),
        (b"mmap", 24 + 20 * n, mmap_at),
        (b"KEY*", len(payload), key_at),
    ]
    imap = b"imap" + struct.pack(">I", 24) + struct.pack(">6I", 1, start + mmap_at, 0x4C7, 0, 0, 0)
    mmap = b"mmap" + struct.pack(">I", 24 + 20 * n)
    mmap += struct.pack(">hhiiiii", 24, 20, n, n, -1, -1, -1)
    for cc, ln, off in entries:
        mmap += cc + struct.pack(">IIhhi", ln, start + off, 0, 0, 0)
    key = b"KEY*" + struct.pack(">I", len(payload)) + payload
    body = b"MV93" + imap + mmap + key
    return b"RIFX" + struct.pack(">I", len(body)) + body


def _resolves(movie: bytes) -> bool:
    """ProjectorRays' view: imap.mmapOffset lands on 'mmap', every entry offset lands on its 4CC."""
    (mm,) = struct.unpack_from(">I", movie, 24)
    if movie[mm : mm + 4] != b"mmap":
        return False
    (used,) = struct.unpack_from(">i", movie, mm + 16)
    for i in range(used):
        cc = movie[mm + 32 + i * 20 : mm + 36 + i * 20]
        (off,) = struct.unpack_from(">I", movie, mm + 40 + i * 20)
        if movie[off : off + 4] != cc:
            return False
    return True


def _ppc_projector(tag: bytes = b"PJ95", n_movies: int = 1) -> tuple[bytes, list[bytes]]:
    """PJnn header + BE container offset + PEF code, then an APPL container followed by movies."""
    pef = b"Joy!peffpwpc" + b"\x00" * 500
    container_at = 8 + 8 + len(pef)
    appl = _movie(b"APPL", b"\x00" * 100)
    data = tag + struct.pack(">I", container_at) + b"\x00" * 8 + pef + appl
    movies = []
    for _ in range(n_movies):
        m = _mapped_movie(len(data))
        movies.append(m)
        data += m
    return data, movies


def test_ppc_pef_projector_carves_rebased_movie(tmp_path) -> None:
    data, (movie,) = _ppc_projector()
    assert not _resolves(movie)  # as stored: absolute offsets, unreadable standalone
    p = _write(tmp_path, "PPC-WORK", data)
    out = director_cast_extract(str(p), _kb())
    casts = [f for f in out if f.kind == "director-cast"]
    assert len(casts) == 1 and casts[0].detail["codec"] == "MV93"
    carved = (tmp_path / str(casts[0].detail["carved"])).read_bytes()
    assert len(carved) == len(movie) and carved[:12] == movie[:12]
    assert _resolves(carved)  # ProjectorRays can walk the carved movie's memory map
    runtime = next(f for f in out if f.kind == "runtime")
    assert runtime.detail["projector_header"] == "PJ95"
    assert runtime.detail["ppc_pef"] is True


def test_byte_swapped_pj93_tag_is_a_projector(tmp_path) -> None:
    """Director 4 PPC stores its tag byte-swapped (``39JP``), per ScummVM's loader."""
    data, _ = _ppc_projector(tag=b"39JP")
    p = _write(tmp_path, "D4-PPC", data)
    assert any(f.kind == "director-cast" for f in director_cast_extract(str(p), _kb()))


def test_68k_appl_container_at_zero_is_a_projector(tmp_path) -> None:
    """A 68k projector's data fork IS the RIFX/APPL container — no PJ header — with the embedded
    movie inside; it must be carved (and rebased), not skipped as a bare movie."""
    appl = _movie(b"APPL", b"\x00" * 300)
    movie = _mapped_movie(len(appl))
    p = _write(tmp_path, "68K-WORK", appl + movie)
    casts = [f for f in director_cast_extract(str(p), _kb()) if f.kind == "director-cast"]
    assert len(casts) == 1
    assert _resolves((tmp_path / str(casts[0].detail["carved"])).read_bytes())


def test_many_embedded_movies_all_carved(tmp_path) -> None:
    """A projector routinely embeds dozens of scene movies; all of them are carved."""
    data, _ = _ppc_projector(n_movies=40)
    p = _write(tmp_path, "MANY", data)
    casts = [f for f in director_cast_extract(str(p), _kb()) if f.kind == "director-cast"]
    assert len(casts) == 40
    assert all(_resolves((tmp_path / str(c.detail["carved"])).read_bytes()) for c in casts)


@pytest.mark.parametrize(
    "data",
    [
        # PJnn tag + offset pointing at a RIFX whose codec is neither APPL nor a movie codec.
        b"PJ95" + struct.pack(">I", 16) + b"\x00" * 8 + b"RIFX\x00\x00\x00\x40Xtra" + b"\x00" * 64,
        # PJnn tag + offset pointing at plain bytes.
        b"PJ95" + struct.pack(">I", 16) + b"\x00" * 80,
        # A non-PJ alpha tag pointing at a real movie (old 2-letter gate would have accepted it).
        b"ABCD" + struct.pack(">I", 16) + b"\x00" * 8 + _movie(b"MV93", b"x" * 80),
        # A file starting RIFX with a non-projector, non-movie codec.
        _movie(b"Xtra", b"\x00" * 80),
    ],
)
def test_coincidental_non_projectors_rejected(tmp_path, data) -> None:
    p = _write(tmp_path, "blob", data)
    assert director_cast_extract(str(p), _kb()) == []
    assert not list(tmp_path.glob("*.director-cast-*"))


def test_relative_memory_map_left_untouched(tmp_path) -> None:
    """A movie whose map already resolves movie-relative is carved byte-exact (no double rebase)."""
    movie = _mapped_movie(0)
    data, _ = _ppc_projector(n_movies=0)
    p = _write(tmp_path, "REL", data + movie)
    cast_ = next(f for f in director_cast_extract(str(p), _kb()) if f.kind == "director-cast")
    assert (tmp_path / str(cast_.detail["carved"])).read_bytes() == movie


def test_stale_unrebased_carve_is_refreshed(tmp_path) -> None:
    """A same-length carve left by an older run (absolute offsets) is rewritten, not trusted."""
    data, (movie,) = _ppc_projector()
    p = _write(tmp_path, "PPC-WORK", data)
    stale = tmp_path / "PPC-WORK.director-cast-0.dir"
    stale.write_bytes(movie)  # the old byte-exact carve
    director_cast_extract(str(p), _kb())
    assert _resolves(stale.read_bytes())
