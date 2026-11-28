"""Media that lives in a classic-Mac RESOURCE fork: a QuickTime movie whose ``moov`` is a ``moov``
resource (the data fork holds only ``mdat``), and sound kept as ``snd `` resources.

All fixtures are built in-test: the movie atoms by hand (plus one real ffmpeg-encoded movie, split
into data fork + resource the way QuickTime wrote it, for the probe path), the forks with
``macresources``, the sidecars as AppleDouble v2.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import IntakeReport
from autopsy.domain.phases.static import _tool_applies
from autopsy.static.registry import REGISTRY
from autopsy.static.tools import unpack as U
from autopsy.static.tools.mac_resource import mac_resource, sound_header
from autopsy.static.tools.media_info import media_info
from autopsy.static.tools.qt_behavior import qt_behavior
from autopsy.static.tools.quicktime import fork_moov, fork_movie, quicktime

macresources = pytest.importorskip("macresources")


def _atom(atype: bytes, payload: bytes = b"") -> bytes:
    return struct.pack(">I4s", 8 + len(payload), atype) + payload


def _moov(codec: bytes) -> bytes:
    stsd = _atom(
        b"stsd", b"\x00" * 4 + struct.pack(">I", 1) + struct.pack(">I4s", 16, codec) + b"\x00" * 8
    )
    hdlr = _atom(b"hdlr", b"\x00" * 4 + b"mhlr" + b"vide" + b"\x00" * 12)
    mdia = _atom(b"mdia", hdlr + _atom(b"minf", _atom(b"stbl", stsd)))
    return _atom(b"moov", _atom(b"trak", mdia))


def _appledouble(rsrc: bytes, type_creator: bytes = b"MooVTVOD") -> bytes:
    finder = type_creator + b"\x00" * 24
    head = b"\x00\x05\x16\x07\x00\x02\x00\x00" + b"\x00" * 16 + struct.pack(">H", 2)
    off = len(head) + 24
    head += struct.pack(">III", 9, off, len(finder)) + struct.pack(">III", 2, off + 32, len(rsrc))
    return head + finder + rsrc


def _fork(*res: tuple[bytes, int, bytes]) -> bytes:
    return bytes(macresources.make_file([macresources.Resource(t, i, data=d) for t, i, d in res]))


def _split_movie(tmp_path: Path, name: str, data_fork: bytes, moov: bytes) -> Path:
    """Data fork beside an AppleDouble sidecar whose resource fork carries ``moov`` as a resource."""
    movie = tmp_path / name
    movie.write_bytes(data_fork)
    (tmp_path / f"._{name}").write_bytes(
        _appledouble(_fork((b"moov", 128, moov), (b"pnot", 0, b"\x00" * 12)))
    )
    return movie


_MDAT_TO_EOF = struct.pack(">I4s", 0, b"mdat") + b"\x11" * 64  # size 0 = "to end of file"


def test_resource_fork_moov_gives_codecs_and_a_packaging_risk(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    movie = _split_movie(tmp_path, "clip", _MDAT_TO_EOF, _moov(b"cvid"))
    findings = quicktime(str(movie), empty_kb)
    runtime = next(f for f in findings if f.detail.get("module_id") == "quicktime")
    assert runtime.detail["verdict"] == "ffmpeg_suffices" and runtime.detail["codecs"] == ["cvid"]
    container = next(f for f in findings if f.kind == "content-type")
    assert container.detail["top_level_atoms"] == ["mdat", "moov"]
    risk = [f for f in findings if f.kind == "packaging"]
    assert len(risk) == 1 and risk[0].detail["moov_source"] == "resource fork"
    assert risk[0].target_path == str(movie)

    behavior = qt_behavior(str(movie), empty_kb)
    tracks = next(f for f in behavior if f.detail.get("behavior_kind") == "media-track")
    assert tracks.detail["tracks"] == ["video [cvid]"]
    assert "resource fork" in tracks.evidence


def test_without_the_sidecar_the_data_fork_alone_stays_codecless(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    movie = tmp_path / "clip.mov"
    movie.write_bytes(_MDAT_TO_EOF)
    findings = quicktime(str(movie), empty_kb)
    assert not [f for f in findings if f.kind == "packaging"]
    assert any(f.detail.get("verdict") == "no-stsd-found" for f in findings)


def test_a_self_contained_data_fork_ignores_the_resource_copy(tmp_path: Path) -> None:
    # QuickTime also leaves a 'moov' resource on movies that carry their own: the data fork wins.
    movie = _split_movie(
        tmp_path, "clip", _atom(b"mdat", b"\x11" * 8) + _moov(b"rpza"), _moov(b"cvid")
    )
    assert fork_moov(str(movie)) == b""
    with fork_movie(str(movie)) as merged:
        assert merged is None


def test_merged_copy_patches_the_to_eof_mdat_and_appends_the_moov(tmp_path: Path) -> None:
    moov = _moov(b"cvid")
    movie = _split_movie(tmp_path, "clip", _MDAT_TO_EOF, moov)
    with fork_movie(str(movie)) as merged:
        assert merged is not None
        raw = Path(merged).read_bytes()
    assert raw == struct.pack(">I", len(_MDAT_TO_EOF)) + _MDAT_TO_EOF[4:] + moov
    assert not Path(merged).exists()  # the temporary copy is gone after use


def test_extensionless_movie_reaches_the_quicktime_tools_by_atom_magic(tmp_path: Path) -> None:
    movie = _split_movie(tmp_path, "2_Scene", _MDAT_TO_EOF, _moov(b"cvid"))
    for name in ("quicktime", "qt_behavior"):
        spec = REGISTRY.get(name)
        assert _tool_applies(
            str(movie), spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS
        ), name
    other = tmp_path / "notes"
    other.write_bytes(b"plain text, not an atom stream")
    assert not _tool_applies(
        str(other), spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS
    )


@pytest.mark.skipif(
    not shutil.which("ffmpeg") or not (shutil.which("ffprobe") or shutil.which("mediainfo")),
    reason="needs ffmpeg + ffprobe/mediainfo",
)
def test_media_info_probes_the_merged_movie(tmp_path: Path, empty_kb: IntakeReport) -> None:
    whole = tmp_path / "whole.mov"
    subprocess.run(
        [
            "ffmpeg",
            "-v",
            "quiet",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=32x24:d=2:r=10",
            "-c:v",
            "qtrle",
            "-f",
            "mov",
            str(whole),
        ],
        check=True,
    )
    raw = whole.read_bytes()
    atoms, off = {}, 0
    while off < len(raw):
        size, atype = struct.unpack_from(">I4s", raw, off)
        atoms[atype] = (off, size)
        off += size
    moov_off, moov_size = atoms[b"moov"]
    assert moov_off + moov_size == len(
        raw
    )  # ffmpeg writes moov last: the data fork is all before it
    data = bytearray(raw[:moov_off])
    struct.pack_into(">I", data, atoms[b"mdat"][0], 0)
    movie = _split_movie(tmp_path, "clip", bytes(data), raw[moov_off:])

    findings = media_info(str(movie), empty_kb)
    video = [
        f
        for f in findings
        if f.kind == "media" and str(f.detail.get("track_type")).lower() == "video"
    ]
    assert video and video[0].detail["moov_source"] == "resource fork"
    assert str(video[0].detail["width"]) == "32"
    assert float(video[0].detail["duration"]) == pytest.approx(2.0, abs=0.2)
    assert all(f.target_path == str(movie) for f in findings)


def _snd_standard(rate: int, frames: int) -> bytes:
    # format 1, one data format (sampledSynth), one bufferCmd -> header at offset 20.
    head = (
        struct.pack(">HHHI", 1, 1, 5, 0x80)
        + struct.pack(">H", 1)
        + struct.pack(">HHI", 0x8051, 0, 20)
    )
    return head + struct.pack(">IIIIIBB", 0, frames, rate << 16, 0, 0, 0x00, 60) + b"\x80" * frames


def _snd_extended(rate: int, frames: int, channels: int, bits: int) -> bytes:
    # format 2 -> header at offset 14; extended header: numFrames @22, sampleSize @48.
    head = struct.pack(">HHH", 2, 0, 1) + struct.pack(">HHI", 0x8051, 0, 14)
    hdr = struct.pack(">IIIIIBB", 0, channels, rate << 16, 0, 0, 0xFF, 60)
    hdr += struct.pack(">I", frames) + b"\x00" * 22 + struct.pack(">H", bits) + b"\x00" * 14
    return head + hdr


def test_sound_header_reads_standard_and_extended() -> None:
    std = sound_header(_snd_standard(22050, 11025))
    assert std == {
        "encoding": "standard",
        "sample_rate": 22050.0,
        "channels": 1,
        "bits": 8,
        "frames": 11025,
        "duration_s": 0.5,
    }
    ext = sound_header(_snd_extended(11025, 22050, 2, 16))
    assert ext is not None and ext["encoding"] == "extended"
    assert (ext["channels"], ext["bits"], ext["duration_s"]) == (2, 16, 2.0)
    assert sound_header(b"\x00\x03junk") is None


def test_snd_resources_are_inventoried_as_media(tmp_path: Path, empty_kb: IntakeReport) -> None:
    (tmp_path / "Click").write_bytes(b"")  # resource-fork-only sound file
    side = tmp_path / "._Click"
    side.write_bytes(
        _appledouble(
            _fork(
                (b"snd ", 128, _snd_standard(22050, 11025)),
                (b"snd ", 129, _snd_extended(11025, 22050, 2, 16)),
            ),
            b"sfilsnd ",
        )
    )
    media = [f for f in mac_resource(str(side), empty_kb) if f.kind == "media"]
    assert len(media) == 1
    d = media[0].detail
    assert d["count"] == 2 and d["duration_s"] == 2.5 and d["data_fork_bytes"] == 0
    assert [s["id"] for s in d["sounds"]] == [128, 129]
    assert "ONLY in the resource fork" in media[0].summary
    assert media[0].target_path == str(tmp_path / "Click")


def test_unpack_flags_sound_only_in_forks_at_volume_level(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    machfs = pytest.importorskip("machfs")
    vol = machfs.Volume()
    vol.name = "Vol"
    for i in range(3):
        f = machfs.File()
        f.rsrc, f.type, f.creator = (
            _fork((b"snd ", 128, _snd_standard(11025, 100))),
            b"sfil",
            b"movr",
        )
        vol[f"Sound {i}"] = f
    aiff = machfs.File()  # sound in the data fork too: not fork-only
    aiff.data, aiff.rsrc = b"FORM", _fork((b"snd ", 128, _snd_standard(11025, 100)))
    vol["Both"] = aiff
    img = tmp_path / "disc.hfs"
    img.write_bytes(vol.write(800 * 1024))

    flags = [f for f in U.unpack(str(img), empty_kb) if f.kind == "packaging"]
    assert len(flags) == 1
    assert flags[0].detail["sound_only_in_fork"] == 3
    assert "Both" not in flags[0].detail["sample"]


@pytest.mark.skipif(
    not shutil.which("ffmpeg") or not shutil.which("mediainfo"), reason="needs mediainfo"
)
def test_mediainfo_opens_a_non_ascii_name_whatever_the_caller_locale(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    movie = tmp_path / "clip•Flat"
    subprocess.run(
        [
            "ffmpeg",
            "-v",
            "quiet",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=32x24:d=1:r=10",
            "-c:v",
            "qtrle",
            "-f",
            "mov",
            str(movie),
        ],
        check=True,
    )
    monkeypatch.setenv("LC_ALL", "C")
    assert any(f.detail.get("track_type") == "Video" for f in media_info(str(movie), empty_kb))


def test_snd_inventory_unwraps_a_macbinary_carrier(tmp_path: Path, empty_kb: IntakeReport) -> None:
    fork = _fork((b"snd ", 128, _snd_standard(22050, 11025)))
    header = bytearray(128)
    header[1], header[2:7], header[65:73] = 5, b"Click", b"sfilsnd "
    struct.pack_into(">II", header, 83, 0, len(fork))
    carrier = tmp_path / "Click.bin"
    carrier.write_bytes(bytes(header) + fork)
    media = [f for f in mac_resource(str(carrier), empty_kb) if f.kind == "media"]
    assert media and media[0].detail["count"] == 1 and media[0].detail["duration_s"] == 0.5


def test_references_aimed_at_one_body_cannot_multiply_it() -> None:
    from autopsy.static.tools.mac_resource import resources

    fork = bytearray(_fork(*((b"snd ", i, b"a" * 4096) for i in range(64))))
    _data_offset, map_offset = struct.unpack_from(">II", fork)
    type_list = map_offset + struct.unpack_from(">H", fork, map_offset + 24)[0]
    refs = type_list + struct.unpack_from(">H", fork, type_list + 8)[0]
    for i in range(64):  # every reference -> the first body
        fork[refs + 12 * i + 5 : refs + 12 * i + 8] = b"\x00\x00\x00"
    out = resources(bytes(fork), "snd ")
    assert sum(len(b) for _, b in out) <= len(fork)


def test_empty_data_fork_movie_routes_by_finder_type(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    # A reference movie: no suffix, 0-byte data fork, its moov a resource — only FinderInfo says movie.
    movie = _split_movie(tmp_path, "Reference", b"", _moov(b"rpza"))
    for name in ("quicktime", "qt_behavior"):
        spec = REGISTRY.get(name)
        assert _tool_applies(
            str(movie),
            spec.handles_ext,
            spec.handles_magic,
            spec.handles_finder_type,
            analysis=STATIC_ANALYSIS,
        ), name
    findings = quicktime(str(movie), empty_kb)
    assert any(f.detail.get("codecs") == ["rpza"] for f in findings)
    assert any(f.kind == "packaging" for f in findings)

    other = tmp_path / "Picture"
    other.write_bytes(b"")
    (tmp_path / "._Picture").write_bytes(
        _appledouble(_fork((b"PICT", 128, b"\x00" * 8)), b"PICTttxt")
    )
    assert not _tool_applies(
        str(other),
        spec.handles_ext,
        spec.handles_magic,
        spec.handles_finder_type,
        analysis=STATIC_ANALYSIS,
    )


def test_codec_verdict_folds_past_an_exhausted_static_budget(
    empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from autopsy.domain import pipeline as _pipeline
    from autopsy.domain.model import Finding, Layer
    from autopsy.domain.phases.findings import _add_findings

    monkeypatch.setattr(_pipeline, "_DEFAULT_MAX_FINDINGS", 5)
    tracks = [
        Finding(
            kind="media",
            layer=Layer.GUEST,
            summary=f"track {i}",
            evidence="e",
            source_tool="t",
            target_path=f"m/{i}",
        )
        for i in range(5)
    ]
    _add_findings(empty_kb, tracks, phase="static-1")
    movie = _split_movie(tmp_path, "clip", _MDAT_TO_EOF, _moov(b"cvid"))
    verdicts = [f for f in quicktime(str(movie), empty_kb) if "codecs" in f.detail]
    assert len(verdicts) == 1  # one per movie, not per track
    _add_findings(
        empty_kb, [*verdicts, tracks[0].model_copy(update={"summary": "track 6"})], phase="static-1"
    )
    assert verdicts[0] in empty_kb.findings
    assert not any(f.summary == "track 6" for f in empty_kb.findings)


def _snd_compressed(rate: int, packets: int) -> bytes:
    # format 2 -> compressed header (encode 0xFE): numFrames @22 counts packets, format 4cc @40.
    head = struct.pack(">HHH", 2, 0, 1) + struct.pack(">HHI", 0x8051, 0, 14)
    hdr = struct.pack(">IIIIIBB", 0, 1, rate << 16, 0, 0, 0xFE, 60)
    hdr += struct.pack(">I", packets) + b"\x00" * 14 + b"MAC3" + b"\x00" * 18 + struct.pack(">H", 8)
    return head + hdr


def test_a_compressed_sound_leaves_the_total_unknown_not_zero(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    (tmp_path / "Voice").write_bytes(b"")
    side = tmp_path / "._Voice"
    side.write_bytes(_appledouble(_fork((b"snd ", 128, _snd_compressed(22050, 1000))), b"sfilsnd "))
    media = next(f for f in mac_resource(str(side), empty_kb) if f.kind == "media")
    assert media.detail["sounds"][0]["compression"] == "MAC3"
    assert media.detail["duration_s"] is None and media.detail["without_duration"] == 1
    assert "0 s" not in media.summary and "duration not derivable" in media.summary

    side.write_bytes(
        _appledouble(
            _fork(
                (b"snd ", 128, _snd_compressed(22050, 1000)),
                (b"snd ", 129, _snd_standard(22050, 11025)),
            ),
            b"sfilsnd ",
        )
    )
    mixed = next(f for f in mac_resource(str(side), empty_kb) if f.kind == "media")
    assert mixed.detail["duration_s"] is None and mixed.detail["timed_subtotal_s"] == 0.5
    assert "0.5 s for 1, 1 without a derivable duration" in mixed.summary


def test_the_sidecar_itself_is_not_walked_as_a_movie(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    _split_movie(tmp_path, "clip.mov", _MDAT_TO_EOF, _moov(b"cvid"))
    side = tmp_path / "._clip.mov"  # carries the movie's suffix, so extension routing picks it up
    assert quicktime(str(side), empty_kb) == [] and qt_behavior(str(side), empty_kb) == []


def test_per_track_media_folds_after_per_movie_facts() -> None:
    from autopsy.domain.model import Finding, Layer
    from autopsy.domain.phases.static import _is_bulk

    def f(kind: str) -> Finding:
        return Finding(kind=kind, layer=Layer.GUEST, summary=kind, evidence="e", source_tool="t")

    assert _is_bulk(f("media"))
    assert not _is_bulk(f("behavior")) and not _is_bulk(f("packaging"))


def test_an_unreadable_sidecar_named_movie_still_degrades_gracefully(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    side = tmp_path / "._clip.mov"
    side.write_bytes(b"\x00\x05\x16\x07")

    def deny(*_a: object, **_k: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", deny)
    findings = quicktime(str(side), empty_kb)
    assert len(findings) == 1 and findings[0].evidence == "quicktime (degraded)"
    assert qt_behavior(str(side), empty_kb) == []


def test_same_named_members_in_two_folders_stay_two_facts(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    from autopsy.domain.phases.findings import _add_findings
    from autopsy.static.tools.script_behavior import script_behavior

    found = []
    for folder in ("a", "b"):
        d = tmp_path / folder
        d.mkdir()
        (d / "clip.mov").write_bytes(_atom(b"mdat", b"\x11" * 8) + _moov(b"cvid"))
        (d / "s.pl").write_text("my $pid = fork();\n")
        found += qt_behavior(str(d / "clip.mov"), empty_kb) + script_behavior(
            str(d / "s.pl"), empty_kb
        )
    assert {f.target_path for f in found} == {
        str(tmp_path / f / n) for f in ("a", "b") for n in ("clip.mov", "s.pl")
    }
    assert _add_findings(empty_kb, found, phase="static-1") == len(found)
