"""Media payload is never string-scanned: a movie/sound/picture contributes URLs and file references
only from its structural fields (QuickTime data refs + HREF samples, AIFF/WAV text chunks)."""

from __future__ import annotations

import asyncio
import struct
from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph import build_run_graph
from autopsy.domain.media_payload import media_container, media_container_of, media_text_chunks
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.runtime_graph import EdgeRelation
from autopsy.readers.content_scan import ContentScanDeepReader
from autopsy.static.tools.qt_behavior import qt_behavior
from autopsy.static.tools.scan_strings import scan_strings

#: Byte noise as it sits in compressed samples: reads as a host to a strings pass.
_NOISE = b"\x8c\x0f'G\xa0\xa0qkq\r\rQw\x89BB)Q(mw\x89\x14V\x18hh\xfa\x7f\xffWMR.ME\xfc\xda"
_HOSTY = b"\x00\x01 visit www.payload-noise.com now \x00 sibling.dat \x00"


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _atom(atype: bytes, payload: bytes = b"") -> bytes:
    return struct.pack(">I4s", 8 + len(payload), atype) + payload


def _hdlr(subtype: bytes) -> bytes:
    return _atom(b"hdlr", b"\x00" * 4 + b"mhlr" + subtype + b"\x00" * 12)


def _full(atype: bytes, body: bytes) -> bytes:
    return _atom(atype, b"\x00" * 4 + body)  # ver+flags, then the table


def _text_movie(sample: bytes) -> bytes:
    """``mdat`` (one text sample, a video blob with host-looking noise) + a moov whose text track's
    stco/stsc/stsz locate exactly that sample."""
    video = _NOISE + _HOSTY
    mdat = _atom(b"mdat", video + sample)
    sample_off = 8 + len(video)
    stbl = _atom(
        b"stbl",
        _full(b"stsc", struct.pack(">IIII", 1, 1, 1, 1))
        + _full(b"stsz", struct.pack(">III", 0, 1, len(sample)))
        + _full(b"stco", struct.pack(">II", 1, sample_off)),
    )
    trak = _atom(b"trak", _atom(b"mdia", _hdlr(b"text") + _atom(b"minf", stbl)))
    return mdat + _atom(b"moov", trak)


def _dref_movie(alias_name: bytes) -> bytes:
    alis = bytearray(150)
    alis[50] = len(alias_name)
    alis[51 : 51 + len(alias_name)] = alias_name
    entry = struct.pack(">I4sI", 12 + len(alis), b"alis", 0) + bytes(alis)
    self_ref = struct.pack(">I4sI", 12, b"alis", 1)  # the movie itself — no target
    dref = _full(b"dref", struct.pack(">I", 2) + self_ref + entry)
    trak = _atom(b"trak", _atom(b"mdia", _hdlr(b"vide") + _atom(b"minf", _atom(b"dinf", dref))))
    return _atom(b"moov", trak) + _atom(b"mdat", _NOISE)


def _aiff(anno: bytes) -> bytes:
    comm = b"COMM" + struct.pack(">I", 18) + b"\x00" * 18
    ssnd = b"SSND" + struct.pack(">I", len(_NOISE) + 8) + b"\x00" * 8 + _NOISE
    an = b"ANNO" + struct.pack(">I", len(anno)) + anno + b"\x00" * (len(anno) & 1)
    body = b"AIFF" + comm + ssnd + an
    return b"FORM" + struct.pack(">I", len(body)) + body


def _appledouble(ftype: bytes, rsrc: bytes = b"") -> bytes:
    finder = ftype + b"TVOD" + b"\x00" * 24
    head = struct.pack(">II16sH", 0x00051607, 0x00020000, b"\x00" * 16, 2)
    off = len(head) + 24
    head += struct.pack(">III", 9, off, len(finder)) + struct.pack(">III", 2, off + 32, len(rsrc))
    return head + finder + rsrc


def _ws(tmp_path: Path, files: dict[str, bytes]) -> Path:
    root = tmp_path / "a.zip.unpacked"
    root.mkdir()
    for name, data in files.items():
        (root / name).write_bytes(data)
    return root


def _endpoints(graph) -> set[str]:
    return {n.id for n in graph.network_nodes()}


def test_media_container_by_magic_and_finder_type() -> None:
    assert media_container(b"\x00\x00\x00\x00mdat....") == "quicktime"  # headerless data fork
    assert media_container(_aiff(b"x")[:64]) == "aiff"
    assert media_container(b"RIFF\x00\x00\x00\x00WAVEfmt ") == "wav"
    assert media_container(b"\x00" * 10 + b"\x00\x11\x02\xff") == "pict"  # PICT w/o 512 header
    assert media_container(b"\x00" * 64, "PICT") == "pict"  # only the Finder type says so
    # code / text / Director stay scannable — "The free ..." is not a ``free`` atom
    assert media_container(b"The free software runs on any host") == ""
    assert media_container(b"RIFX\x00\x00\x10\x00MV93") == ""
    assert media_container(b"MZ\x90\x00") == ""


def test_mdat_noise_yields_no_endpoint_and_no_reads_edge(tmp_path: Path) -> None:
    """A movie's sample bytes that read as hosts / sibling names never become graph edges — whether it
    has a name the regexes like or is an extension-less data fork recognised by its magic."""
    root = _ws(
        tmp_path,
        {
            "clip.mov": _atom(b"mdat", _NOISE + _HOSTY) + _atom(b"moov"),
            "noext": b"\x00\x00\x00\x00mdat" + _HOSTY,
            "sibling.dat": b"data",
        },
    )
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    assert _endpoints(graph) == set()
    assert not [e for e in graph.edges if e.relation is EdgeRelation.READS]
    for name in ("clip.mov", "noext"):
        assert scan_strings(str(root / name), _kb()) == []
        out = asyncio.run(ContentScanDeepReader().deep_read_binary(str(root / name), _kb()))
        assert [f.kind for f in out] == ["note"] and "media payload" in out[0].summary


def test_finder_type_media_skips_payload_and_resource_fork(tmp_path: Path) -> None:
    """A classic-Mac picture with no magic and no extension is media by its Finder type; neither its
    data fork nor its resource fork (stale header bytes naming a sibling) is scanned."""
    root = _ws(
        tmp_path,
        {
            "Picture 1": b"\x00" * 16 + _HOSTY,
            "._Picture 1": _appledouble(b"PICT", b"\x00\x00\x01\x00" + b"\x00" * 12 + _HOSTY),
            "sibling.dat": b"data",
        },
    )
    assert media_container_of(root / "Picture 1", analysis=STATIC_ANALYSIS) == "pict"
    assert (
        media_container_of(root / "._Picture 1", analysis=STATIC_ANALYSIS) == "pict"
    )  # the sidecar as deep-read carrier
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    assert _endpoints(graph) == set()
    assert not [e for e in graph.edges if e.relation is EdgeRelation.READS]


def test_href_text_sample_url_is_kept(tmp_path: Path) -> None:
    """An HREF track's URL lives in a text SAMPLE inside mdat: qt_behavior reads that sample through
    the sample table, and the graph keeps the endpoint — the video noise beside it stays out."""
    href = b"<http://www.netartwork.org/room2>"
    root = _ws(tmp_path, {"tour.mov": _text_movie(struct.pack(">H", len(href)) + href)})
    kb = _kb()
    kb.findings.extend(qt_behavior(str(root / "tour.mov"), kb))
    fetch = [f for f in kb.findings if f.kind == "fetch-mechanism"]
    assert fetch and fetch[0].detail["urls"] == ["http://www.netartwork.org/room2"]
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    eps = _endpoints(graph)
    assert any("netartwork.org" in e for e in eps), eps
    assert not any("payload-noise" in e or "wmr" in e.lower() for e in eps), eps


def test_dref_alias_becomes_a_reads_edge(tmp_path: Path) -> None:
    """A reference movie's ``alis`` data reference names the file it plays — a structural reads edge."""
    root = _ws(tmp_path, {"ref.mov": _dref_movie(b"FOOTAGE.MOV"), "FOOTAGE.MOV": b""})
    kb = _kb()
    kb.findings.extend(qt_behavior(str(root / "ref.mov"), kb))
    refs = [f for f in kb.findings if f.kind == "file-reference"]
    assert refs and refs[0].detail["references"] == ["FOOTAGE.MOV"]
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    assert any(
        e.relation is EdgeRelation.READS and e.src == "ref.mov" and e.dst == "FOOTAGE.MOV"
        for e in graph.edges
    )


def test_aiff_annotation_url_is_kept_sample_noise_is_not(tmp_path: Path) -> None:
    root = _ws(tmp_path, {"voice.aif": _aiff(b"recorded for http://www.netartwork.org/radio")})
    assert media_text_chunks(root / "voice.aif") == ["recorded for http://www.netartwork.org/radio"]
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    eps = _endpoints(graph)
    assert any("netartwork.org/radio" in e for e in eps), eps
    assert not any("wmr" in e.lower() for e in eps), eps


def test_riff_info_text_is_read(tmp_path: Path) -> None:
    info = b"INFO" + b"ICMT" + struct.pack("<I", 7) + b"a note\x00" + b"\x00"
    body = b"WAVE" + b"LIST" + struct.pack("<I", len(info)) + info
    wav = tmp_path / "a.wav"
    wav.write_bytes(b"RIFF" + struct.pack("<I", len(body)) + body)
    assert media_text_chunks(wav) == ["a note"]


def test_relative_href_links_the_bundled_movie(tmp_path: Path) -> None:
    """An HREF ``<room2.mov>`` names a sibling movie: a structural reads/navigation edge survives."""
    href = b"<room2.mov>"
    root = _ws(
        tmp_path,
        {"tour.mov": _text_movie(struct.pack(">H", len(href)) + href), "room2.mov": b""},
    )
    kb = _kb()
    kb.findings.extend(qt_behavior(str(root / "tour.mov"), kb))
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    assert any(e.src == "tour.mov" and e.dst == "room2.mov" for e in graph.edges)


def test_iso_media_reaches_the_structural_parser() -> None:
    from autopsy.domain.phases.static import _tool_applies
    from autopsy.static.registry import REGISTRY

    spec = REGISTRY.get("qt_behavior")
    assert _tool_applies("clip.mp4", spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS)


def test_malformed_list_chunk_does_not_raise(tmp_path: Path) -> None:
    body = b"WAVE" + b"LIST" + struct.pack("<I", 2) + b"INFO" + b"\x00" * 8
    wav = tmp_path / "bad.wav"
    wav.write_bytes(b"RIFF" + struct.pack("<I", len(body)) + body)
    assert media_text_chunks(wav) == []


def test_image_metadata_url_is_kept(tmp_path: Path) -> None:
    """A URL authored into a picture's metadata (exif finding) survives; its file name tags do not."""
    from autopsy.domain.model import Finding, Layer

    root = _ws(tmp_path, {"still.png": b"\x89PNG\r\n\x1a\n" + _HOSTY})
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="metadata",
            layer=Layer.GUEST,
            summary="embedded metadata",
            detail={
                "tags": {
                    "PNG:Comment": "see http://www.netartwork.org/still",
                    "File:Directory": "/tmp/www.payload-noise.com",
                }
            },
            evidence="exiftool",
            source_tool="exif (exiftool)",
            target_path=str(root / "still.png"),
        )
    )
    eps = _endpoints(build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS))
    assert any("netartwork.org/still" in e for e in eps), eps
    assert not any("payload-noise" in e for e in eps), eps
