"""Fixture-based test for the static tool ``qt_behavior`` (QuickTime identity-defining behaviour)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer, SourceInfo
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.qt_behavior import qt_behavior

# ---------------------------------------------------------------------------
# Tiny synthetic .mov builders — minimal but structurally walkable atom trees.
# ---------------------------------------------------------------------------


def _atom(atype: bytes, payload: bytes = b"") -> bytes:
    return struct.pack(">I4s", 8 + len(payload), atype) + payload


def _hdlr(subtype: bytes, comp: bytes = b"mhlr") -> bytes:
    # [ver+flags 4][component-type 4]['soun'/'vide'/... 4][manufacturer/flags/mask + name]
    return _atom(b"hdlr", b"\x00\x00\x00\x00" + comp + subtype + b"\x00" * 12)


def _stsd(codec: bytes) -> bytes:
    entry = struct.pack(">I4s", 16, codec) + b"\x00" * 6 + b"\x00\x01"
    return _atom(b"stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + entry)


def _trak(media: bytes, codec: bytes, *, tref: bytes = b"") -> bytes:
    stbl = _atom(b"stbl", _stsd(codec))
    minf = _atom(
        b"minf", _hdlr(b"alis", comp=b"dhlr") + stbl
    )  # data handler must NOT be read as type
    mdia = _atom(b"mdia", _hdlr(media) + minf)
    return _atom(b"trak", mdia + tref)


def _mov(traks: bytes, *, udta: bytes = b"", brand: bytes = b"qt  ") -> bytes:
    moov = _atom(b"moov", traks + udta)
    ftyp = _atom(b"ftyp", brand + b"\x00\x00\x02\x00" + brand)
    return ftyp + moov


@pytest.fixture
def empty_kb() -> IntakeReport:
    return IntakeReport(job_id="job-test", source=SourceInfo(key="local", filename="test.mov"))


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------


def test_qt_behavior_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "qt_behavior" in names
    spec = REGISTRY.get("qt_behavior")
    assert spec.phases == (1,)
    assert ".mov" in spec.handles_ext and ".qtl" in spec.handles_ext


def test_media_track_inventory_lists_tracks_and_codecs(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A sound + video movie -> one media-track behaviour naming both track types and their codecs."""
    p = tmp_path / "linear.mov"
    p.write_bytes(_mov(_trak(b"soun", b"twos") + _trak(b"vide", b"mp4v")))
    findings = qt_behavior(str(p), empty_kb)
    mt = next(f for f in findings if f.detail.get("behavior_kind") == "media-track")
    assert mt.kind == "behavior" and mt.layer is Layer.GUEST
    assert "sound [twos]" in mt.summary and "video [mp4v]" in mt.summary
    assert "2 track(s)" in mt.summary
    # A plain linear movie has no interactive / network behaviour.
    assert not any(f.detail.get("behavior_kind") == "interactive" for f in findings)
    assert not any(f.kind == "fetch-mechanism" for f in findings)


def test_sprite_track_is_interactive(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A wired-sprite (``sprt``) track is the identity-defining interactive part."""
    p = tmp_path / "wired.mov"
    p.write_bytes(_mov(_trak(b"sprt", b"____")))
    findings = qt_behavior(str(p), empty_kb)
    inter = next(f for f in findings if f.detail.get("behavior_kind") == "interactive")
    assert "sprite" in inter.summary.lower()
    assert any("sprite" in feat for feat in inter.detail["features"])


def test_qtvr_panorama_is_interactive(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A ``qtvr`` controller track -> navigable panorama, flagged interactive."""
    p = tmp_path / "pano.mov"
    p.write_bytes(_mov(_trak(b"qtvr", b"____")))
    findings = qt_behavior(str(p), empty_kb)
    inter = next(f for f in findings if f.detail.get("behavior_kind") == "interactive")
    assert "panorama" in inter.summary.lower() or "qtvr" in inter.summary.lower()


def test_chapter_track_reference_is_interactive(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A ``tref``/``chap`` reference -> non-linear chapter navigation."""
    chap = _atom(b"tref", _atom(b"chap", struct.pack(">I", 2)))
    p = tmp_path / "chapters.mov"
    p.write_bytes(_mov(_trak(b"soun", b"twos", tref=chap)))
    findings = qt_behavior(str(p), empty_kb)
    inter = next(f for f in findings if f.detail.get("behavior_kind") == "interactive")
    assert "chapter" in inter.summary.lower()


def test_embedded_url_yields_fetch_mechanism_and_network_call(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A text track + an ``http://`` reference in udta -> HREF interactive + host + network-call."""
    udta = _atom(b"udta", _atom(b"\xa9inf", b"see http://media.example.org/stream/movie.mov"))
    p = tmp_path / "href.mov"
    p.write_bytes(_mov(_trak(b"text", b"text") + _trak(b"vide", b"mp4v"), udta=udta))
    findings = qt_behavior(str(p), empty_kb)

    fetch = next(f for f in findings if f.kind == "fetch-mechanism")
    assert fetch.layer is Layer.NETWORK
    assert fetch.detail["host"] == "media.example.org"
    assert any("http://media.example.org" in u for u in fetch.detail["urls"])

    net = next(f for f in findings if f.detail.get("behavior_kind") == "network-call")
    assert "media.example.org" in net.summary

    inter = next(f for f in findings if f.detail.get("behavior_kind") == "interactive")
    assert "HREF" in inter.summary or "href" in inter.summary.lower()


def test_qtl_media_link_reads_src_url(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A ``.qtl`` XML media-link -> the external ``src`` URL as a net reference."""
    p = tmp_path / "link.qtl"
    p.write_text(
        '<?xml version="1.0"?>\n<?quicktime type="application/x-quicktime-media-link"?>\n'
        '<embed src="rtsp://stream.example.net/live/art.mov" autoplay="true" />\n'
    )
    findings = qt_behavior(str(p), empty_kb)
    fetch = next(f for f in findings if f.kind == "fetch-mechanism")
    assert fetch.detail["host"] == "stream.example.net"
    assert any(f.detail.get("behavior_kind") == "network-call" for f in findings)


def test_non_mov_and_missing_guard(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Garbage bytes (no atoms) and a missing file both degrade to [] — never raise."""
    junk = tmp_path / "junk.mov"
    junk.write_bytes(b"\x00\x00\x00")
    assert qt_behavior(str(junk), empty_kb) == []
    assert qt_behavior(str(tmp_path / "does-not-exist.mov"), empty_kb) == []


def test_qt_behavior_via_registry_spec(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    p = tmp_path / "r.mov"
    p.write_bytes(_mov(_trak(b"soun", b"twos")))
    spec = REGISTRY.get("qt_behavior")
    findings = spec(str(p), empty_kb)
    assert any(f.detail.get("behavior_kind") == "media-track" for f in findings)
