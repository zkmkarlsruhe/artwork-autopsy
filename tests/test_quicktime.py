"""Fixture-based test for the static tool ``quicktime`` (QuickTime atom walk + codec verdict)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.quicktime import quicktime

# ---------------------------------------------------------------------------
# Tiny synthetic .mov builders — minimal but structurally walkable atom trees.
# ---------------------------------------------------------------------------


def _atom(atype: bytes, payload: bytes = b"") -> bytes:
    return struct.pack(">I4s", 8 + len(payload), atype) + payload


def _sample_entry(codec: bytes) -> bytes:
    """A minimal stsd sample-description entry: 8-byte header + 6 reserved + 2 data-ref-index."""
    return struct.pack(">I4s", 16, codec) + b"\x00" * 6 + b"\x00\x01"


def _stsd(codec: bytes) -> bytes:
    payload = b"\x00\x00\x00\x00" + struct.pack(">I", 1) + _sample_entry(codec)
    return _atom(b"stsd", payload)


def _mov_bytes(codec: bytes, brand: bytes = b"qt  ") -> bytes:
    stbl = _atom(b"stbl", _stsd(codec))
    minf = _atom(b"minf", stbl)
    mdia = _atom(b"mdia", minf)
    trak = _atom(b"trak", mdia)
    moov = _atom(b"moov", trak)
    ftyp_payload = brand + b"\x00\x00\x02\x00" + brand
    ftyp = _atom(b"ftyp", ftyp_payload)
    return ftyp + moov


@pytest.fixture
def svq3_mov(tmp_path: Path) -> Path:
    """A minimal QuickTime file whose only sample description is Sorenson SVQ3 (needs-QT7)."""
    p = tmp_path / "legacy.mov"
    p.write_bytes(_mov_bytes(b"SVQ3"))
    return p


@pytest.fixture
def cvid_mov(tmp_path: Path) -> Path:
    """A minimal QuickTime file whose only sample description is Cinepak (ffmpeg-suffices)."""
    p = tmp_path / "cinepak.mov"
    p.write_bytes(_mov_bytes(b"cvid"))
    return p


@pytest.fixture
def classic_no_ftyp_mov(tmp_path: Path) -> Path:
    """Classic QuickTime with NO ftyp atom at all — moov comes straight first."""
    p = tmp_path / "classic.mov"
    stbl = _atom(b"stbl", _stsd(b"rle "))
    minf = _atom(b"minf", stbl)
    mdia = _atom(b"mdia", minf)
    trak = _atom(b"trak", mdia)
    moov = _atom(b"moov", trak)
    mdat = _atom(b"mdat", b"fake-video-bytes")
    p.write_bytes(moov + mdat)
    return p


@pytest.fixture
def garbage_mov(tmp_path: Path) -> Path:
    """Too short to even contain one atom header — must degrade, never raise."""
    p = tmp_path / "truncated.mov"
    p.write_bytes(b"\x00\x00\x00")
    return p


@pytest.fixture
def empty_kb() -> IntakeReport:
    from autopsy.domain.model import SourceInfo

    return IntakeReport(job_id="job-test", source=SourceInfo(key="local", filename="test.mov"))


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------


def test_quicktime_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "quicktime" in names
    spec = REGISTRY.get("quicktime")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".mov" in spec.handles_ext


def test_quicktime_container_verdict_from_ftyp_brand(
    svq3_mov: Path, empty_kb: IntakeReport
) -> None:
    findings = quicktime(str(svq3_mov), empty_kb)
    container = [f for f in findings if f.kind == "content-type"]
    assert len(container) == 1
    assert container[0].layer is Layer.GUEST
    assert container[0].confidence.value == "high"
    assert container[0].detail["container"] == "quicktime"
    assert container[0].detail["ftyp_brand"] == "qt  "


def test_quicktime_classic_no_ftyp_is_still_quicktime(
    classic_no_ftyp_mov: Path, empty_kb: IntakeReport
) -> None:
    """Classic QT with no ftyp at all -> moov-first heuristic still calls it quicktime."""
    findings = quicktime(str(classic_no_ftyp_mov), empty_kb)
    container = next(f for f in findings if f.kind == "content-type")
    assert container.detail["container"] == "quicktime"
    assert container.detail["ftyp_brand"] is None


def test_quicktime_needs_quicktime_verdict_for_svq3(svq3_mov: Path, empty_kb: IntakeReport) -> None:
    findings = quicktime(str(svq3_mov), empty_kb)
    runtime = [f for f in findings if f.detail.get("module_id") == "quicktime"]
    assert len(runtime) == 1
    assert runtime[0].layer is Layer.GUEST
    assert runtime[0].detail["verdict"] == "needs_quicktime"
    assert runtime[0].detail["codecs"] == ["SVQ3"]
    assert "QuickTime 7" in runtime[0].detail["handling"]


def test_quicktime_ffmpeg_suffices_verdict_for_cvid(cvid_mov: Path, empty_kb: IntakeReport) -> None:
    findings = quicktime(str(cvid_mov), empty_kb)
    runtime = [f for f in findings if f.detail.get("module_id") == "quicktime"]
    assert len(runtime) == 1
    assert runtime[0].detail["verdict"] == "ffmpeg_suffices"
    assert runtime[0].detail["codecs"] == ["cvid"]
    assert "ffmpeg" in runtime[0].detail["handling"]


def test_quicktime_garbage_yields_degraded_note_not_raise(
    garbage_mov: Path, empty_kb: IntakeReport
) -> None:
    findings = quicktime(str(garbage_mov), empty_kb)
    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert findings[0].confidence.value == "low"
    assert "could not parse" in findings[0].summary


def test_quicktime_via_registry_spec(svq3_mov: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    spec = REGISTRY.get("quicktime")
    findings = spec(str(svq3_mov), empty_kb)
    assert any(f.kind == "content-type" for f in findings)


def test_modern_codecs_do_not_raise_a_false_alarm(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """H.264/AAC are the most common codecs there are; calling them unrecognized costs attention.

    The table listed only the 1990s codecs the tool was written to worry about, so a work shipping a
    modern MP4 was reported as "unrecognized codec — human triage needed" at LOW confidence. Measured
    on a real file: verdict went from `unknown-codec` to `ffmpeg_suffices`.
    """
    from autopsy.static.tools.quicktime import _FFMPEG_CODECS, _QT_ONLY_CODECS

    for modern in ("avc1", "hvc1", "mp4v", "mp4a", "alac", "sowt"):
        assert modern in _FFMPEG_CODECS, modern
        assert modern not in _QT_ONLY_CODECS, modern

    # the legacy verdict must survive: these still need a period QuickTime, not ffmpeg
    for legacy in ("SVQ1", "SVQ3", "QDM2", "rpza"):
        assert legacy in _QT_ONLY_CODECS
        assert legacy not in _FFMPEG_CODECS
