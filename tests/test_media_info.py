"""Fixture-based test for the ``media_info`` static tool (skips if no mediainfo/ffprobe)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.media_info import media_info

_HAS_MEDIAINFO = shutil.which("mediainfo") is not None
_HAS_FFPROBE = shutil.which("ffprobe") is not None
_HAS_FFMPEG = shutil.which("ffmpeg") is not None
_HAS_ANY = _HAS_MEDIAINFO or _HAS_FFPROBE


def test_media_info_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401

    assert "media_info" in {spec.name for spec in REGISTRY.all()}
    spec = REGISTRY.get("media_info")
    assert 1 in spec.phases and 3 in spec.phases


def test_media_info_degrades_without_binary(empty_kb: IntakeReport, tmp_path: Path) -> None:
    if _HAS_ANY:
        pytest.skip("mediainfo/ffprobe present; degrade path not exercised")
    f = tmp_path / "clip.mov"
    f.write_bytes(b"\x00\x00\x00\x14ftypqt   fake")
    findings = media_info(str(f), empty_kb)
    assert len(findings) == 1
    assert findings[0].kind == "tool-missing"
    assert findings[0].layer is Layer.GUEST


@pytest.mark.skipif(not _HAS_ANY, reason="neither mediainfo nor ffprobe installed")
@pytest.mark.skipif(not _HAS_FFMPEG, reason="ffmpeg needed to synthesize a media fixture")
def test_media_info_flags_codec_dependency(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A real tiny media file yields per-track media findings + a codec dependency finding."""
    f = tmp_path / "tiny.wav"
    subprocess.run(
        ["ffmpeg", "-f", "lavfi", "-i", "sine=frequency=440:duration=1", "-ac", "1", "-y", str(f)],
        capture_output=True,
        check=True,
    )
    findings = media_info(str(f), empty_kb)
    assert any(x.kind == "media" for x in findings)
    deps = [x for x in findings if x.kind == "dependency"]
    assert deps, "expected a guest-layer codec dependency finding"
    assert deps[0].layer is Layer.GUEST
    assert "needs" in deps[0].detail
    assert isinstance(Path(f).stat().st_size, int)  # fixture really exists
