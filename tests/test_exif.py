"""Fixture-based test for the ``exif`` static tool (skips if exiftool is absent)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.exif import exif

_HAS_EXIFTOOL = shutil.which("exiftool") is not None


def test_exif_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    assert "exif" in {spec.name for spec in REGISTRY.all()}
    spec = REGISTRY.get("exif")
    assert 1 in spec.phases and 3 in spec.phases


def test_exif_degrades_without_binary(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """When exiftool is missing the tool must DEGRADE, not raise (system-binary guard)."""
    if _HAS_EXIFTOOL:
        pytest.skip("exiftool present; degrade path not exercised")
    f = tmp_path / "x.jpg"
    f.write_bytes(b"\xff\xd8\xff\xe0 fake jpeg")
    findings = exif(str(f), empty_kb)
    assert len(findings) == 1
    assert findings[0].kind == "tool-missing"
    assert findings[0].layer is Layer.GUEST


@pytest.mark.skipif(not _HAS_EXIFTOOL, reason="exiftool binary not installed")
def test_exif_extracts_metadata(empty_kb: IntakeReport, tmp_path: Path) -> None:
    # Minimal valid PNG that exiftool can read.
    png = bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
        "890000000a49444154789c6360000000020001e221bc330000000049454e44ae426082"
    )
    f = tmp_path / "pix.png"
    f.write_bytes(png)
    findings = exif(str(f), empty_kb)
    meta = [x for x in findings if x.kind == "metadata"]
    assert len(meta) == 1
    assert meta[0].layer is Layer.GUEST
    assert "tags" in meta[0].detail
