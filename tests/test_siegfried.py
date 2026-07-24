"""Fixture-based test for the ``siegfried`` static tool (PRONOM format identification).

Skips gracefully when the ``sf`` binary is absent (DESIGN §3.3 graceful degradation): the tool
itself returns ``[]`` in that case, and the behavioral tests ``pytest.skip`` rather than fail.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.siegfried import siegfried

_HAVE_SF = shutil.which("sf") is not None
_needs_sf = pytest.mark.skipif(not _HAVE_SF, reason="siegfried `sf` binary not installed")


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    """A tiny PDF — Siegfried matches its ``%PDF-`` byte signature to a PRONOM PUID."""
    f = tmp_path / "doc.pdf"
    f.write_bytes(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n")
    return f


def test_siegfried_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "siegfried" in names
    spec = REGISTRY.get("siegfried")
    assert 1 in spec.phases


def test_siegfried_degraded_empty_without_binary(sample_file: Path, empty_kb: IntakeReport) -> None:
    """Absent ``sf``, the tool degrades to an empty list — never raises (DESIGN §3.3)."""
    if _HAVE_SF:
        pytest.skip("sf present — degraded-path test only meaningful when absent")
    assert siegfried(str(sample_file), empty_kb) == []


@_needs_sf
def test_siegfried_emits_format_finding(sample_file: Path, empty_kb: IntakeReport) -> None:
    findings = siegfried(str(sample_file), empty_kb)

    fmts = [f for f in findings if f.kind == "format"]
    assert fmts, "expected at least one format finding for a PDF"
    fmt = fmts[0]
    assert fmt.layer is Layer.GUEST
    assert fmt.detail["puid"]  # a real PRONOM PUID
    assert fmt.source_tool.startswith("siegfried")
    assert "siegfried" in fmt.evidence


@_needs_sf
def test_siegfried_via_registry_spec(sample_file: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    spec = REGISTRY.get("siegfried")
    findings = spec(str(sample_file), empty_kb)
    assert all(f.layer is Layer.GUEST for f in findings if f.kind == "format")
