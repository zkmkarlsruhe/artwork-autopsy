"""Fixture-based test for the ``magika`` static tool (Google Magika content-type ID).

``magika`` is a declared dependency, so this test actually runs against a small fixture file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.magika import magika


@pytest.fixture
def python_file(tmp_path: Path) -> Path:
    """A small but unambiguous Python source file for Magika to identify."""
    f = tmp_path / "script.py"
    f.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n\n\n"
        "def main() -> int:\n"
        '    print("hello world")\n'
        "    return 0\n\n\n"
        'if __name__ == "__main__":\n'
        "    sys.exit(main())\n"
    )
    return f


def test_magika_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "magika" in names
    spec = REGISTRY.get("magika")
    assert 1 in spec.phases


def test_magika_emits_content_type_finding(python_file: Path, empty_kb: IntakeReport) -> None:
    findings = magika(str(python_file), empty_kb)

    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "content-type"
    assert f.layer is Layer.GUEST
    assert f.source_tool.startswith("magika")
    # detail carries the prediction + a real confidence score in 0..1
    assert "label" in f.detail and "mime_type" in f.detail
    score = f.detail["score"]
    assert isinstance(score, float) and 0.0 <= score <= 1.0
    # the model should recognize Python content (label or mime)
    assert (
        "python" in str(f.detail["label"]).lower() or "python" in str(f.detail["mime_type"]).lower()
    )


def test_magika_via_registry_spec(python_file: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    spec = REGISTRY.get("magika")
    findings = spec(str(python_file), empty_kb)
    assert all(f.layer is Layer.GUEST for f in findings)
