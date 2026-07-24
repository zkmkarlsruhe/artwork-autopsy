"""Fixture-based test for the ``validate`` (JHOVE side-car) static tool.

The JHOVE side-car will NOT be running in CI / local dev, so the live-service test SKIPS when the
configured ``settings.sidecars.jhove_url`` is unset/unreachable. The contract-level tests
(registration, graceful degradation) run unconditionally and need no network.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from autopsy.config import get_settings
from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.validate import _TIMEOUT_S, _first_repinfo, validate


def _jhove_reachable() -> bool:
    """True only if a JHOVE side-car URL is configured AND answers — else the live test skips."""
    base_url = get_settings().sidecars.jhove_url
    if not base_url:
        return False
    try:
        resp = httpx.get(base_url.rstrip("/"), timeout=2.0)
        return resp.status_code < 500
    except httpx.HTTPError:
        return False


def test_validate_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "validate" in names
    spec = REGISTRY.get("validate")
    assert 3 in spec.phases


def test_validate_via_registry_spec(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"hello")
    spec = REGISTRY.get("validate")
    result = spec(str(sample), empty_kb)
    assert isinstance(result, list)


def test_validate_degrades_when_no_url(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """JHOVE side-car URL defaults to None -> empty result, never a crash (degrade gracefully)."""
    monkeypatch.setattr("autopsy.static.tools.validate._jhove_base_url", lambda: None)
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"data")
    assert validate(str(sample), empty_kb) == []


def test_validate_degrades_when_unreachable(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """URL set but service down -> guarded HTTP call degrades to empty (no exception)."""
    monkeypatch.setattr(
        "autopsy.static.tools.validate._jhove_base_url",
        lambda: "http://127.0.0.1:9",
    )
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"data")
    assert validate(str(sample), empty_kb) == []


def test_validate_missing_file_degrades(
    empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable target degrades to empty rather than raising."""
    monkeypatch.setattr(
        "autopsy.static.tools.validate._jhove_base_url",
        lambda: "http://127.0.0.1:8080",
    )
    assert validate("/no/such/file.bin", empty_kb) == []


def test_validate_repinfo_envelope_parsing() -> None:
    """The JHOVE single-file JSON envelope (jhove.repInfo[0]) is unwrapped to the record."""
    envelope = {
        "jhove": {"repInfo": [{"format": "PDF", "version": "1.4", "status": "Well-Formed"}]}
    }
    rep = _first_repinfo(envelope)
    assert rep["format"] == "PDF"
    assert rep["status"] == "Well-Formed"
    # Flat fallback also works.
    flat = {"format": "TIFF", "status": "Valid"}
    assert _first_repinfo(flat)["format"] == "TIFF"


@pytest.mark.skipif(not _jhove_reachable(), reason="JHOVE side-car not running")
def test_validate_live(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """Integration: against a live JHOVE side-car, returns a validity Finding (layer=GUEST)."""
    sample = tmp_path / "probe.txt"
    sample.write_text("plain text well-formedness probe")
    findings = validate(str(sample), empty_kb)
    assert all(isinstance(f, Finding) for f in findings)
    assert findings, "live JHOVE should return one validity finding"
    assert findings[0].kind == "validity"
    assert findings[0].layer is Layer.GUEST
    assert findings[0].source_tool.startswith("jhove")


def test_validate_timeout_sane() -> None:
    """Short guarded timeout — the side-car is optional and often down (fail fast)."""
    assert 0 < _TIMEOUT_S <= 30
