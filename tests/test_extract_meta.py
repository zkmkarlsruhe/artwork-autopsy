"""Fixture-based test for the ``extract_meta`` (Apache Tika side-car) static tool.

The Tika side-car will NOT be running in CI / local dev, so the live-service test SKIPS when the
configured ``settings.sidecars.tika_url`` is unreachable. The contract-level tests (registration,
graceful degradation) run unconditionally and need no network.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from autopsy.config import get_settings
from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.extract_meta import _RMETA_PATH, _TIMEOUT_S, extract_meta


def _tika_reachable() -> bool:
    """True only if the configured Tika side-car answers — otherwise the live test is skipped."""
    base_url = get_settings().sidecars.tika_url
    if not base_url:
        return False
    try:
        resp = httpx.get(base_url.rstrip("/") + "/version", timeout=2.0)
        return resp.status_code < 500
    except httpx.HTTPError:
        return False


def test_extract_meta_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "extract_meta" in names
    spec = REGISTRY.get("extract_meta")
    assert 1 in spec.phases and 3 in spec.phases


def test_extract_meta_via_registry_spec(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"hello")
    spec = REGISTRY.get("extract_meta")
    result = spec(str(sample), empty_kb)
    assert isinstance(result, list)


def test_extract_meta_degrades_when_no_url(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No configured side-car URL -> empty result, never a crash (charter degrade-gracefully)."""
    monkeypatch.setattr("autopsy.static.tools.extract_meta._tika_base_url", lambda: None)
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"data")
    assert extract_meta(str(sample), empty_kb) == []


def test_extract_meta_degrades_when_unreachable(
    empty_kb: IntakeReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Side-car URL set but service down -> guarded HTTP call degrades to empty (no exception)."""
    # Point at a closed port; the short-timeout guarded PUT must swallow the connection error.
    monkeypatch.setattr(
        "autopsy.static.tools.extract_meta._tika_base_url",
        lambda: "http://127.0.0.1:9",
    )
    sample = tmp_path / "doc.bin"
    sample.write_bytes(b"data")
    assert extract_meta(str(sample), empty_kb) == []


def test_extract_meta_missing_file_degrades(
    empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable target degrades to empty rather than raising (parse-only, robust)."""
    monkeypatch.setattr(
        "autopsy.static.tools.extract_meta._tika_base_url",
        lambda: "http://127.0.0.1:9998",
    )
    assert extract_meta("/no/such/file.bin", empty_kb) == []


@pytest.mark.skipif(not _tika_reachable(), reason="Tika side-car not running")
def test_extract_meta_live(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """Integration: against a live Tika side-car, returns metadata Findings (layer=GUEST)."""
    sample = tmp_path / "note.txt"
    sample.write_text("born-digital artwork metadata probe")
    findings = extract_meta(str(sample), empty_kb)
    assert all(isinstance(f, Finding) for f in findings)
    assert findings, "live Tika should report at least the root document"
    meta = [f for f in findings if f.kind == "metadata"]
    assert meta
    assert all(f.layer is Layer.GUEST for f in meta)
    assert all(f.source_tool.startswith("apache-tika") for f in meta)


def test_extract_meta_constants_sane() -> None:
    """Endpoint + timeout constants match the side-car contract (Tika /rmeta/text, short timeout)."""
    assert _RMETA_PATH == "/rmeta/text"
    assert 0 < _TIMEOUT_S <= 30


def test_trim_block_caps_giant_values_but_keeps_metadata() -> None:
    """`/rmeta/text` returns the member's full extracted text under `X-TIKA:content` (hundreds of KB);
    `_trim_block` caps every value so the KB stays lean, while short metadata passes through."""
    from autopsy.static.tools.extract_meta import _MAX_META_VALUE_CHARS, _trim_block

    block = {
        "Content-Type": "text/plain",
        "X-TIKA:content": "A" * 500_000,  # the extracted-text bomb
        "meta:count": 7,  # non-string passes through untouched
    }
    trimmed = _trim_block(block)
    assert trimmed["Content-Type"] == "text/plain"
    assert trimmed["meta:count"] == 7
    assert len(trimmed["X-TIKA:content"]) <= _MAX_META_VALUE_CHARS + len("…(trimmed)")
    assert trimmed["X-TIKA:content"].endswith("…(trimmed)")
