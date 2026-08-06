"""Artifact writes must survive member names with undecodable bytes (surrogates).

A Mac work's MacRoman/Shift-JIS filenames reach path strings via the OS ``surrogateescape``
handler and flow into findings — the classic-Mac .sit case. The record write turns them into
visible ``\\udcXX`` escapes instead of crashing (PydanticSerializationError/UnicodeEncodeError).
"""

from __future__ import annotations

import json
from pathlib import Path

from autopsy.domain.kb import build_kb
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import utf8_safe, write_artifacts

_SURROGATE_NAME = "\udc83\udc58サンプル.dir"  # surrogate-escaped undecodable bytes + Japanese


def test_utf8_safe_makes_surrogates_encodable() -> None:
    safe = utf8_safe(_SURROGATE_NAME)
    safe.encode("utf-8")  # must not raise
    assert "\\udc83" in safe  # the original byte stays visible, not silently dropped


def test_write_artifacts_survives_surrogate_member_names(tmp_path: Path) -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="mac-work[mac].sit"))
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary=f"{_SURROGATE_NAME}: Director RIFX container",
            detail={"from": _SURROGATE_NAME, "via": "rifx-chunkmap"},
            evidence="RIFX chunk map",
            source_tool="director-deep-read (rifx-chunkmap)",
            confidence=Confidence.HIGH,
            target_path=f"/ws/{_SURROGATE_NAME}",
        )
    )
    bundle = build_kb(kb)
    written = write_artifacts(tmp_path, bundle, build_runbook(kb), build_suggestions(kb))
    assert "manifest.json" in written
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    dumped = json.dumps(manifest)
    assert "udc83" in dumped  # escape survived the round-trip into the record
