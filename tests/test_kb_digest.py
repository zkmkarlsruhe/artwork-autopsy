"""The KB digest injected into model prompts is BOUNDED (the fix for the classify 429/400: a large
bundle's KB is tens of MB and blew the model TPM/context limit on the fast tier)."""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.reason.pydanticai import (
    _CLASSIFY_DIGEST_CHARS,
    _MAX_DIGEST_CHARS,
    _bounded_digest,
)


def _bloated_kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    for i in range(200):  # simulate a KB stuffed with big metadata findings
        kb.findings.append(
            Finding(
                kind="metadata",
                layer=Layer.GUEST,
                summary=f"m{i}",
                detail={"blob": "X" * 5_000},
                evidence="tika",
                source_tool="tika",
            )
        )
    return kb


def test_bounded_digest_caps_and_marks() -> None:
    kb = _bloated_kb()
    full = _bounded_digest(kb, 10_000_000)  # effectively uncapped → the real size
    assert len(full) > _MAX_DIGEST_CHARS  # the raw KB really is huge

    investigate = _bounded_digest(kb)  # default = investigate ceiling
    assert len(investigate) <= _MAX_DIGEST_CHARS + 80
    assert "digest truncated" in investigate

    fast = _bounded_digest(kb, _CLASSIFY_DIGEST_CHARS)  # tighter fast-tier cap
    assert len(fast) <= _CLASSIFY_DIGEST_CHARS + 80
    assert _CLASSIFY_DIGEST_CHARS < _MAX_DIGEST_CHARS


def test_small_kb_digest_is_not_truncated() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert "digest truncated" not in _bounded_digest(kb)
