"""Test the finding-dedup that collapses the per-round duplication (STRUCTURAL_LOOP.md).

The flat native-GL-exe loop emitted ~54 near-duplicate findings across reflect rounds. Findings now
attach to nodes / accrete by content key — re-folding the same fact is a no-op.
"""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.pipeline import _add_findings


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _f(summary: str, target: str = "x.exe") -> Finding:
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=summary,
        evidence="e",
        source_tool="t",
        target_path=target,
    )


def test_identical_findings_are_deduped_across_rounds() -> None:
    kb = _kb()
    added1 = _add_findings(kb, [_f("imports KERNEL32"), _f("imports USER32")])
    assert added1 == 2
    assert len(kb.findings) == 2

    # A second "round" re-emits the same facts — they must NOT re-accrete.
    added2 = _add_findings(kb, [_f("imports KERNEL32"), _f("imports USER32")])
    assert added2 == 0
    assert len(kb.findings) == 2


def test_distinct_facts_still_accrete() -> None:
    kb = _kb()
    _add_findings(kb, [_f("imports KERNEL32")])
    added = _add_findings(kb, [_f("imports GDI32"), _f("imports KERNEL32", target="other.exe")])
    assert added == 2  # different summary OR different target = a new fact
    assert len(kb.findings) == 3


def test_findings_capped_at_backstop(monkeypatch) -> None:
    """A vendored-dependency decompile tree can emit tens of thousands of findings
    (bundled-java-app: 21,674) — the backstop drops the overflow and flags it in the trace."""
    from autopsy.domain import pipeline

    monkeypatch.setattr(pipeline, "_DEFAULT_MAX_FINDINGS", 5)
    kb = _kb()
    added = _add_findings(kb, [_f(f"fact {i}", target=f"m{i}") for i in range(20)])
    assert added == 5
    assert len(kb.findings) == 5
    assert any(t.startswith("findings: capped at 5") for t in kb.phase_trace)
    # The cap note is idempotent — a second overflow round does not re-append it.
    _add_findings(kb, [_f("more", target="z")])
    assert sum(t.startswith("findings: capped at 5") for t in kb.phase_trace) == 1
