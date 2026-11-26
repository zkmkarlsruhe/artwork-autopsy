"""Test the finding-dedup that collapses the per-round duplication (STRUCTURAL_LOOP.md).

The flat native-GL-exe loop emitted ~54 near-duplicate findings across reflect rounds. Findings now
attach to nodes / accrete by content key — re-folding the same fact is a no-op.
"""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.pipeline import _add_findings, _finding_index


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


def test_persistent_index_stays_correct_across_many_batches() -> None:
    """The dedup index is a PrivateAttr cached on the KB (not rebuilt per call — that was O(n²) and
    stalled a Java work on 21k findings). Folding many disjoint batches must still dedup exactly,
    and the cached index must equal a fresh rebuild after every batch."""
    kb = _kb()
    for batch in range(50):
        _add_findings(kb, [_f(f"fact {batch}-{i}", target=f"m{i}") for i in range(20)])
    assert len(kb.findings) == 50 * 20
    # The lazily-cached index must match a from-scratch rebuild — no drift, no missed keys.
    from autopsy.domain.model import finding_key

    assert _finding_index(kb) == {finding_key(f) for f in kb.findings}
    # Re-folding every fact is a pure no-op (the whole point of the index).
    added = _add_findings(kb, list(kb.findings))
    assert added == 0


def test_index_rebuilds_after_external_direct_append() -> None:
    """A few pipeline sites append to ``kb.findings`` directly (opaque-dependency, fidelity-risk — each
    runs once). The length-drift detector must rebuild the index so a later ``_add_findings`` still
    dedups against the externally-appended fact."""
    kb = _kb()
    _add_findings(kb, [_f("imports KERNEL32")])
    # Simulate a direct-append site bypassing _add_findings.
    kb.findings.append(_f("direct-appended fact"))
    # A later batch that re-emits the direct fact must dedup it (index rebuilt on drift).
    added = _add_findings(kb, [_f("direct-appended fact"), _f("brand new fact")])
    assert added == 1
    assert sum(f.summary == "direct-appended fact" for f in kb.findings) == 1


def _tika_meta(i: int) -> Finding:
    """A Tika-style bulk ``metadata`` finding: kind='metadata' but NO identity keys (the firehose)."""
    return Finding(
        kind="metadata",
        layer=Layer.GUEST,
        summary=f"tika metadata for member-{i}",
        detail={"embedded_path": f"m{i}", "content_type": "text/plain", "metadata": {"x": i}},
        evidence="e",
        source_tool="apache-tika (/rmeta/text side-car)",
        target_path=f"m{i}",
    )


def _identity_meta(coord: str, target: str) -> Finding:
    """A java_fingerprint identity ``metadata`` finding: same kind, but carries a Maven coordinate."""
    return Finding(
        kind="metadata",
        layer=Layer.GUEST,
        summary=f"jar coordinate {coord}",
        detail={"maven_coordinate": coord, "manifest": {"Bundle-SymbolicName": coord}},
        evidence="e",
        source_tool="java_fingerprint (python)",
        target_path=target,
    )


def test_priority_cap_identity_survives_metadata_firehose(monkeypatch) -> None:
    """The finding cap is PRIORITY-AWARE: a bulk metadata firehose that saturates the cap must NOT evict
    the identity findings the commodity classifier reads. Regression for the Java-work starvation
    (7671 Tika findings evicting java_fingerprint's Maven coordinates). See EXTENSION-POINTS-EVAL.md §1."""
    import autopsy.domain.pipeline as P

    monkeypatch.setattr(P, "_DEFAULT_MAX_FINDINGS", 5)  # tiny cap; identity ceiling = 5 * mult
    kb = _kb()
    # Saturate the cap with the Tika firehose (non-identity metadata).
    _add_findings(kb, [_tika_meta(i) for i in range(20)])
    # 5 real findings + the path-truncated record: a hit budget is itself a finding now, so
    # synthesis can put the cut path to the researcher instead of it living only in a log line.
    assert [f for f in kb.findings if f.kind != "path-truncated"] != []
    assert len(kb.findings) == 6
    assert sum(1 for f in kb.findings if f.kind == "path-truncated") == 1

    # AFTER the cap is full, the coordinate-bearing identity finding still folds in...
    added = _add_findings(kb, [_identity_meta("com.google.guava/guava", "lib/guava.jar")])
    assert added == 1
    assert any(f.detail.get("maven_coordinate") == "com.google.guava/guava" for f in kb.findings)

    # ...but a NON-identity metadata finding past the cap is still dropped.
    added2 = _add_findings(kb, [_tika_meta(999)])
    assert added2 == 0

    # And the identity channel is itself bounded (can't reintroduce the explosion).
    over = _add_findings(kb, [_identity_meta(f"g/a{i}", f"lib/a{i}.jar") for i in range(50)])
    assert len(kb.findings) <= 5 * P._IDENTITY_CEIL_MULT
    assert over < 50


def test_findings_capped_at_backstop(monkeypatch) -> None:
    """A vendored-dependency decompile tree can emit tens of thousands of findings
    (bundled-java-app: 21,674) — the backstop drops the overflow and flags it in the trace."""
    from autopsy.domain import pipeline

    monkeypatch.setattr(pipeline, "_DEFAULT_MAX_FINDINGS", 5)
    kb = _kb()
    added = _add_findings(kb, [_f(f"fact {i}", target=f"m{i}") for i in range(20)])
    assert added == 5
    assert len(kb.findings) == 6  # 5 kept + the path-truncated record (see above)
    assert sum(1 for f in kb.findings if f.kind == "path-truncated") == 1
    assert any("capped at 5" in t for t in kb.phase_trace)
    # The cap note is idempotent — a second overflow round does not re-append it, and the count
    # it would have carried lives in the path-truncated finding instead.
    _add_findings(kb, [_f("more", target="z")])
    assert sum("capped at 5" in t for t in kb.phase_trace) == 1
    assert sum(1 for f in kb.findings if f.kind == "path-truncated") == 1
