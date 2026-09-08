"""Tests for the verified pipeline rules (DESIGN §3): entry-point authority + the done gate."""

from __future__ import annotations

from autopsy.domain.model import (
    Authority,
    Dependency,
    EntryPoint,
    IntakeReport,
    InvestigationReport,
    SourceInfo,
)
from autopsy.domain.pipeline import _apply_entry_point, deterministic_done_gate, kb_unchanged


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def test_deterministic_entry_point_not_overridden_by_llm() -> None:
    """A deterministic entry point HARD-OVERRIDES any LLM proposal (DESIGN §3, Part B #2)."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="PLAY.exe", kind="projector", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    plan = InvestigationReport(
        entry_point=EntryPoint(
            path="WRONG.exe", kind="x", authority=Authority.LLM_FALLBACK, evidence="guess"
        ),
    )
    _apply_entry_point(kb, plan)
    assert kb.entry_point.path == "PLAY.exe"  # LLM did NOT win


def test_llm_fallback_fills_when_no_deterministic() -> None:
    kb = _kb()
    plan = InvestigationReport(
        entry_point=EntryPoint(
            path="GUESS.exe", kind="x", authority=Authority.LLM_FALLBACK, evidence="g"
        ),
    )
    _apply_entry_point(kb, plan)
    assert kb.entry_point is not None and kb.entry_point.path == "GUESS.exe"
    assert kb.layers.guest.entry_point == "GUESS.exe"


def test_done_gate_requires_deterministic_entry_and_closed_deps() -> None:
    kb = _kb()
    assert deterministic_done_gate(kb) is False  # nothing resolved

    kb.entry_point = EntryPoint(
        path="PLAY.exe", kind="p", authority=Authority.LLM_FALLBACK, evidence="g"
    )
    assert deterministic_done_gate(kb) is False  # LLM entry point does not satisfy the gate

    kb.entry_point = EntryPoint(
        path="PLAY.exe", kind="p", authority=Authority.DETERMINISTIC, evidence="hdr"
    )
    kb.layers.guest.dependency_graph = [Dependency(from_="PLAY.exe", needs=["QT"], status="open")]
    assert deterministic_done_gate(kb) is False  # open dep

    kb.layers.guest.dependency_graph[0] = Dependency(
        from_="PLAY.exe", needs=["QT"], status="closed"
    )
    assert deterministic_done_gate(kb) is True


def test_kb_unchanged_breaker() -> None:
    kb = _kb()
    fp = kb.fingerprint()
    assert kb_unchanged(fp, kb.fingerprint()) is True
    kb.findings  # no-op
    kb.verdict = "changed"
    assert kb_unchanged(fp, kb.fingerprint()) is False


def test_done_gate_refuses_when_the_entry_point_is_inside_an_opaque_subtree() -> None:
    """Two readings of one bundle cannot both hold: the tree holding the entry point is the artwork,
    or it is a bundled dependency to provision. While that stands unresolved the run is PARTIAL.

    Observed 2026-09-06: scoping collapsed a bundle's whole `lc475` tree — 274 files, the Mac half of
    a two-machine installation — as "likely a bundled demo/sample", logged the contradiction itself,
    and this gate returned PASS anyway.
    """
    from autopsy.domain.model import OpaqueSubtreeRecord

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="lc475/main/PLAY.exe", kind="p", authority=Authority.DETERMINISTIC, evidence="hdr"
    )
    kb.layers.guest.dependency_graph = [
        Dependency(from_="lc475/main/PLAY.exe", needs=["QT"], status="closed")
    ]
    assert deterministic_done_gate(kb) is True

    kb.opaque_subtrees.append(
        OpaqueSubtreeRecord(root="lc475", kind="runtime", label="bundled demo", opaque=True)
    )
    assert deterministic_done_gate(kb) is False, "the entry point sits in the collapsed tree"

    # a subtree collapsed ELSEWHERE is normal and must not block the gate
    kb.opaque_subtrees[0] = OpaqueSubtreeRecord(
        root="vendor", kind="vendored-libs", label="libs", opaque=True
    )
    assert deterministic_done_gate(kb) is True
