"""Tests for intake context + HUMAN authority (DESIGN §9.1 / §3 authority precedence)."""

from __future__ import annotations

from autopsy.domain.context import context_findings, seed_context
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    IntakeReport,
    InvestigationReport,
    JobContext,
    Layer,
    SourceInfo,
    authority_rank,
)
from autopsy.domain.pipeline import _apply_entry_point


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def test_authority_precedence_deterministic_gt_human_gt_llm() -> None:
    """DETERMINISTIC > HUMAN > LLM_FALLBACK (DESIGN §3 / §9.1)."""
    assert authority_rank(Authority.DETERMINISTIC) > authority_rank(Authority.HUMAN)
    assert authority_rank(Authority.HUMAN) > authority_rank(Authority.LLM_FALLBACK)


def test_context_findings_tagged_by_layer() -> None:
    """Each populated context field -> a HUMAN-authority finding on the right layer."""
    ctx = JobContext(
        host_os="windows-xp",
        runtime="Director",
        year="1999",
        peripherals=["trackball"],
        network_notes="dead server 192.168.122.1",
        text="networked kiosk",
    )
    findings = context_findings(ctx)
    assert findings  # non-empty
    # the FIELD, not a detail key: the dict form was written and never read, which is how a
    # conservator's "no IP network" lost to a strings hit (see test_human_authority_reaches_narrator)
    assert all(f.authority is Authority.HUMAN for f in findings)
    layers = {f.kind: f.layer for f in findings}
    assert layers["intended-host"] is Layer.HOST
    assert layers["peripherals"] is Layer.HOST
    assert layers["intended-runtime"] is Layer.GUEST
    assert layers["network-note"] is Layer.NETWORK


def test_empty_context_seeds_nothing() -> None:
    kb = _kb()
    assert seed_context(kb, JobContext()) == 0
    assert kb.findings == []
    assert kb.phase_trace == []


def test_seed_context_fills_layer_priors() -> None:
    """seed_context carries the human host_os/runtime/peripherals into the layers as priors."""
    kb = _kb()
    n = seed_context(kb, JobContext(host_os="windows-xp", runtime="OpenGL", peripherals=["CRT"]))
    assert n == 3
    assert kb.layers.host.base_os == "windows-xp"
    assert "CRT" in kb.layers.host.peripherals
    assert "OpenGL" in kb.layers.guest.runtime
    assert any("intake-context" in t for t in kb.phase_trace)


def test_human_entry_point_not_overridden_by_llm() -> None:
    """A HUMAN entry point outranks an LLM proposal (DESIGN §9.1: HUMAN > LLM_FALLBACK)."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="HUMAN.exe", kind="x", authority=Authority.HUMAN, evidence="conservator"
    )
    plan = InvestigationReport(
        entry_point=EntryPoint(
            path="LLM.exe", kind="x", authority=Authority.LLM_FALLBACK, evidence="guess"
        )
    )
    _apply_entry_point(kb, plan)
    assert kb.entry_point.path == "HUMAN.exe"  # HUMAN won over the LLM


def test_deterministic_overrides_human_entry_point() -> None:
    """A DETERMINISTIC proposal DOES override a HUMAN one (a PE header beats a hint)."""
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="HUMAN.exe", kind="x", authority=Authority.HUMAN, evidence="conservator"
    )
    plan = InvestigationReport(
        entry_point=EntryPoint(
            path="HEADER.exe", kind="pe", authority=Authority.DETERMINISTIC, evidence="PE"
        )
    )
    _apply_entry_point(kb, plan)
    assert kb.entry_point.path == "HEADER.exe"  # deterministic wins
