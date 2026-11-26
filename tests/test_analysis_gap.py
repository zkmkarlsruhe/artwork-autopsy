"""Tests for the analysis-gap flag: a code-identified member no reader parses must surface as an
honest UNKNOWN (finding + forced open question), never fall silent (a real lost-behaviour case)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from autopsy.ai.understand import template_understand_doc
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.codesem import _code_semantics_phase


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _content_type(member: str, label: str, group: str = "code", language: str = "") -> Finding:
    detail: dict[str, object] = {"label": label, "group": group}
    if language:
        detail["language"] = language
    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=f"{member}: {label}",
        detail=detail,
        evidence="magika",
        source_tool="magika 1.0",
        confidence=Confidence.MEDIUM,
        target_path=f"/ws/{member}",
    )


def _run(kb: IntakeReport, members: list[str]) -> None:
    asyncio.run(_code_semantics_phase(kb, Path("/ws"), members, deep_reader=None))


def test_code_identified_unparsed_member_is_flagged():
    kb = _kb()
    kb.findings.append(_content_type("uti/werk.xyz", "c"))
    _run(kb, ["uti/werk.xyz"])

    gaps = [f for f in kb.findings if f.kind == "analysis-gap"]
    assert len(gaps) == 1
    g = gaps[0]
    assert "UNKNOWN" in g.summary and "werk.xyz" in g.summary
    assert g.detail["content_label"] == "c"
    assert g.detail["needs_llm_opinion"] is True
    assert any("analysis-gap" in p for p in kb.phase_trace)
    # forced into the deterministic understand template's open questions
    doc = template_understand_doc(kb)
    assert any("werk.xyz" in q and "UNKNOWN" in q for q in doc.open_questions)


def test_codesem_covered_extension_is_not_a_gap():
    kb = _kb()
    kb.findings.append(_content_type("main.js", "javascript"))
    _run(kb, ["main.js"])
    assert not [f for f in kb.findings if f.kind == "analysis-gap"]


def test_language_aware_tool_claim_clears_the_gap():
    kb = _kb()
    kb.findings.append(_content_type("uti/werk.fon", "c"))
    kb.findings.append(_content_type("uti/werk.fon", "anyflo", language="anyflo"))
    _run(kb, ["uti/werk.fon"])
    assert not [f for f in kb.findings if f.kind == "analysis-gap"]


def test_non_code_group_is_not_a_gap():
    kb = _kb()
    kb.findings.append(_content_type("readme.txt", "txt", group="text"))
    _run(kb, ["readme.txt"])
    assert not [f for f in kb.findings if f.kind == "analysis-gap"]
