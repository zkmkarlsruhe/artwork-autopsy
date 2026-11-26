"""orient_bundle — the Reasoner ORIENTATION judge (entry point + work-vs-commodity from the portrait).
Unit-level: the StubReasoner fallback + the parse layer (_OrientVerdictOut -> BundleVerdict). The live
LLM judgment is exercised in the P5 bench e2e, not here."""

from __future__ import annotations

import pytest

from autopsy.ai.pydanticai import StubReasoner, _EntryOut, _OrientVerdictOut
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.scoping import BundlePortrait, BundleVerdict


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="unity-work.zip"))


@pytest.mark.asyncio
async def test_stub_returns_ask_verdict_no_llm() -> None:
    # Headless / --no-llm must never block: a low-confidence 'ask' verdict -> deterministic fallback.
    v = await StubReasoner().orient_bundle(BundlePortrait(root="x", total_files=0, tree=[]), _kb())
    assert isinstance(v, BundleVerdict)
    assert v.need_researcher is True and v.confidence == "low"
    assert v.entry_points == [] and v.work_members == []


def test_parse_maps_full_verdict() -> None:
    out = _OrientVerdictOut(
        entry_points=[
            _EntryOut(path="Build/Game.exe", role="primary", reason="launcher + _Data"),
            _EntryOut(path="", role="helper", reason="dropped: empty path"),
        ],
        work_members=["Build/Game.exe", "Build/Game_Data/Managed/Assembly-CSharp.dll", ""],
        commodity_members=["Build/UnityPlayer.dll"],
        commodity_summary="Unity runtime, 228 files",
        confidence="High",
        need_researcher=True,
        question_for_researcher="Is Cinemachine an Asset-Store package?",
        reasoning="standard Unity build",
    )
    v = out.to_domain()
    assert [(e.path, e.role) for e in v.entry_points] == [
        ("Build/Game.exe", "primary")
    ]  # empty dropped
    assert v.work_members == [
        "Build/Game.exe",
        "Build/Game_Data/Managed/Assembly-CSharp.dll",
    ]  # "" dropped
    assert v.commodity_members == ["Build/UnityPlayer.dll"]
    assert v.confidence == "high"  # normalised lowercase
    assert v.need_researcher is True
    assert v.question == "Is Cinemachine an Asset-Store package?"


def test_parse_defaults_are_safe() -> None:
    v = _OrientVerdictOut().to_domain()  # a model that returned almost nothing
    assert v.entry_points == [] and v.confidence == "low" and v.need_researcher is False
