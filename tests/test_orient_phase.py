"""_orient_phase — the orientation pipeline phase (gate, judge call, non-destructive entry apply)."""

from __future__ import annotations

import pytest

from autopsy.domain.enums import Authority
from autopsy.domain.model import Confidence, EntryPoint, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.orient import _orient_phase
from autopsy.domain.scoping import BundleVerdict, EntryCandidate


class _FakeReasoner:
    """A Reasoner double that returns a canned orient verdict + records whether it was called."""

    def __init__(self, verdict: BundleVerdict) -> None:
        self.verdict = verdict
        self.called = False

    async def orient_bundle(self, portrait, kb) -> BundleVerdict:
        self.called = True
        return self.verdict


def _toolchain(name: str) -> Finding:
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: PE",
        evidence="t",
        source_tool="lief",
        confidence=Confidence.HIGH,
        target_path=name,
        detail={"from": name, "format": "pe", "subsystem": 2},
    )


def _kb(findings: list[Finding]) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.extend(findings)
    return kb


_TWO_EXE = ["Build/Game.exe", "Build/Helper.exe"]


@pytest.mark.asyncio
async def test_gate_skips_llm_for_single_executable() -> None:
    kb = _kb([_toolchain("only.exe")])
    r = _FakeReasoner(BundleVerdict())
    v = await _orient_phase(kb, None, ["Build/only.exe"], reasoner=r)
    assert r.called is False  # single exe -> deterministic, no judge
    assert isinstance(v, BundleVerdict)
    assert any("single/clear entry" in t for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_judges_and_fills_entry_when_unresolved() -> None:
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="launcher")],
        work_members=["Build/Game.exe"],
        confidence="high",
    )
    r = _FakeReasoner(verdict)
    v = await _orient_phase(kb, None, _TWO_EXE, reasoner=r)
    assert r.called is True and v is verdict
    assert kb.entry_point is not None
    assert kb.entry_point.path == "Build/Game.exe"
    assert kb.entry_point.authority == Authority.LLM_FALLBACK  # agent authority


@pytest.mark.asyncio
async def test_deterministic_entry_is_never_overridden() -> None:
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    kb.entry_point = EntryPoint(
        path="Build/Real.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="x")]
    )
    await _orient_phase(kb, None, _TWO_EXE, reasoner=_FakeReasoner(verdict))
    assert kb.entry_point.path == "Build/Real.exe"  # deterministic wins
    assert kb.entry_point.authority == Authority.DETERMINISTIC


# ---------------------------------------------------------------------------
# orient_keep_members — the anchor-aware collapse keep-set (P3)
# ---------------------------------------------------------------------------

from autopsy.domain.phases.orient import orient_keep_members  # noqa: E402

_ROAMING = [
    "Build/Game.exe",
    "Build/UnityPlayer.dll",
    "Build/Game_Data/Managed/Assembly-CSharp.dll",
    "Build/Game_Data/Managed/UnityEngine.CoreModule.dll",
    "Build/Game_Data/resources.assets",
]


def test_keep_set_holds_entry_and_work_through_collapse() -> None:
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="x")],
        work_members=["Build/Game_Data/Managed/Assembly-CSharp.dll"],  # exact
    )
    ep = EntryPoint(
        path="Build/Game.exe", kind="orient", authority=Authority.LLM_FALLBACK, evidence="e"
    )
    keep = orient_keep_members(_ROAMING, ep, verdict)
    assert "Build/Game.exe" in keep  # the launcher survives
    assert "Build/Game_Data/Managed/Assembly-CSharp.dll" in keep  # authored code survives
    assert "Build/UnityPlayer.dll" not in keep  # commodity engine collapses
    assert (
        "Build/Game_Data/Managed/UnityEngine.CoreModule.dll" not in keep
    )  # stock engine collapses


def test_keep_set_commodity_wins_over_a_broad_work_prefix() -> None:
    # A directory-PREFIX work member must NOT re-keep members the judge itself named commodity —
    # else the collapse/scale guarantee is voided (bug: stock UnityEngine.* under Game_Data/ kept).
    verdict = BundleVerdict(
        work_members=["Build/Game_Data/"],  # broad prefix
        commodity_members=["Build/Game_Data/Managed/UnityEngine.CoreModule.dll"],
    )
    keep = orient_keep_members(_ROAMING, None, verdict)
    assert "Build/Game_Data/Managed/Assembly-CSharp.dll" in keep  # authored kept
    assert (
        "Build/Game_Data/Managed/UnityEngine.CoreModule.dll" not in keep
    )  # judged commodity dropped


def test_keep_set_caps_a_runaway_prefix_to_executables() -> None:
    # A broad prefix that pulls in thousands of asset files past the cap keeps only the executables
    # + the exact entry (the dispatch/code-semantics anchors); the bulk assets re-collapse.
    from autopsy.domain.phases.orient import _KEEP_CAP

    assets = [f"Build/Game_Data/asset{i}.bytes" for i in range(_KEEP_CAP + 50)]
    members = ["Build/Game.exe", "Build/Game_Data/Managed/Assembly-CSharp.dll", *assets]
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="x")],
        work_members=["Build/Game_Data/"],  # pulls in all the assets
    )
    keep = orient_keep_members(members, None, verdict)
    assert "Build/Game.exe" in keep  # exact entry kept
    assert "Build/Game_Data/Managed/Assembly-CSharp.dll" in keep  # authored .dll kept
    assert not any(a in keep for a in assets)  # the asset bulk re-collapsed
    assert len(keep) <= _KEEP_CAP


def test_keep_set_empty_when_no_verdict() -> None:
    assert orient_keep_members(_ROAMING, None, BundleVerdict()) == set()


@pytest.mark.asyncio
async def test_need_researcher_surfaces_a_note() -> None:
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="x")],
        need_researcher=True,
        question="Is Cinemachine an Asset-Store package integral to the work?",
    )
    await _orient_phase(kb, None, _TWO_EXE, reasoner=_FakeReasoner(verdict))
    q = [n for n in kb.notes if n.kind == "orient-question"]
    assert len(q) == 1 and "Cinemachine" in q[0].note


@pytest.mark.asyncio
async def test_hallucinated_entry_path_not_a_member_is_rejected() -> None:
    # The judge returns a path that is NOT a real member (drift/hallucination) -> never set it as
    # the entry (would ship a bogus revival target AND drop the real launcher from the keep-set).
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    verdict = BundleVerdict(
        entry_points=[EntryCandidate(path="Game/Launcher.exe", role="primary", reason="x")]
    )
    await _orient_phase(kb, None, _TWO_EXE, reasoner=_FakeReasoner(verdict))  # members = _TWO_EXE
    assert kb.entry_point is None  # "Game/Launcher.exe" is not in _TWO_EXE -> rejected


@pytest.mark.asyncio
async def test_none_verdict_degrades_safely() -> None:
    # A Reasoner double that inherits the Protocol stub returns None on a >1-exe bundle -> no crash.
    class _NoneReasoner:
        async def orient_bundle(self, portrait, kb):
            return None

    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    v = await _orient_phase(kb, None, _TWO_EXE, reasoner=_NoneReasoner())
    assert isinstance(v, BundleVerdict) and kb.entry_point is None
