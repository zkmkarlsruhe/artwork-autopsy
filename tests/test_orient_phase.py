"""_orient_phase — the orientation pipeline phase (gate, judge call, non-destructive entry apply)."""

from __future__ import annotations

import pytest

from autopsy.domain.enums import Authority
from autopsy.domain.model import Confidence, EntryPoint, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.orient import _orient_phase
from autopsy.domain.scoping import BundleVerdict, EntryCandidate


class _FakeReasoner:
    """A Reasoner double that returns a canned orient verdict + records how it was called.

    ``second`` is the verdict returned once the researcher has answered (the judge's second pass);
    ``guidances`` records what was handed to each call, so a test can prove the answer actually
    reached the judge rather than being applied behind its back."""

    def __init__(self, verdict: BundleVerdict, second: BundleVerdict | None = None) -> None:
        self.verdict = verdict
        self.second = second
        self.called = False
        self.guidances: list[str] = []

    async def orient_bundle(self, portrait, kb, guidance: str = "") -> BundleVerdict:
        self.called = True
        self.guidances.append(guidance)
        if guidance and self.second is not None:
            return self.second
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

_UNITY_BUILD = [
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
    keep = orient_keep_members(_UNITY_BUILD, ep, verdict)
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
    keep = orient_keep_members(_UNITY_BUILD, None, verdict)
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
    assert orient_keep_members(_UNITY_BUILD, None, BundleVerdict()) == set()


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
    # "Game/Launcher.exe" is not in _TWO_EXE -> rejected; a deterministic candidate stands in
    assert kb.entry_point is not None and kb.entry_point.path in _TWO_EXE
    assert kb.entry_point.confidence is Confidence.LOW


@pytest.mark.asyncio
async def test_a_judged_directory_resolves_to_the_file_inside_it() -> None:
    """An entry point is a file. A judge that names a bundle's ``Contents/MacOS/`` folder or an
    extension's folder (regression: both, after a neutral researcher answer) gets the executable
    resp. the launch manifest inside it; the analysis never ends with no entry."""
    members = [
        "w/App.app/Contents/MacOS/app-bin",
        "w/App.app/Contents/Info.plist",
        "w/ext/manifest.json",
        "w/ext/js/bg.js",
        "w/other.exe",
    ]
    kb = _kb([_toolchain("app-bin"), _toolchain("other.exe")])
    ext_first = BundleVerdict(
        entry_points=[
            EntryCandidate(path="w/ext/", role="installed-together", reason="extension"),
            EntryCandidate(
                path="w/App.app/Contents/MacOS/", role="installed-together", reason="app"
            ),
        ]
    )
    await _orient_phase(kb, None, members, reasoner=_FakeReasoner(ext_first))
    assert kb.entry_point is not None and kb.entry_point.path == "w/ext/manifest.json"
    assert "directory w/ext/" in kb.entry_point.evidence

    kb = _kb([_toolchain("app-bin"), _toolchain("other.exe")])
    nothing_inside = BundleVerdict(
        entry_points=[EntryCandidate(path="w/empty/", role="primary", reason="?")]
    )
    await _orient_phase(kb, None, members, reasoner=_FakeReasoner(nothing_inside))
    assert kb.entry_point is not None and kb.entry_point.path in members


@pytest.mark.asyncio
async def test_none_verdict_degrades_safely() -> None:
    # A Reasoner double that inherits the Protocol stub returns None on a >1-exe bundle -> no crash.
    class _NoneReasoner:
        async def orient_bundle(self, portrait, kb):
            return None

    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    v = await _orient_phase(kb, None, _TWO_EXE, reasoner=_NoneReasoner())
    assert isinstance(v, BundleVerdict) and kb.entry_point is None


# --- the researcher gate ------------------------------------------------------

_ASK_VERDICT = BundleVerdict(
    entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="launcher")],
    confidence="low",
    need_researcher=True,
    question="Is 'Apparatus' a shared engine or this work's own runtime?",
)


@pytest.mark.asyncio
async def test_an_unanswerable_bundle_asks_the_researcher_and_re_judges() -> None:
    """The preservation field's standard answer to an ambiguous delivery is a HUMAN curator
    declaring the work. When the judge says the bytes are not enough, the phase asks — and feeds
    the answer back THROUGH the judge, so the human contributes knowledge rather than a patch."""
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    settled = BundleVerdict(
        entry_points=[EntryCandidate(path="Build/Game.exe", role="primary", reason="curator")],
        confidence="high",
    )
    r = _FakeReasoner(_ASK_VERDICT, second=settled)
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return "Apparatus is their own engine, written for this piece."

    verdict = await _orient_phase(kb, None, _TWO_EXE, reasoner=r, ask=ask)

    assert asked == [_ASK_VERDICT.question]
    assert r.guidances == ["", "Apparatus is their own engine, written for this piece."]
    assert verdict.confidence == "high" and verdict.need_researcher is False
    # the answer is recorded as evidence, and the now-settled question is NOT left open in the report
    assert [n.kind for n in kb.notes] == ["orient-answer"]


@pytest.mark.asyncio
async def test_a_headless_run_records_the_open_question_instead_of_waiting() -> None:
    """No researcher to ask (fleet/CLI-non-TTY): the phase must not block on nobody. The question
    still rides into the report — what the analysis could not decide from the bytes is itself a
    finding for a conservation report."""
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    r = _FakeReasoner(_ASK_VERDICT)

    verdict = await _orient_phase(kb, None, _TWO_EXE, reasoner=r, ask=None)

    assert r.guidances == [""]  # judged once, never re-judged
    assert verdict.need_researcher is True
    assert [n.kind for n in kb.notes] == ["orient-question"]
    assert kb.notes[0].note == _ASK_VERDICT.question


@pytest.mark.asyncio
async def test_an_unanswered_question_falls_back_to_recording_it() -> None:
    """A researcher who is present but does not answer (timeout / cancel) must leave the run
    exactly where the headless one lands — never a second judge call on an empty answer."""
    kb = _kb([_toolchain("Game.exe"), _toolchain("Helper.exe")])
    r = _FakeReasoner(_ASK_VERDICT, second=BundleVerdict(confidence="high"))

    verdict = await _orient_phase(kb, None, _TWO_EXE, reasoner=r, ask=lambda _q: None)

    assert r.guidances == [""]
    assert verdict.need_researcher is True
    assert [n.kind for n in kb.notes] == ["orient-question"]


# --- the anchor keep-set: specificity beats breadth ----------------------------

_B = "Build_2_9_2025"
_UNITY_MEMBERS = [
    f"{_B}/Game.exe",
    f"{_B}/UnityPlayer.dll",
    f"{_B}/Game_Data/Managed/Assembly-CSharp.dll",
    f"{_B}/Game_Data/Managed/UnityEngine.CoreModule.dll",
    f"{_B}/Game_Data/resources.assets",
]
#: Verbatim shape of a real judgment on a Unity work: the runtime bulk is named as a directory
#: PREFIX while the authored assembly INSIDE it is named exactly. Both statements are true.
_REAL_VERDICT = BundleVerdict(
    entry_points=[EntryCandidate(path=f"{_B}/Game.exe", role="primary", reason="launcher")],
    work_members=[
        f"{_B}/Game.exe",
        f"{_B}/Game_Data/",
        f"{_B}/Game_Data/Managed/Assembly-CSharp.dll",
    ],
    commodity_members=[f"{_B}/UnityPlayer.dll", f"{_B}/Game_Data/Managed/"],
)


def test_an_exact_work_member_survives_a_broad_commodity_prefix() -> None:
    """The authored assembly is the single most important thing to carry through the collapse — it
    IS the artwork's code. Subtracting the commodity set wholesale dropped it (it lives under the
    `Managed/` prefix the judge called commodity) while keeping the bulk asset blob: precisely
    inverted. The more specific statement about a file has to decide it."""
    keep = orient_keep_members(_UNITY_MEMBERS, None, _REAL_VERDICT)
    assert f"{_B}/Game_Data/Managed/Assembly-CSharp.dll" in keep
    assert f"{_B}/Game_Data/Managed/UnityEngine.CoreModule.dll" not in keep
    assert f"{_B}/UnityPlayer.dll" not in keep
    assert f"{_B}/Game.exe" in keep


def test_the_entry_survives_even_inside_a_commodity_tree() -> None:
    """A launcher the judge names as the entry while also calling its whole directory commodity
    (a Wineskin-style wrapper) must not be collapsed away — dispatch has nothing to point at."""
    members = ["App.app/Contents/MacOS/launcher", "App.app/Contents/Frameworks/Qt.dylib"]
    v = BundleVerdict(
        entry_points=[
            EntryCandidate(path="App.app/Contents/MacOS/launcher", role="primary", reason="r")
        ],
        commodity_members=["App.app/"],
    )
    assert orient_keep_members(members, None, v) == {"App.app/Contents/MacOS/launcher"}


# --- an unexplained self-identity must not pass as high confidence -------------


def _identity_kb() -> IntakeReport:
    """Two sibling executables whose VERSIONINFO names a product unrelated to the delivery."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="somework.zip"))
    for name in ("full_screen.exe", "windowed.exe"):
        kb.findings.append(
            Finding(
                kind="toolchain",
                layer=Layer.GUEST,
                summary=f"{name}: PE",
                evidence="t",
                source_tool="lief",
                confidence=Confidence.HIGH,
                target_path=name,
                detail={
                    "from": name,
                    "format": "pe",
                    "subsystem": 2,
                    "version": {
                        "ProductName": "Someengine Application",
                        "OriginalFilename": "Someengine.EXE",
                    },
                },
            )
        )
    return kb


_IDENTITY_MEMBERS = ["work/app/full_screen.exe", "work/app/windowed.exe"]


@pytest.mark.asyncio
async def test_high_confidence_is_refused_over_an_unaddressed_identity_mismatch() -> None:
    """A binary the judge just called the work, self-identifying as a different product, is an
    unresolved question: either that name is a shared authoring engine (the exe is commodity and the
    work is the data beside it) or the studio's own program renamed at build time. Those partition
    the bundle differently, and no static analysis chooses between them. Observed need: a mid-tier
    model raised it on 2 of 4 identical live runs, and one silent run asserted the name MATCHED."""
    kb = _identity_kb()
    r = _FakeReasoner(
        BundleVerdict(
            entry_points=[
                EntryCandidate(path="work/app/full_screen.exe", role="primary", reason="launcher")
            ],
            work_members=["work/app/full_screen.exe", "work/app/windowed.exe"],
            confidence="high",
        )
    )

    verdict = await _orient_phase(kb, None, _IDENTITY_MEMBERS, reasoner=r)

    assert verdict.need_researcher is True
    assert "Someengine Application" in verdict.question
    assert verdict.confidence == "medium", "high confidence over an unexplained identity"
    assert any("unexplained identity" in line for line in kb.phase_trace)


@pytest.mark.asyncio
async def test_a_judge_that_already_asked_about_the_name_is_left_alone() -> None:
    """No second question on top of the judge's own — it asked better than a template can."""
    kb = _identity_kb()
    own = "Is 'Someengine Application' a shared engine, or this work's own program renamed?"
    r = _FakeReasoner(
        BundleVerdict(
            entry_points=[
                EntryCandidate(path="work/app/full_screen.exe", role="primary", reason="l")
            ],
            confidence="low",
            need_researcher=True,
            question=own,
        )
    )

    verdict = await _orient_phase(kb, None, _IDENTITY_MEMBERS, reasoner=r)

    assert verdict.question == own and verdict.confidence == "low"


@pytest.mark.asyncio
async def test_a_commodity_binarys_vendor_name_does_not_force_a_question() -> None:
    """Stock engine DLLs self-identify as their vendor's product all the time — that is the ORDINARY
    commodity tell, not an open question. The forced ask fires only for a binary the judge named as
    the WORK, so a verdict that calls both of them commodity must stay silent."""
    r = _FakeReasoner(
        BundleVerdict(commodity_members=["work/app/full_screen.exe", "work/app/windowed.exe"])
    )
    verdict = await _orient_phase(_identity_kb(), None, _IDENTITY_MEMBERS, reasoner=r)
    assert verdict.need_researcher is False and verdict.question == ""


@pytest.mark.asyncio
async def test_a_multi_variant_work_with_no_primary_still_yields_an_entry() -> None:
    """A fullscreen + windowed pair (or a Mac/Windows pair) is commonly judged as two
    `installed-together` entries and no primary — a true reading of the delivery. The phase used to
    set no entry at all in that case, leaving dispatch with nothing to aim at over a bundle whose
    entry the judge had in fact named. Any declared entry beats none; a deterministic or human entry
    still outranks it."""
    kb = _kb([_toolchain("full.exe"), _toolchain("win.exe")])
    members = ["app/full.exe", "app/win.exe"]
    r = _FakeReasoner(
        BundleVerdict(
            entry_points=[
                EntryCandidate(path="app/full.exe", role="installed-together", reason="fullscreen"),
                EntryCandidate(path="app/win.exe", role="installed-together", reason="windowed"),
            ],
            confidence="medium",
        )
    )

    await _orient_phase(kb, None, members, reasoner=r)

    assert kb.entry_point is not None
    assert kb.entry_point.path == "app/full.exe"
    assert kb.entry_point.authority is Authority.LLM_FALLBACK


@pytest.mark.asyncio
async def test_the_identity_backstop_reads_a_work_named_by_directory() -> None:
    """Verdicts name the work by folder as often as by file. An exact-membership test missed those:
    a live run that returned work=['app/'] went through at high confidence with the identity
    mismatch unaddressed, which is precisely the outcome the backstop exists to prevent."""
    kb = _identity_kb()
    r = _FakeReasoner(
        BundleVerdict(
            entry_points=[
                EntryCandidate(
                    path="work/app/full_screen.exe", role="installed-together", reason="fs"
                )
            ],
            work_members=["work/app/"],  # a PREFIX, not the exact binaries
            confidence="high",
        )
    )

    verdict = await _orient_phase(kb, None, _IDENTITY_MEMBERS, reasoner=r)

    assert verdict.need_researcher is True and verdict.confidence == "medium"
    assert "Someengine Application" in verdict.question
