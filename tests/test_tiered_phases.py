"""Tests for the tiered-analysis refinements (spec items 3-5):

* static-1 over ALL members + the cap/sample LOG (item 3);
* type-routed quick pass text-vs-binary (item 4);
* pyghidra deep-read degrades-when-absent (item 5).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.pipeline import (
    _deep_read_phase,
    _quick_pass_phase,
    _sample_members,
    _text_members,
)
from autopsy.domain.ports import Limits
from autopsy.domain.runtime_graph import NodeRole, RunGraph
from autopsy.readers.ghidra import GhidraDeepReader, NullDeepReader


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


# --- item 3: static-1 cap / sample / log ------------------------------------


def test_sample_members_uncapped_below_cap() -> None:
    members = [f"f{i}.txt" for i in range(10)]
    kept, skipped = _sample_members(members, cap=2000)
    assert kept == members and skipped == 0


def test_sample_members_caps_and_reports_skipped() -> None:
    members = [f"f{i:04d}.txt" for i in range(100)]
    kept, skipped = _sample_members(members, cap=10)
    assert len(kept) == 10
    assert skipped == 90
    # Evenly strided across the (sorted) tree — breadth preserved, not just the first 10.
    assert kept[0] == "f0000.txt"
    assert kept[-1] != "f0009.txt"


def test_sample_members_zero_cap_is_uncapped() -> None:
    members = [f"f{i}.txt" for i in range(50)]
    kept, skipped = _sample_members(members, cap=0)
    assert len(kept) == 50 and skipped == 0


# --- item 4: type routing text vs binary ------------------------------------


def _content_type(rel: str, *, is_text: bool) -> Finding:
    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=f"{rel}",
        detail={"is_text": is_text, "label": "txt" if is_text else "pe"},
        evidence="magika",
        source_tool="magika 1.0",
        target_path=rel,
    )


def test_text_members_routed_by_magika_is_text() -> None:
    kb = _kb()
    kb.findings.append(_content_type("readme.txt", is_text=True))
    kb.findings.append(_content_type("game.exe", is_text=False))
    text = _text_members(kb, ["readme.txt", "game.exe"])
    assert text == ["readme.txt"]  # only the magika-text member is routed to the fast tier


class _RecordingReasoner(StubReasoner):
    """A reasoner that records which targets classify() was called on (the fast-tier route)."""

    def __init__(self) -> None:
        self.classified: list[str] = []

    async def classify(self, target: str, kb: IntakeReport) -> list[Finding]:
        self.classified.append(target)
        return [
            Finding(
                kind="semantics",
                layer=Layer.GUEST,
                summary=f"read {Path(target).name}",
                evidence="fast-tier quick read",
                source_tool="reason",
                target_path=target,
            )
        ]


@pytest.mark.asyncio
async def test_quick_pass_routes_only_text_members_to_fast_tier(tmp_path: Path) -> None:
    kb = _kb()
    kb.findings.append(_content_type("readme.txt", is_text=True))
    kb.findings.append(_content_type("game.exe", is_text=False))
    reasoner = _RecordingReasoner()
    added = await _quick_pass_phase(
        kb, tmp_path, ["readme.txt", "game.exe"], reasoner=reasoner, cap=15
    )
    # The TEXT member went to the fast tier; the BINARY member did NOT.
    assert len(reasoner.classified) == 1
    assert reasoner.classified[0].endswith("readme.txt")
    assert added == 1


@pytest.mark.asyncio
async def test_quick_pass_degrades_when_reasoner_raises(tmp_path: Path) -> None:
    """A reasoner failure is isolated per-member and logged — the pipeline never crashes."""
    kb = _kb()
    kb.findings.append(_content_type("readme.txt", is_text=True))

    class _Boom(StubReasoner):
        async def classify(self, target: str, kb: IntakeReport) -> list[Finding]:
            raise RuntimeError("model down")

    added = await _quick_pass_phase(kb, tmp_path, ["readme.txt"], reasoner=_Boom(), cap=15)
    assert added == 0
    assert any("classify failed" in t for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_quick_pass_stub_no_llm_is_noop(tmp_path: Path) -> None:
    """The --no-llm StubReasoner returns nothing — the deterministic path stays fully functional."""
    kb = _kb()
    kb.findings.append(_content_type("readme.txt", is_text=True))
    added = await _quick_pass_phase(kb, tmp_path, ["readme.txt"], reasoner=StubReasoner(), cap=15)
    assert added == 0


# --- item 5: pyghidra deep-read degrades when absent ------------------------


def test_null_deep_reader_unavailable_and_flags() -> None:
    reader = NullDeepReader()
    assert reader.available is False


@pytest.mark.asyncio
async def test_null_deep_reader_returns_flagged_note() -> None:
    reader = NullDeepReader()
    findings = await reader.deep_read_binary("/x/play.exe", _kb())
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert findings[0].detail.get("status") == "flagged"


@pytest.mark.asyncio
async def test_ghidra_reader_unreachable_degrades_to_note() -> None:
    """A configured-but-unreachable side-car degrades to a flagged note (never raises)."""

    class _Settings:
        class sidecars:
            pyghidra_mcp_url = "http://127.0.0.1:1/mcp"  # nothing listening

    reader = GhidraDeepReader(_Settings())  # type: ignore[arg-type]
    assert reader.available is True
    findings = await reader.deep_read_binary("/x/play.exe", _kb())
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"  # degraded, not crashed


def test_ghidra_reader_refuses_system_lib() -> None:
    """System DLLs are never decompiled (defence-in-depth alongside the graph role filter)."""
    from autopsy.readers.ghidra import _is_system_lib

    assert _is_system_lib("kernel32.dll") is True
    assert _is_system_lib("opengl32.dll") is True
    assert _is_system_lib("rec208_full_screen_rel.exe") is False


@pytest.mark.asyncio
async def test_deep_read_phase_routes_binary_to_deep_reader(tmp_path: Path) -> None:
    """An OWN-binary node is routed to the DeepReader; a flagged note is recorded when absent."""
    kb = _kb()
    graph = RunGraph()
    node = graph.upsert("play.exe", NodeRole.ENTRY, label="play.exe")
    node.important = True
    kb.run_graph = graph
    (tmp_path / "play.exe").write_bytes(b"MZ\x90\x00")

    added = await _deep_read_phase(kb, tmp_path, deep_reader=NullDeepReader())
    assert added >= 1  # the flagged note re-entered the KB
    assert node.deep_read is True
    assert any(f.kind == "re-deep-read" for f in kb.findings)
    assert any("flagged-note" in t for t in kb.phase_trace)


class _RecordingDeepReader:
    """A DeepReader that records the paths it was asked to deep-read (for routing assertions)."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    @property
    def available(self) -> bool:
        return True

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        self.seen.append(target)
        return [
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"deep-read {Path(target).name}",
                detail={},
                evidence="recording reader",
                source_tool="recording",
            )
        ]


@pytest.mark.asyncio
async def test_director_cast_routes_to_deep_reader(tmp_path: Path) -> None:
    """A ``.dir`` cast (roled ASSET, not a PE) is a decompile target → routed to the DeepReader.

    This is what makes a bundled Director projector's ProjectorRays deep-read fire: ``.dir``/``.dcr`` are not BINARY
    nodes, but ProjectorRays IS their right deep-reader, so they route to the DeepReader.
    """
    from autopsy.domain.graph import build_run_graph

    kb = _kb()
    (tmp_path / "front.dir").write_bytes(b"RIFX\x00\x00\x00\x10MV93imap\x00\x00\x00\x00")
    kb.run_graph = build_run_graph(kb, tmp_path)
    reader = _RecordingDeepReader()
    await _deep_read_phase(kb, tmp_path, deep_reader=reader)
    assert any(p.endswith("front.dir") for p in reader.seen)  # the cast was deep-read


@pytest.mark.asyncio
async def test_investigate_failure_does_not_abort_pipeline(tmp_path: Path) -> None:
    """A reasoner whose investigate() RAISES must not crash the pipeline (doctrine: the LLM path
    never crashes — the adapter itself composes partials, this is the belt-and-braces guard). The
    run completes, the accumulated KB is returned, and the failure is a degraded phase_trace step."""
    import zipfile

    from autopsy.domain.model import Job, JobContext
    from autopsy.domain.pipeline import run_pipeline
    from autopsy.storage.local import LocalStorage

    class _BoomReasoner(StubReasoner):
        async def investigate(self, kb, workspace, *, deep_reader=None, **_kw):  # type: ignore[override]
            raise RuntimeError("gateway unreachable (ExceptionGroup)")

    storage = LocalStorage(root=str(tmp_path / "state"))
    job_id = "job-think-boom"
    ws = Path(storage.workspace_path(job_id))
    archive = ws / "a.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app/play.exe", b"MZ\x90\x00 fake")
        zf.writestr("app/readme.txt", b"hello world\n")
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="a.zip"),
        workspace=str(ws),
        context=JobContext(),
    )

    kb = await run_pipeline(
        job,
        reasoner=_BoomReasoner(),
        storage=storage,
        deep_reader=None,
        limits=Limits(member_cap=2000),
    )

    # The pipeline finished (did NOT raise) and returned an accumulated KB; every session was
    # tried (a raising reasoner is retried up to max_sessions) and each failure was traced.
    assert kb.status.value in ("done", "done-partial")
    assert any("investigate: session 1 FAILED" in t for t in kb.phase_trace)


def test_member_target_basename_fallback(tmp_path: Path) -> None:
    """A bare-basename entry id resolves to the REAL nested member (fixes deep-read path)."""
    from autopsy.domain.pipeline import _member_target

    nested = tmp_path / "mrj-work"
    nested.mkdir()
    (nested / "launcher.jar").write_bytes(b"PK\x03\x04")
    # The entry point is recorded as the bare basename ``launcher.jar`` (no ``mrj-work/`` prefix).
    resolved = _member_target(tmp_path, "launcher.jar")
    assert resolved.endswith("mrj-work/launcher.jar")
    assert Path(resolved).is_file()
