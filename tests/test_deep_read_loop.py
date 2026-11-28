"""The deep-read CONVERGENCE LOOP (pipeline.py) — follow-the-path across rounds + convergence.

A single pass can't follow a reference a reader only REVEALS while decompiling (a cast that carves /
points at another cast). The loop re-graphs after each round so the reader's ``file-reference``
findings promote the newly-revealed member to important+unread, and the NEXT round reads it. This is
the generic "follow the path / read till we find something" behaviour — proven here with a fake
reader (no side-car, no docker), format-agnostically (the loop keys on graph structure, not runtime).
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import (
    Confidence,
    Finding,
    Job,
    JobContext,
    JobStatus,
    Layer,
    SourceInfo,
)
from autopsy.domain.phases.deepread import _no_interaction_found
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import Limits
from autopsy.storage.local import LocalStorage


def _kb_empty():
    from autopsy.domain.model import IntakeReport

    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))


def test_no_interaction_found_is_behaviour_presence() -> None:
    kb = _kb_empty()
    assert _no_interaction_found(kb) is True  # nothing extracted yet → keep reading
    kb.findings.append(
        Finding(
            kind="behavior",
            layer=Layer.GUEST,
            summary="net nav",
            detail={"behavior_kind": "net-navigation"},
            evidence="e",
            source_tool="t",
            confidence=Confidence.MEDIUM,
            target_path="a.dir",
        )
    )
    assert _no_interaction_found(kb) is False  # a behaviour exists → stop the escalation


class _RefRevealingReader:
    """A fake deep-reader: reading ``a.swf`` REVEALS ``b.swf`` (writes it + points a file-reference
    at it); reading ``b.swf`` yields a behaviour. Proves the loop follows the revealed ref next round."""

    available = True

    def __init__(self) -> None:
        self.read: list[str] = []

    @property
    def availability(self) -> tuple[bool, str]:
        return (True, "test reader")

    async def deep_read_binary(self, target: str, kb) -> list[Finding]:
        name = Path(target).name
        self.read.append(name)
        if name == "a.swf":
            (Path(target).parent / "b.swf").write_bytes(b"FWS\x06\x00\x00\x00\x00")
            return [
                Finding(
                    kind="file-reference",
                    layer=Layer.GUEST,
                    summary="a.swf references b.swf",
                    detail={"from": "a.swf", "references": ["b.swf"], "via": "test"},
                    evidence="test reference",
                    source_tool="test",
                    confidence=Confidence.HIGH,
                    target_path="a.swf",
                )
            ]
        if name == "b.swf":
            return [
                Finding(
                    kind="behavior",
                    layer=Layer.GUEST,
                    summary="b.swf net nav",
                    detail={"behavior_kind": "net-navigation"},
                    evidence="test behaviour",
                    source_tool="test",
                    confidence=Confidence.MEDIUM,
                    target_path="b.swf",
                )
            ]
        return []


def _stage(storage: LocalStorage, job_id: str) -> Job:
    ws = Path(storage.workspace_path(job_id))
    bundle = ws / "w.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr(
            "a.swf", "FWS\x06\x00\x00\x00\x00"
        )  # a decompile-target; b.swf is revealed later
    return Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="w.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )


@pytest.mark.asyncio
async def test_loop_follows_revealed_reference_and_converges(tmp_path: Path) -> None:
    storage = LocalStorage(root=str(tmp_path))
    job = _stage(storage, "job-loop")
    reader = _RefRevealingReader()

    kb = await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        deep_reader=reader,
        limits=Limits(deep_read_rounds=5),
        analysis=STATIC_ANALYSIS,
    )

    # b.swf was NOT in the bundle — it was revealed by reading a.swf, then read in a LATER round.
    assert reader.read.count("a.swf") >= 1
    assert "b.swf" in reader.read, f"loop did not follow the revealed reference: {reader.read}"
    assert reader.read.index("a.swf") < reader.read.index("b.swf")  # a first, b once revealed
    assert any("converged after" in t for t in kb.phase_trace), kb.phase_trace


@pytest.mark.asyncio
async def test_loop_runaway_backstop_is_bounded(tmp_path: Path) -> None:
    """The runaway backstop bounds the fixpoint loop: deep_read_rounds=1 stops after one round even
    with a reference still outstanding (a pathological never-draining graph can't loop forever)."""
    storage = LocalStorage(root=str(tmp_path))
    job = _stage(storage, "job-cap")
    reader = _RefRevealingReader()

    kb = await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        deep_reader=reader,
        limits=Limits(deep_read_rounds=1),
        analysis=STATIC_ANALYSIS,
    )
    assert any("runaway backstop" in t for t in kb.phase_trace), kb.phase_trace
