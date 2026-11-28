"""Progress port wiring: phase_trace observation + throttled member-scan ticks.

The contract (job-orchestration-design.md §5): with a ``progress`` sink attached, every
``phase_trace`` append surfaces as an event with its phase parsed from the message prefix; the
static-1 member pass emits normalized ``done/total`` counts; a raising sink NEVER fails the
pipeline (telemetry, not control flow).
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import Job, JobContext, JobStatus, SourceInfo
from autopsy.domain.pipeline import _member_scan_ticker, run_pipeline
from autopsy.domain.ports import NullSessionHost


class RecordingProgress:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, int | None, int | None]] = []

    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        self.events.append((phase, message, done, total))


class RaisingProgress:
    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        raise RuntimeError("sink down")


class _LocalStorage:
    """Minimal Storage stand-in rooted at a tmp workspace."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def workspace_path(self, job_id: str) -> str:
        ws = self.root / job_id
        ws.mkdir(parents=True, exist_ok=True)
        return str(ws)

    def reports_path(self, job_id: str) -> str:
        rp = self.root / job_id / "analysis"
        rp.mkdir(parents=True, exist_ok=True)
        return str(rp)

    async def put(self, key: str, data: bytes) -> str:  # pragma: no cover - unused here
        path = self.root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return str(path)

    async def get(self, key: str) -> bytes:  # pragma: no cover - unused here
        return (self.root / key).read_bytes()

    async def exists(self, key: str) -> bool:  # pragma: no cover - unused here
        return (self.root / key).exists()


def _stage_bundle(storage: _LocalStorage, job_id: str) -> Job:
    ws = Path(storage.workspace_path(job_id))
    bundle = ws / "work.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("readme.txt", "a tiny artwork\n")
        zf.writestr("run.bat", "start index.html\n")
        zf.writestr("index.html", "<html><body>net.art</body></html>\n")
    return Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="work.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )


@pytest.mark.asyncio
async def test_pipeline_emits_progress_events(tmp_path: Path) -> None:
    storage = _LocalStorage(tmp_path)
    job = _stage_bundle(storage, "job-progress")
    sink = RecordingProgress()

    kb = await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        host=NullSessionHost(sink),
        analysis=STATIC_ANALYSIS,
    )

    # Every phase_trace line surfaced as an event, phases parsed from the message prefix.
    assert sink.events, "no progress events emitted"
    phases = {e[0] for e in sink.events}
    assert "static-1" in phases
    trace_messages = {e[1] for e in sink.events}
    for line in kb.phase_trace:
        assert line in trace_messages, f"trace line not mirrored: {line!r}"


@pytest.mark.asyncio
async def test_raising_progress_sink_never_fails_pipeline(tmp_path: Path) -> None:
    storage = _LocalStorage(tmp_path)
    job = _stage_bundle(storage, "job-raising")

    kb = await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        host=NullSessionHost(RaisingProgress()),
        analysis=STATIC_ANALYSIS,
    )

    assert kb.phase_trace  # analysis ran to completion despite the broken sink


def test_member_scan_ticker_normalizes_and_throttles() -> None:
    sink = RecordingProgress()
    total_members = 300
    tick = _member_scan_ticker(sink, total_members, registry=STATIC_ANALYSIS)
    assert tick is not None
    from autopsy.static.registry import REGISTRY

    tools = max(1, len(REGISTRY.for_phase(1)))
    for _ in range(tools * total_members):
        tick()

    assert sink.events, "ticker never emitted"
    # Emits are member-normalized (done <= total) and throttled (far fewer than raw ticks).
    assert all(
        e[2] is not None and e[3] == total_members and e[2] <= total_members for e in sink.events
    )
    assert len(sink.events) <= 110
    # The final tick always reports completion.
    assert sink.events[-1][2] == total_members


def test_ticker_absent_without_sink() -> None:
    assert _member_scan_ticker(None, 100, registry=STATIC_ANALYSIS) is None
    assert _member_scan_ticker(RecordingProgress(), 0, registry=STATIC_ANALYSIS) is None
