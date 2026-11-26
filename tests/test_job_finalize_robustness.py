"""A job whose status is terminal must not be left without its record (bench, 2026-10-04).

Observed: a stack-based work ran to done-partial, committed that status early (SIGKILL safety), then
spent 20+ min pinned in the understand template's flow enumeration — exponential in a densely
cross-linked graph — so ``manifest.json``/``report.html`` never appeared and the API answered
"finalizing, retry shortly" indefinitely. Synthetic graphs/fakes only.
"""

from __future__ import annotations

import asyncio
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from autopsy.ai.understand import _flow_lines
from autopsy.config import Settings
from autopsy.domain.behavior_map import (
    BehaviorEdge,
    BehaviorMap,
    BehaviorNode,
    BehaviorNodeKind,
    BehaviorRelation,
)
from autopsy.domain.model import Job, JobContext, JobStatus, SourceInfo
from autopsy.domain.ports import NullSessionHost
from autopsy.jobs import execute as ex


def _dense_map(n: int) -> BehaviorMap:
    """``n`` components that all invoke each other — every stack navigates to every other one."""
    ids = [f"component:stack{i}" for i in range(n)]
    return BehaviorMap(
        nodes=[BehaviorNode(id=i, kind=BehaviorNodeKind.COMPONENT, label=i) for i in ids],
        edges=[
            BehaviorEdge(src=a, dst=b, relation=BehaviorRelation.INVOKES)
            for a in ids
            for b in ids
            if a != b
        ],
    )


def test_flow_lines_stays_bounded_on_a_densely_cross_linked_graph() -> None:
    bmap = _dense_map(50)  # unbounded: ~50^7 simple paths at max_depth=8
    t0 = time.monotonic()
    flow = _flow_lines(bmap, "component:stack0")
    assert time.monotonic() - t0 < 5
    assert 0 < len(flow) <= 5
    assert all(line.count("→") == 7 for line in flow)  # depth-first still finds the long chains


def test_flow_lines_unchanged_on_a_small_chain() -> None:
    bmap = BehaviorMap(
        nodes=[
            BehaviorNode(id="component:a", kind=BehaviorNodeKind.COMPONENT, label="a"),
            BehaviorNode(id="component:b", kind=BehaviorNodeKind.COMPONENT, label="b"),
            BehaviorNode(id="component:c", kind=BehaviorNodeKind.COMPONENT, label="c"),
        ],
        edges=[
            BehaviorEdge(src="component:a", dst="component:b", relation=BehaviorRelation.INVOKES),
            BehaviorEdge(src="component:b", dst="component:c", relation=BehaviorRelation.INVOKES),
            BehaviorEdge(src="component:a", dst="component:c", relation=BehaviorRelation.INVOKES),
        ],
    )
    assert _flow_lines(bmap, "component:a") == ["a → b → c", "a → c"]


class _Host(NullSessionHost):
    def __init__(self) -> None:
        super().__init__()
        self.terminal: list[dict[str, Any]] = []

    def on_terminal(self, summary: dict[str, Any]) -> None:
        self.terminal.append(summary)


def _staged(tmp_path: Path) -> tuple[Settings, Job]:
    settings = Settings()
    settings.storage.root = str(tmp_path / "state")
    settings.llm.api_key = "sk-nokey"  # deterministic stub path, no gateway
    ws = Path(ex.build_storage(settings).workspace_path("job-fin"))
    with zipfile.ZipFile(ws / "work.zip", "w") as zf:
        zf.writestr("index.html", "<html><body>hello</body></html>\n")
    job = Job(
        job_id="job-fin",
        source=SourceInfo(key="local", filename="work.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )
    return settings, job


def test_artifact_write_failure_is_reported_and_never_committed_early(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, job = _staged(tmp_path)

    def _boom(*_a: Any, **_kw: Any) -> list[str]:
        raise OSError("disk full")

    monkeypatch.setattr(ex, "write_artifacts", _boom)
    host = _Host()
    summary = asyncio.run(ex.execute_job(job, settings, host=host))

    assert host.terminal == []  # no terminal status without a record on disk
    assert summary["status"] == "failed"
    assert summary["artifacts"] == "failed"
    assert "deterministic record" in summary["artifacts_error"]
    assert "disk full" in summary["artifacts_error"]


def test_drive_handoff_failure_keeps_the_finished_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drive.yaml write failure after the record is on disk is logged and traced, never a
    failed job (the artifacts route would otherwise serve a record the UI calls failed)."""
    settings, job = _staged(tmp_path)
    storage = ex.build_storage(settings)

    def _denied(*_a: Any, **_kw: Any) -> str:
        raise PermissionError("drive.yaml: permission denied")

    storage.finalize_analysis = _denied  # type: ignore[attr-defined]
    monkeypatch.setattr(ex, "build_storage", lambda _settings: storage)
    summary = asyncio.run(ex.execute_job(job, settings, host=_Host()))

    assert summary["status"] != "failed"
    assert (Path(summary["reports_path"]) / "manifest.json").is_file()
    assert any("drive handoff not written" in line for line in summary["phase_trace"])


def test_terminal_status_is_committed_only_after_the_record_is_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLM path: deterministic record written -> status committed -> narration -> final rewrite."""
    import dataclasses

    from autopsy.ai.understand import template_understand_doc

    settings, job = _staged(tmp_path)
    order: list[str] = []
    real_write = ex.write_artifacts
    real_compose = ex.compose_pipeline

    def _write(*a: Any, **kw: Any) -> list[str]:
        order.append("write")
        return real_write(*a, **kw)

    class _Narrator:
        def __init__(self, _settings: Any) -> None: ...

        async def narrate(self, kb: Any) -> Any:
            order.append("narrate")
            return template_understand_doc(kb)

    class _OrderHost(_Host):
        def on_terminal(self, summary: dict[str, Any]) -> None:
            order.append("terminal")
            super().on_terminal(summary)

    monkeypatch.setattr(ex, "write_artifacts", _write)
    monkeypatch.setattr(ex, "LLMUnderstander", _Narrator)
    monkeypatch.setattr(ex, "translate_artist_notes_if", lambda *a, **kw: None)
    monkeypatch.setattr(
        ex, "compose_pipeline", lambda s: dataclasses.replace(real_compose(s), use_llm=True)
    )
    host = _OrderHost()
    summary = asyncio.run(ex.execute_job(job, settings, host=host))

    assert order == ["write", "terminal", "narrate", "write"]
    assert host.terminal[0]["artifacts"] == "provisional" and host.terminal[0]["written"]
    assert "artifacts_error" not in summary
    assert (Path(summary["reports_path"]) / "manifest.json").is_file()
