"""A cancel requested INSIDE a long phase stops it before the next item (bench, 2026-10-05).

Observed: ``POST /jobs/{id}/cancel`` during the eval phase ("eval: grading 24 characterisation(s)")
returned cancel_requested=true, but the job ran on for >5 min — only the analyst polled the flag.
Here a cancel lands while the first of three characterisations is being graded: the grader must not
start the second (the finished grade is kept), the remaining phases (falsify, synthesis) and the LLM narration must not run, and
the job must end done-partial with its record on disk. Fake grader client, no network.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from autopsy.ai import reflexion
from autopsy.ai.pydanticai import StubReasoner
from autopsy.config import Settings
from autopsy.domain.model import (
    Confidence,
    Finding,
    Job,
    JobContext,
    JobStatus,
    Layer,
    SourceInfo,
)
from autopsy.domain.ports import NullSessionHost
from autopsy.jobs import execute as ex

_SOUND = json.dumps({"verdict": "sound", "escalate": "none", "reason": "backed by the source"})


class _Host(NullSessionHost):
    def __init__(self) -> None:
        super().__init__()
        self.cancel = False

    def cancelled(self) -> bool:
        return self.cancel


def test_cancel_during_eval_stops_before_the_next_item(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings()
    settings.storage.root = str(tmp_path / "state")
    settings.llm.api_key = "sk-nokey"
    settings.llm.eval_workers = 1  # one grade in flight; the pooled case: test_reflexion_parallel
    ws = Path(ex.build_storage(settings).workspace_path("job-cancel"))
    with zipfile.ZipFile(ws / "work.zip", "w") as zf:
        zf.writestr("index.html", "<html><body>hello</body></html>\n")
    job = Job(
        job_id="job-cancel",
        source=SourceInfo(key="local", filename="work.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )
    host = _Host()
    graded: list[int] = []
    later: list[str] = []

    def _create(**_kw: Any) -> Any:
        graded.append(1)
        host.cancel = True  # the researcher hits cancel while item 1 is being graded
        msg = SimpleNamespace(content=_SOUND)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_create)))

    class _Reasoner(StubReasoner):
        async def eval_characterizations(self, kb: Any, workspace: Any, **_kw: Any) -> Any:
            kb.findings += [
                Finding(
                    kind="dead-link",
                    layer=Layer.NETWORK,
                    summary=f"endpoint {i}",
                    detail={"url": f"http://h{i}.example/a.pl", "purpose": "fetch"},
                    evidence="test",
                    source_tool="investigate/test",
                    confidence=Confidence.MEDIUM,
                )
                for i in range(3)
            ]
            return reflexion.eval_recorded_contracts(kb, workspace, settings, client=client)

        async def falsify_contracts(self, kb: Any, **_kw: Any) -> Any:
            later.append("falsify")
            return []

        async def synthesize(self, *_a: Any, **_kw: Any) -> Any:
            later.append("synthesize")
            raise AssertionError("synthesis ran after cancel")

    class _Narrator:
        def __init__(self, _settings: Any) -> None: ...

        async def narrate(self, kb: Any) -> Any:
            later.append("narrate")
            raise AssertionError("narration ran after cancel")

    real_compose = ex.compose_pipeline
    monkeypatch.setattr(
        ex,
        "compose_pipeline",
        lambda s: dataclasses.replace(real_compose(s), reasoner=_Reasoner(), use_llm=True),
    )
    monkeypatch.setattr(ex, "LLMUnderstander", _Narrator)
    monkeypatch.setattr(ex, "translate_artist_notes_if", lambda *a, **kw: later.append("translate"))

    summary = asyncio.run(ex.execute_job(job, settings, host=host))

    assert len(graded) == 1  # item 1 finished, items 2 and 3 never started
    assert later == []  # falsify, synthesis, translation, narration all skipped
    assert summary["status"] == JobStatus.DONE_PARTIAL.value
    trace = summary["phase_trace"]
    assert any("cancelled by researcher" in t for t in trace)
    assert not any(t.startswith("eval: FAILED") for t in trace)  # the stop is not a phase failure
    # the grade finished before the stop is KEPT in the partial, not thrown away with the phase
    assert any(
        t.startswith("eval: graded 1 characterisation(s)") and "(1 recorded)" in t for t in trace
    )
    rp = Path(summary["reports_path"])
    assert (rp / "manifest.json").is_file()
    assert set(summary["written"]) >= {"manifest.json"}
