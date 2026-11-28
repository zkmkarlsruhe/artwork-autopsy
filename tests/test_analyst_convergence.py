"""Round 7: an undecided network scope must not keep the analyst loop running forever. Pending is
computed on a normalised address identity, excluded representatives are never pending, and an
analyst that keeps adding findings without new endpoint verdicts stops. Synthetic."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.enums import Authority, Confidence, Layer
from autopsy.domain.graph import project
from autopsy.domain.model import (
    Finding,
    IntakeReport,
    InvestigationReport,
    Job,
    JobContext,
    JobStatus,
    SourceInfo,
)
from autopsy.domain.phases.gates import endpoint_identity, representative_verdicts
from autopsy.domain.pipeline import _SessionCap, run_pipeline
from autopsy.domain.ports import Limits, NullSessionHost
from autopsy.storage.local import LocalStorage

_UNKNOWN = "Unknown to the researcher. Answer from the disc contents only."


def _f(kind: str, detail: dict[str, Any], source: str = "web_probe", target: str = "") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.NETWORK,
        summary=f"{kind} {detail.get('url') or detail.get('seam') or ''}",
        detail=detail,
        evidence="synthetic",
        source_tool=source,
        confidence=Confidence.MEDIUM,
        authority=Authority.DETERMINISTIC,
        target_path=target,
    )


def test_identity_ignores_scheme_slash_query_case_and_placeholders() -> None:
    same = (
        "http://www.X.org/players/",
        "www.x.org/players",
        "https://www.x.org/players?lang=en",
        "http://www.x.org/players/{url}",
        "http://www.x.org/players/<URL>#top",
    )
    assert {endpoint_identity(u) for u in same} == {"www.x.org/players"}
    assert endpoint_identity("http://h.org/eat_me.html?") == "h.org/eat_me.html"
    assert endpoint_identity("ftp://h.org/a") != endpoint_identity("http://h.org/a")
    # an id endpoint_template wrote is no placeholder
    assert endpoint_identity("http://h.org/items/12") == "h.org/items/{n}"

    hosts = ["slash.example", "bare.example", "seen.example", "open.example", "cdn.example"]
    reps = [
        {"url": "http://slash.example/api/", "template": "slash.example/api/", "count": 1},
        {"url": "bare.example", "template": "bare.example", "count": 1},
        {"url": "http://seen.example/x.html", "template": "seen.example/x.html", "count": 1},
        {"url": "http://open.example/feed", "template": "open.example/feed", "count": 1},
        {"url": "http://cdn.example/lib.js", "template": "cdn.example/lib.js", "count": 1},
        {"url": "gone.example", "template": "gone.example", "count": 1},
    ]
    gate = {"signal": "network-scope", "representatives": reps, "researcher_scope": _UNKNOWN}
    gate["researcher_scope_decided"] = False
    investigate, js = "investigate/m", "/state/jobs/job-r7/w.zip.unpacked/site/engine.js"
    kb = IntakeReport(job_id="job-r7", source=SourceInfo(key="local", filename="w.zip"))
    kb.findings = [
        _f("fidelity_risk", gate),
        *(
            _f("fetch-mechanism", {"host": h, "seam": f"http://{h}/", "mechanism": "fetch"}, "", js)
            for h in hosts
        ),
        _f("dead-link", {"url": "https://SLASH.example/api?k=1", "origin": "artwork"}, investigate),
        _f("dead-link", {"url": "http://bare.example/deep/page", "origin": "unknown"}, investigate),
        _f("dead-link", {"url": "seen.example/x.html", "origin": "observed-unjudged"}, investigate),
        _f("dead-link", {"url": "http://cdn.example/lib.js", "origin": "runtime"}, "catalog"),
    ]
    kb.network_scope_required = True
    project(kb)
    states = representative_verdicts(kb)
    assert states == {
        "http://slash.example/api/": "artwork",  # trailing slash / scheme / query / case
        "bare.example": "unknown",  # a verdict anywhere on the host covers a bare-host one
        "http://seen.example/x.html": "undetermined",  # addressed, no verdict
        "http://open.example/feed": "pending",
        "http://cdn.example/lib.js": "excluded: runtime/commodity",
        "gone.example": "excluded: not fetched (an install source, a link or a mention)",
    }, states
    kb.findings[0].detail["researcher_scope_decided"] = True  # a decided scope: nothing open
    assert representative_verdicts(kb) == {}


class _Host(NullSessionHost):
    """A watcher that answers every question like the bench one does — never 'stop'."""

    def __init__(self) -> None:
        super().__init__()
        self.questions: list[str] = []

    def interactive(self) -> bool:
        return True

    def ask(self, question):  # type: ignore[no-untyped-def]
        self.questions.append(question)
        return _UNKNOWN


class _Churner(StubReasoner):
    """Every session: 'complete', a few fresh notes, never a verdict for a representative."""

    def __init__(self, *, complete: bool = True) -> None:
        self.calls = 0
        self.complete = complete
        self.cancels: list[Any] = []

    async def investigate(self, kb, workspace, **kw: Any):  # type: ignore[no-untyped-def, override]
        self.calls += 1
        self.cancels.append(kw.get("cancel"))
        notes = [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"session {self.calls} note {i}",
                evidence="synthetic",
                source_tool="investigate/fake",
                confidence=Confidence.LOW,
            )
            for i in range(5)
        ]
        return InvestigationReport(findings=notes, complete=self.complete, partial=False)


def _stage(storage: LocalStorage, job_id: str) -> Job:
    ws = Path(storage.workspace_path(job_id))
    with zipfile.ZipFile(ws / "work.zip", "w") as zf:
        zf.writestr("index.html", "<html><script src='app.js'></script></html>\n")
        zf.writestr(
            "app.js", "".join(f"fetch('http://backend{i}.example.net/api')\n" for i in range(12))
        )
    return Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="work.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )


@pytest.mark.asyncio
async def test_findings_without_endpoint_verdicts_stop_and_ask_once(tmp_path: Path) -> None:
    storage = LocalStorage(root=str(tmp_path / "state"))
    # ask_interval_s < 0: the circle-check is always due, so only the unchanged-state rule holds it
    limits = Limits(max_sessions=20, auto_network_cap=10, ask_interval_s=-1)
    analyst, host = _Churner(), _Host()
    kb = await run_pipeline(
        _stage(storage, "job-r7"),
        reasoner=analyst,
        storage=storage,
        limits=limits,
        host=host,
        analysis=STATIC_ANALYSIS,
    )
    assert kb.network_scope_required, kb.phase_trace
    # session 1 'complete' with 12 pending → one extra session; it records no verdict → stop
    assert analyst.calls == 2, kb.phase_trace
    assert any("no new endpoint verdict this session" in t for t in kb.phase_trace)
    gate = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    settled = gate.detail["representative_verdicts"]
    assert len(settled) == 12 and set(settled.values()) == {"undetermined"}
    # the continuation is bounded in wall time, and "keep going?" is not asked inside it (bench:
    # one question after every extra session)
    assert not isinstance(analyst.cancels[0], _SessionCap)
    assert isinstance(analyst.cancels[1], _SessionCap)
    assert not any(q.startswith("Still investigating") for q in host.questions), host.questions

    # never 'complete' and nothing new in the graph: the researcher is asked once, not per session
    analyst, host = _Churner(complete=False), _Host()
    limits = Limits(max_sessions=4, auto_network_cap=10, ask_interval_s=-1)
    await run_pipeline(
        _stage(storage, "job-r7b"),
        reasoner=analyst,
        storage=storage,
        limits=limits,
        host=host,
        analysis=STATIC_ANALYSIS,
    )
    assert analyst.calls == 4
    assert sum(q.startswith("Still investigating") for q in host.questions) == 1, host.questions


def test_session_cap_stops_on_the_clock_and_names_why() -> None:
    cap = _SessionCap(lambda: False, 0.0)
    assert cap() is True and "time cap" in cap.why
    researcher = _SessionCap(lambda: True, 3600.0)
    assert researcher() is True and researcher.why == ""  # the researcher's stop keeps its words
    assert _SessionCap(None, 3600.0)() is False
