"""Pipeline cutover: the analyst SESSION LOOP supersedes opine_network / identify / plan / reflect.

Drives the REAL ``run_pipeline`` with recording/scripted Reasoners (no LLM, no network) and
asserts the session-loop semantics: merge-into-KB, retry-on-incomplete with prior-report seeding,
stop-on-complete, wall-clock bound, and the retired seams being gone.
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
    IntakeReport,
    InvestigationReport,
    Job,
    JobContext,
    JobStatus,
    Layer,
    SourceInfo,
)
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import Limits, NullSessionHost, Reasoner
from autopsy.storage.local import LocalStorage


class FakeSessionHost(NullSessionHost):
    """Configurable SessionHost for these tests: wire only the ``ask`` / async-preflight
    interactions a case exercises; everything else keeps the NullSessionHost headless no-ops."""

    def __init__(self, *, ask=None, preflight_mode="off", on_preflight=None) -> None:  # type: ignore[no-untyped-def]
        super().__init__()
        self._ask = ask
        self._pf_mode = preflight_mode
        self._on_preflight = on_preflight

    def interactive(self) -> bool:
        return self._ask is not None

    def preflight_mode(self) -> str:
        return self._pf_mode

    def ask(self, question):  # type: ignore[no-untyped-def]
        return self._ask(question) if self._ask is not None else None

    def on_preflight(self, report) -> None:  # type: ignore[no-untyped-def]
        if self._on_preflight is not None:
            self._on_preflight(report)


def _stage(storage: LocalStorage, job_id: str) -> Job:
    ws = Path(storage.workspace_path(job_id))
    bundle = ws / "work.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("index.html", "<html><script src='app.js'></script></html>\n")
        zf.writestr("app.js", "fetch('http://artserver-backend.net/api')\n")
    return Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="work.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )


def _endpoint_finding() -> Finding:
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary="artwork endpoint in app.js: http://artserver-backend.net/api",
        detail={
            "url": "http://artserver-backend.net/api",
            "origin": "artwork",
            "constructed": False,
            "purpose": "data",
            "status": "likely-dead",
            "handling": "proxy/serve-from-archive",
            "via": "investigator",
        },
        evidence="agentic investigation over the evidence workspace (test)",
        source_tool="investigate/test",
        confidence=Confidence.MEDIUM,
        target_path="app.js",
    )


class _RecordingReasoner(StubReasoner):
    """Records each investigate() call: the workspace roots + whether a prior report was seeded."""

    def __init__(self, reports: list[InvestigationReport]) -> None:
        self._reports = reports
        self.calls: list[dict] = []

    async def investigate(  # type: ignore[override]
        self,
        kb,
        workspace,
        *,
        deep_reader=None,
        on_activity=None,
        cancel=None,
        ask=None,
        guidance=None,
    ):
        self.calls.append(
            {
                "prior": kb.investigation,
                "root_labels": [r.label for r in workspace.roots],
                "root_paths": [r.path for r in workspace.roots],
            }
        )
        return self._reports[min(len(self.calls) - 1, len(self._reports) - 1)]


@pytest.mark.asyncio
async def test_investigate_supersedes_opine_network_and_identify(tmp_path: Path) -> None:
    """One complete session: endpoint findings merge into the KB exactly like opine_network
    results did, the report lands on kb.investigation, and the trace carries the session line."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-inv")
    report = InvestigationReport(
        what_it_is="net.art page",
        findings=[_endpoint_finding()],
        unknowns=["api liveness"],
        complete=True,
        note="investigate: entry=index.html components=1 endpoints=1 complete=True",
    )
    reasoner = _RecordingReasoner([report])

    kb = await run_pipeline(job, reasoner=reasoner, storage=storage, analysis=STATIC_ANALYSIS)

    assert len(reasoner.calls) == 1  # complete session → no retry
    assert kb.investigation is report
    # endpoint finding merged into the KB (the opine_network merge contract, unchanged shape)
    merged = [f for f in kb.findings if f.detail.get("via") == "investigator"]
    assert len(merged) == 1 and merged[0].detail["url"] == "http://artserver-backend.net/api"
    # ...and projected into the manifest's network layer like any judged endpoint
    assert any(e.url == "http://artserver-backend.net/api" for e in kb.layers.network.endpoints)
    assert any("investigate: entry=index.html" in t for t in kb.phase_trace)
    # the evidence workspace handed over was the labeled-roots value object
    assert reasoner.calls[0]["root_labels"][0] == "unpacked"
    # retired seams: the port has no plan/reflect/opine_network/identify anymore
    for retired in ("plan", "reflect", "opine_network", "identify"):
        assert not hasattr(Reasoner, retired)


@pytest.mark.asyncio
async def test_incomplete_session_retried_with_prior_report_seed(tmp_path: Path) -> None:
    """A partial/incomplete session is retried (≤ max_sessions), each retry SEEDED with the
    prior report via kb.investigation — the graceful-partial handoff."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-retry")
    partial = InvestigationReport(
        unknowns=["died mid-flight"], partial=True, complete=False, note="investigate: PARTIAL (x)"
    )
    complete = InvestigationReport(complete=True, note="investigate: session ok")
    reasoner = _RecordingReasoner([partial, complete])

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=3),
        analysis=STATIC_ANALYSIS,
    )

    assert len(reasoner.calls) == 2  # partial → one retry → complete → stop
    assert reasoner.calls[0]["prior"] is None  # first session starts blind
    assert reasoner.calls[1]["prior"] is partial  # retry seeded with the dead session's partial
    assert kb.investigation is complete


@pytest.mark.asyncio
async def test_session_cap_bounds_retries(tmp_path: Path) -> None:
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-cap")
    always_partial = InvestigationReport(partial=True, complete=False, note="investigate: PARTIAL")
    reasoner = _RecordingReasoner([always_partial])

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=2),
        analysis=STATIC_ANALYSIS,
    )

    assert len(reasoner.calls) == 2  # bounded by max_sessions, no other gating
    assert kb.status in (JobStatus.DONE, JobStatus.DONE_PARTIAL)


@pytest.mark.asyncio
async def test_permanent_error_death_fails_fast(tmp_path: Path) -> None:
    """A session that died on a PERMANENT http error (400/401/403) must NOT be retried — the next
    session would send the identical request for the identical failure. Fail fast after ONE."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-400")
    dead = InvestigationReport(
        unknowns=["died"],
        partial=True,
        complete=False,
        grounding={"died": "ModelHTTPError: status_code: 400, model_name: zkm/x"},
        note="investigate: PARTIAL (400)",
    )
    reasoner = _RecordingReasoner([dead])  # would run max_sessions times if it retried

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=3),
        analysis=STATIC_ANALYSIS,
    )

    assert len(reasoner.calls) == 1  # FAILED FAST — no retry on the deterministic 400
    assert any("permanent error" in t for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_transient_error_death_still_retries(tmp_path: Path) -> None:
    """A 429/5xx death is transient — it still retries (only 400/401/403 fail fast)."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-429")
    transient = InvestigationReport(
        partial=True,
        complete=False,
        grounding={"died": "RateLimitError: status_code: 429, model_name: zkm/x"},
        note="investigate: PARTIAL (429)",
    )
    reasoner = _RecordingReasoner([transient])

    await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=2),
        analysis=STATIC_ANALYSIS,
    )

    assert len(reasoner.calls) == 2  # transient → retried up to the cap (not failed fast)


@pytest.mark.asyncio
async def test_converged_stops_without_a_time_cap(tmp_path: Path) -> None:
    """No time cap: the loop runs until CONVERGED (a session adds no new knowledge), NOT to the
    session ceiling. A reasoner that stops producing new findings converges in a couple of passes —
    this is the headless terminator (no researcher circle-check available)."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-converge")
    flat = InvestigationReport(partial=True, complete=False, note="investigate: nothing new")
    reasoner = _RecordingReasoner([flat])

    # High ceiling: if convergence did NOT bound it, this would run 100 sessions.
    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=100),
        analysis=STATIC_ANALYSIS,
    )

    assert (
        len(reasoner.calls) == 2
    )  # session 1 records the report; session 2 adds nothing → converged
    assert any("converged" in t for t in kb.phase_trace)
    assert kb.status in (JobStatus.DONE, JobStatus.DONE_PARTIAL)


@pytest.mark.asyncio
async def test_headless_diminishing_returns_stops_a_churn(tmp_path: Path) -> None:
    """HEADLESS (no ask): a churning analyst that changes the KB slightly each session (so the
    exact-zero kb_unchanged never trips) but adds NO net-new findings must stop on DIMINISHING
    RETURNS — the runaway-session case (24 sessions / 6 h), not the session ceiling."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-churn")
    # Distinct unknowns each session -> fingerprint changes (kb_unchanged won't fire); zero findings
    # -> net-new stays below the diminishing threshold.
    churn = [
        InvestigationReport(partial=True, complete=False, unknowns=[f"q{i}"]) for i in range(50)
    ]
    reasoner = _RecordingReasoner(churn)

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=100),
        analysis=STATIC_ANALYSIS,
    )  # ask=None

    assert len(reasoner.calls) <= 3, (
        reasoner.calls
    )  # stopped early on diminishing returns, not at 100
    assert any("diminishing returns" in t for t in kb.phase_trace), kb.phase_trace


@pytest.mark.asyncio
async def test_diminishing_returns_does_not_fire_when_a_researcher_is_present(
    tmp_path: Path,
) -> None:
    """INTERACTIVE (an ask channel exists): the headless diminishing-returns terminator must NOT
    fire — the researcher governs the stop. A churn runs to the ceiling until they say stop."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-churn-interactive")
    churn = [
        InvestigationReport(partial=True, complete=False, unknowns=[f"q{i}"]) for i in range(10)
    ]
    reasoner = _RecordingReasoner(churn)

    # ask present → not headless; the circle-check is time-based (1200s) so it won't fire in this
    # instant test → the run goes to the ceiling WITHOUT a diminishing-returns stop.
    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        limits=Limits(max_sessions=3),
        host=FakeSessionHost(ask=lambda _q: None),
        analysis=STATIC_ANALYSIS,
    )

    assert (
        len(reasoner.calls) == 3
    )  # ran to the ceiling — diminishing-returns did NOT stop it early
    assert not any("diminishing returns" in t for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_report_unknowns_ride_the_kb_digest(tmp_path: Path) -> None:
    """The feedback edge: unknowns/unexplored land on kb.investigation, which the KB digest
    includes (it excludes only phase_trace/budgets) — later sessions and narration see them."""
    from autopsy.ai.pydanticai import _kb_digest

    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-digest")
    report = InvestigationReport(
        unknowns=["what builds the query string?"],
        unexplored=["assets/ left unread"],
        complete=True,
    )
    kb = await run_pipeline(
        job, reasoner=_RecordingReasoner([report]), storage=storage, analysis=STATIC_ANALYSIS
    )

    digest = _kb_digest(kb)
    assert "what builds the query string?" in digest
    assert "assets/ left unread" in digest


@pytest.mark.asyncio
async def test_stub_reasoner_runs_one_noop_session(tmp_path: Path) -> None:
    """--no-llm: the stub's empty-but-complete report ends the loop after ONE session and the
    deterministic pipeline completes untouched."""
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-stub")

    kb = await run_pipeline(job, reasoner=StubReasoner(), storage=storage, analysis=STATIC_ANALYSIS)

    assert kb.status in (JobStatus.DONE, JobStatus.DONE_PARTIAL)
    assert kb.investigation is not None and kb.investigation.complete is True
    assert any("stub reasoner" in t for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_preflight_pauses_then_resumes_over_same_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """STEP 1.5 on the async path: a flagged preflight + no confirm → run_pipeline returns EARLY
    with status AWAITING_CONFIRMATION and never runs the analyst; ``on_preflight`` still fired with
    the report. Resuming (``confirmed=True``) skips the gate and completes over the same workspace."""
    import autopsy.domain.pipeline as pipe
    from autopsy.domain.preflight import PreflightReport

    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-pf")

    flagged = PreflightReport(
        installers={"setup.exe.unpacked": "installer:nsis"},
        total_members=10,
        installer_members=8,
        needs_confirmation=True,
        message="found an installer — proceed?",
    )
    monkeypatch.setattr(pipe, "preflight", lambda kb, members: flagged)
    seen: list[PreflightReport] = []

    # First run: paused, analyst never invoked (a reasoner that would raise proves it isn't reached).
    class _BoomReasoner(Reasoner):
        async def investigate(self, *a, **k):  # type: ignore[no-untyped-def]
            raise AssertionError("analyst must not run while paused for preflight")

    paused = await run_pipeline(
        job,
        reasoner=_BoomReasoner(),
        storage=storage,
        host=FakeSessionHost(preflight_mode="async", on_preflight=seen.append),
        confirmed=False,
        analysis=STATIC_ANALYSIS,
    )
    assert paused.status == JobStatus.AWAITING_CONFIRMATION
    assert paused.investigation is None
    assert seen and seen[0].needs_confirmation is True

    # Resume: confirmed → gate skipped → the analyst runs and the pipeline completes.
    done = await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        host=FakeSessionHost(preflight_mode="async", on_preflight=seen.append),
        confirmed=True,
        analysis=STATIC_ANALYSIS,
    )
    assert done.status in (JobStatus.DONE, JobStatus.DONE_PARTIAL)
    assert done.investigation is not None


@pytest.mark.asyncio
async def test_investigation_entry_point_never_overrides_deterministic(tmp_path: Path) -> None:
    """The report's entry point is llm-fallback authority — _apply_entry_point precedence holds."""
    from autopsy.domain.model import Authority, EntryPoint
    from autopsy.domain.pipeline import _apply_entry_point

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.entry_point = EntryPoint(
        path="PLAY.exe", kind="pe", authority=Authority.DETERMINISTIC, evidence="header"
    )
    report = InvestigationReport(
        entry_point=EntryPoint(
            path="WRONG.exe", kind="x", authority=Authority.LLM_FALLBACK, evidence="guess"
        )
    )
    _apply_entry_point(kb, report)
    assert kb.entry_point.path == "PLAY.exe"  # deterministic won
