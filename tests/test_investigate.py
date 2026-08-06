"""The agentic investigator (reason.investigate) — scripted-loop, jail, grounding, partials.

All loop tests drive the REAL pydantic-ai agent with a scripted ``FunctionModel`` (no network —
``ALLOW_MODEL_REQUESTS`` is off in conftest), per the pydantic-ai testing doctrine.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.ai.investigate import run_investigation
from autopsy.ai.pydanticai import StubReasoner
from autopsy.config import Settings
from autopsy.domain.model import (
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    InvestigationReport,
    Layer,
    SourceInfo,
    Workspace,
    WorkspaceRoot,
)

pytest.importorskip("pydantic_ai")

from pydantic_ai.messages import ModelResponse, TextPart, ThinkingPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


@pytest.fixture
def evidence_ws(tmp_path: Path) -> Workspace:
    """A tiny two-root evidence workspace: unpacked members + a decompiled-analysis root."""
    unpacked = tmp_path / "unpacked"
    (unpacked / "sub").mkdir(parents=True)
    (unpacked / "index.html").write_text("<html><script src='sub/app.js'></script></html>\n")
    (unpacked / "sub" / "app.js").write_text("fetch('http://artserver-backend.net/api')\n")
    (unpacked / "blob.bin").write_bytes(b"\x00\x01binary http://bin.example.net/ping\x00")
    analysis = tmp_path / "analysis" / "director" / "m-1"
    analysis.mkdir(parents=True)
    (analysis / "movie.ls").write_text(
        'on exitFrame\n  getNetText("http://old.example/cgi")\nend\n'
    )
    # a symlink pointing OUT of the jail — every tool must refuse to follow it
    (unpacked / "evil.txt").symlink_to("/etc/passwd")
    return Workspace(
        roots=[
            WorkspaceRoot(label="unpacked", path=str(unpacked)),
            WorkspaceRoot(label="analysis", path=str(tmp_path / "analysis")),
        ]
    )


def _final(info, **overrides):
    """A ToolCallPart for the agent's final structured output."""
    args = {
        "what_it_is": "a tiny net.art page",
        "runtime": "web_html",
        "entry_point": {"path": "index.html", "kind": "html", "evidence": "script chain"},
        "components": [
            {
                "name": "index.html",
                "role": "entry",
                "evidence": ["unpacked:index.html:1"],
                "connections": ["sub/app.js"],
            }
        ],
        "endpoints": [
            {
                "value": "http://artserver-backend.net/api",
                "origin": "artwork",
                "purpose": "data",
                "member": "sub/app.js",
            }
        ],
        "unknowns": ["is the API dead?"],
        "unexplored": ["blob.bin (binary asset, judged non-defining)"],
        "fidelity_risks": ["network liveness"],
        "confidence": "high",
        "complete": True,
        "summary": "done",
    }
    args.update(overrides)
    return ToolCallPart(tool_name=info.output_tools[0].name, args=args)


# ---------------------------------------------------------------------------
# The scripted loop: tools drive → final report
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scripted_loop_produces_grounded_report(evidence_ws: Workspace) -> None:
    """A full session: navigate (list/grep/read + note) → final report, citations grounded."""
    kb = _kb()
    seen_tool_results: list[str] = []
    step = [0]

    def script(messages, info):
        # record what the model got back from its last tool call (result grounding surface)
        for m in messages:
            for part in getattr(m, "parts", []):
                content = getattr(part, "content", None)
                if content is not None:
                    seen_tool_results.append(str(content))
        step[0] += 1
        seq = [
            ToolCallPart(tool_name="list_tree", args={}),
            ToolCallPart(tool_name="grep_sources", args={"pattern": r"getNetText|fetch"}),
            ToolCallPart(tool_name="read_slice", args={"path": "unpacked:sub/app.js"}),
            ToolCallPart(tool_name="read_slice", args={"path": "analysis:director/m-1/movie.ls"}),
            ToolCallPart(
                tool_name="note_finding",
                args={
                    "kind": "endpoint",
                    "summary": "http://artserver-backend.net/api",
                    "citation": "unpacked:sub/app.js:1",
                },
            ),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        return ModelResponse(parts=[_final(info)])

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="scripted"
    )

    assert report.partial is False and report.complete is True
    assert report.what_it_is == "a tiny net.art page"
    # entry point grounded to a real member; llm-fallback authority (never deterministic)
    assert report.entry_point is not None
    assert report.entry_point.authority is Authority.LLM_FALLBACK
    # the JUDGED endpoint finding has EXACTLY the opine_network downstream shape
    dead = [f for f in report.findings if f.kind == "dead-link"]
    judged = [f for f in dead if f.detail.get("origin") == "artwork"]
    assert len(judged) == 1
    assert judged[0].layer is Layer.NETWORK
    assert judged[0].detail["url"] == "http://artserver-backend.net/api"
    assert judged[0].detail["status"] == "likely-dead"
    assert judged[0].detail["handling"] == "proxy/serve-from-archive"
    # MUST-capture safety net: the endpoint the agent READ in movie.ls but did NOT report is
    # reconciled in as observed-unjudged (a missed endpoint = an unrestorable work).
    observed = {f.detail["url"] for f in dead if f.detail.get("origin") == "observed-unjudged"}
    assert "http://old.example/cgi" in observed
    # identification + fidelity risk ride as findings too
    assert any(f.kind == "identification" for f in report.findings)
    assert any(f.kind == "fidelity_risk" for f in report.findings)
    # honest gaps are first-class
    assert report.unknowns == ["is the API dead?"]
    assert report.unexplored == ["blob.bin (binary asset, judged non-defining)"]
    # the note accumulator is preserved on the report
    assert report.notes and report.notes[0]["kind"] == "endpoint"
    # a clean high-confidence run stays HIGH (no hallucinations)
    assert report.confidence is Confidence.HIGH
    assert report.grounding["citations_hallucinated"] == []
    # the model actually saw grep hits from BOTH roots (nav tools work over the jail)
    joined = "\n".join(seen_tool_results)
    assert "unpacked:sub/app.js:1" in joined
    assert "analysis:director/m-1/movie.ls:2" in joined


@pytest.mark.asyncio
async def test_path_jail_rejects_escape_and_symlink(evidence_ws: Workspace) -> None:
    """`../` traversal and symlink escapes are refused with an error RESULT (never file bytes,
    never an exception out of the loop)."""
    kb = _kb()
    captured: list[str] = []
    step = [0]

    def script(messages, info):
        for m in messages:
            for part in getattr(m, "parts", []):
                content = getattr(part, "content", None)
                if content is not None:
                    captured.append(str(content))
        step[0] += 1
        seq = [
            ToolCallPart(tool_name="read_slice", args={"path": "../../../etc/passwd"}),
            ToolCallPart(tool_name="read_slice", args={"path": "unpacked:evil.txt"}),
            ToolCallPart(tool_name="read_slice", args={"path": "/etc/passwd"}),
            ToolCallPart(tool_name="list_tree", args={"path": "../.."}),
            ToolCallPart(tool_name="unpack", args={"member": "../../../etc/hostname"}),
            ToolCallPart(tool_name="deep_read", args={"member": "unpacked:evil.txt"}),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        return ModelResponse(parts=[_final(info, endpoints=[], components=[], entry_point=None)])

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="jail"
    )
    assert report.partial is False  # the session survived every rejected call
    joined = "\n".join(captured)
    assert "root:" not in joined  # no /etc/passwd content ever reached the model
    assert joined.count("no such workspace") >= 4


@pytest.mark.asyncio
async def test_hallucinated_citations_dropped_counted_downgraded(evidence_ws: Workspace) -> None:
    """Post-hoc grounding: fake citations are dropped from the component map, counted in
    ``grounding``, and the self-reported confidence is DOWNGRADED."""
    kb = _kb()

    def script(messages, info):
        return ModelResponse(
            parts=[
                _final(
                    info,
                    components=[
                        {
                            "name": "app.js",
                            "role": "net client",
                            "evidence": ["unpacked:sub/app.js:1", "INVENTED/file.js:99"],
                            "connections": [],
                        }
                    ],
                    confidence="high",
                )
            ]
        )

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="grounding"
    )
    assert report.components[0].evidence == ["unpacked:sub/app.js:1"]  # fake dropped
    assert report.grounding["citations_hallucinated"] == ["INVENTED/file.js:99"]
    assert report.confidence is Confidence.LOW  # 'high' + hallucination → downgraded


@pytest.mark.asyncio
async def test_step_cap_composes_partial_from_notes(evidence_ws: Workspace) -> None:
    """The ONLY loop bound is the step cap; hitting it yields a PARTIAL report composed from the
    accumulated note_finding entries — never None, never a raise (graceful-partial doctrine)."""
    kb = _kb()
    step = [0]

    def loops_forever(messages, info):
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="note_finding",
                        args={
                            "kind": "component",
                            "summary": "index.html looks like the entry",
                            "citation": "unpacked:index.html:1",
                        },
                    )
                ]
            )
        return ModelResponse(parts=[ToolCallPart(tool_name="list_tree", args={})])

    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(loops_forever),
        model_name="cap",
        step_cap=4,
    )
    assert report.partial is True and report.complete is False
    assert report.confidence is Confidence.LOW
    # the noted component survived into the composed report
    assert [c.name for c in report.components] == ["index.html looks like the entry"]
    assert report.components[0].evidence == ["unpacked:index.html:1"]
    assert any("session incomplete" in u for u in report.unknowns)
    assert "PARTIAL" in report.note


@pytest.mark.asyncio
async def test_resolve_archive_budget_caps_specialist_spawns(evidence_ws: Workspace) -> None:
    """A URL cluster must not let the analyst chain the ~180s wayback specialist until the job
    wall-clock is spent (a work with a cluster of dead academic endpoints: 5 host.example.ac.uk endpoints → hard-fail). Past _MAX_RESOLVE_ARCHIVE
    spawns the tool fast-returns a budget-spent note WITHOUT invoking the spawn."""
    from autopsy.ai.investigate import _MAX_RESOLVE_ARCHIVE

    kb = _kb()
    spawned: list[str] = []

    async def counting_spawn(endpoint: str, era: str, response_use: str) -> dict:
        spawned.append(endpoint)
        return {"archived": True, "mimetype": "text/html", "snapshot_url": "http://web/x"}

    step = [0]
    n_calls = _MAX_RESOLVE_ARCHIVE + 2  # two calls past the budget

    def script(messages, info):
        step[0] += 1
        if step[0] <= n_calls:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="resolve_archive",
                        args={"endpoint": f"http://host{step[0]}.example/p"},
                    )
                ]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="budget",
        spawn_wayback=counting_spawn,
    )
    # The spawn ran only up to the budget — the two extra calls fast-returned without spawning.
    assert len(spawned) == _MAX_RESOLVE_ARCHIVE, spawned


@pytest.mark.asyncio
async def test_resolve_archive_refused_when_network_scope_gated(evidence_ws: Workspace) -> None:
    """When the endpoint count tripped the scoping gate and no researcher has scoped it, the analyst
    must NOT auto-resolve — resolve_archive refuses without spawning the specialist."""
    kb = _kb()
    kb.network_scope_required = True
    kb.network_scoped = False
    spawned: list[str] = []

    async def counting_spawn(endpoint: str, era: str, response_use: str) -> dict:
        spawned.append(endpoint)
        return {"archived": True}

    step = [0]

    def script(messages, info):
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="resolve_archive", args={"endpoint": "http://a.example/x"}
                    )
                ]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="gated",
        spawn_wayback=counting_spawn,
    )
    assert spawned == []  # gated → the specialist was never spawned


@pytest.mark.asyncio
async def test_check_archive_triages_a_cluster_in_one_call(evidence_ws: Workspace) -> None:
    """The cheap triage tool passes the URL cluster to the injected prognosis (one CDX sweep) and
    returns the per-url verdicts to the analyst — so it resolve_archives only the promising ones."""
    kb = _kb()
    seen: list[list[str]] = []

    async def fake_prognose(urls: list[str], era: str) -> dict:
        seen.append(list(urls))
        return {"ok": True, "results": [{"url": urls[0], "likelihood": "high"}]}

    step = [0]

    def script(messages, info):
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="check_archive",
                        args={"urls": ["http://a.example/x", "http://b.example/y"], "era": "2001"},
                    )
                ]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="triage",
        prognose_archives=fake_prognose,
    )
    assert seen == [["http://a.example/x", "http://b.example/y"]]


@pytest.mark.asyncio
async def test_model_death_composes_partial(evidence_ws: Workspace) -> None:
    """A gateway/model explosion mid-session → partial report, not an exception."""
    kb = _kb()

    def dies(messages, info):
        raise ConnectionError("gateway down")

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(dies), model_name="dead"
    )
    assert report.partial is True
    assert any("gateway down" in u for u in report.unknowns)


@pytest.mark.asyncio
async def test_extraction_tools_fold_findings_into_kb(evidence_ws: Workspace) -> None:
    """deep_read invokes the injected (existing) DeepReader on a jailed member and folds its
    findings into the KB DURING the session; unavailable reader → structured 'unavailable'."""
    kb = _kb()
    seen: list[str] = []

    class _Reader:
        available = True

        async def deep_read_binary(self, target: str, kb_: IntakeReport) -> list[Finding]:
            seen.append(target)
            return [
                Finding(
                    kind="decompile",
                    layer=Layer.GUEST,
                    summary="decompiled ok",
                    evidence="fake side-car",
                    source_tool="test-reader",
                    target_path=target,
                )
            ]

    step = [0]

    def script(messages, info):
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"})]
            )
        return ModelResponse(parts=[_final(info)])

    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="x",
        deep_reader=_Reader(),
    )
    assert report.partial is False
    assert len(seen) == 1 and seen[0].endswith("blob.bin")
    assert any(f.kind == "decompile" for f in kb.findings)  # folded into the KB mid-session


@pytest.mark.asyncio
async def test_deep_read_unavailable_is_structured_not_raise(evidence_ws: Workspace) -> None:
    kb = _kb()
    captured: list[str] = []
    step = [0]

    def script(messages, info):
        for m in messages:
            for part in getattr(m, "parts", []):
                content = getattr(part, "content", None)
                if content is not None:
                    captured.append(str(content))
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"})]
            )
        return ModelResponse(parts=[_final(info)])

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="x", deep_reader=None
    )
    assert report.partial is False
    assert any("unavailable" in c for c in captured)


@pytest.mark.asyncio
async def test_prior_report_seeds_next_session_prompt(evidence_ws: Workspace) -> None:
    """kb.investigation (the prior session's report) rides into the next session's prompt —
    the session-to-session feedback edge (extend, don't restart blind)."""
    kb = _kb()
    kb.investigation = InvestigationReport(
        unknowns=["what does blob.bin do?"], unexplored=["sub/ not read"], partial=True
    )
    prompts: list[str] = []

    def script(messages, info):
        for m in messages:
            for part in getattr(m, "parts", []):
                content = getattr(part, "content", None)
                if content is not None:
                    prompts.append(str(content))
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="x"
    )
    joined = "\n".join(prompts)
    assert "PRIOR SESSION REPORT" in joined
    assert "what does blob.bin do?" in joined


@pytest.mark.asyncio
async def test_empty_workspace_yields_partial_not_crash() -> None:
    kb = _kb()
    report = await run_investigation(
        kb,
        Workspace(roots=[WorkspaceRoot(label="unpacked", path="/nonexistent-root-xyz")]),
        Settings(),
        model=None,  # never reached — no roots
        model_name="x",
    )
    assert report.partial is True
    assert any("empty evidence workspace" in u for u in report.unknowns)


# ---------------------------------------------------------------------------
# StubReasoner (the --no-llm path)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stub_reasoner_investigate_is_empty_and_complete(tmp_path: Path) -> None:
    """The stub returns an EMPTY but COMPLETE report (the session loop must not retry a stub)."""
    report = await StubReasoner().investigate(
        _kb(), Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    )
    assert isinstance(report, InvestigationReport)
    assert report.complete is True and report.partial is False
    assert report.findings == [] and report.components == []
    assert "stub" in report.note


def test_surrogate_names_scrubbed_from_prompt_and_labels(tmp_path: Path) -> None:
    """Surrogate-escaped member names (classic-Mac archives: mac-work[mac].sit) killed every
    session at the transport encode. All model-bound text must be strict UTF-8."""
    from autopsy.ai.investigate import (
        InvestigationDeps,
        _rel_label,
        _scrub_text,
        _user_prompt,
    )

    bad = "MAC-WORK\udcc4[mac]"
    assert _scrub_text(bad).encode("utf-8")  # must not raise

    unpacked = tmp_path / "unpacked"
    unpacked.mkdir()
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename=bad))
    deps = InvestigationDeps(kb=kb, roots=[("unpacked", unpacked.resolve())])
    prompt = _user_prompt(kb, deps)
    prompt.encode("utf-8")  # the classic-Mac failure mode: this raised UnicodeEncodeError
    assert "\udcc4" not in prompt

    label = _rel_label(deps, unpacked / bad)
    label.encode("utf-8")
    assert "\udcc4" not in label


# ---------------------------------------------------------------------------
# Extraction-tool contracts: manifest surfacing, repeat guard, availability, merge note
# ---------------------------------------------------------------------------


def _capture(messages, captured: list[str]) -> None:
    for m in messages:
        for part in getattr(m, "parts", []):
            content = getattr(part, "content", None)
            if content is not None:
                captured.append(str(content))


@pytest.mark.asyncio
async def test_deep_read_surfaces_produced_paths_and_repeat_returns_manifest(
    evidence_ws: Workspace,
) -> None:
    """1st deep_read: result lists the produced HOST paths (outdir/report_path). 2nd call on the
    same member: served from the existing manifest WITHOUT re-running. force=true re-runs."""
    kb = _kb()
    calls: list[str] = []

    class _Reader:
        available = True

        async def deep_read_binary(self, target: str, kb_: IntakeReport) -> list[Finding]:
            calls.append(target)
            return [
                Finding(
                    kind="decompile",
                    layer=Layer.GUEST,
                    summary="decompiled ok",
                    detail={"outdir": "/drive/analysis/x/src"},
                    evidence="fake side-car",
                    source_tool="test-reader",
                    target_path=target,
                )
            ]

    captured: list[str] = []
    step = [0]

    def script(messages, info):
        _capture(messages, captured)
        step[0] += 1
        seq = [
            ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"}),
            ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"}),
            ToolCallPart(tool_name="deep_read", args={"member": "blob.bin", "force": True}),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        return ModelResponse(parts=[_final(info)])

    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="x",
        deep_reader=_Reader(),
    )
    assert report.partial is False
    assert len(calls) == 2  # call 2 was served from the manifest; call 3 forced a re-run
    joined = "\n".join(captured)
    assert "already-read" in joined
    assert joined.count("/drive/analysis/x/src") >= 2  # produced list AND the manifest carry it


@pytest.mark.asyncio
async def test_deep_read_respects_run_graph_flag(evidence_ws: Workspace) -> None:
    """A member whose run-graph node is already ``deep_read`` is NOT re-run (the dedup flag the
    deterministic pipeline sets) — even with no manifest findings in the KB."""
    from autopsy.domain.runtime_graph import NodeRole, RunGraph

    kb = _kb()
    graph = RunGraph()
    graph.upsert("blob.bin", NodeRole.BINARY).deep_read = True
    kb.run_graph = graph
    calls: list[str] = []

    class _Reader:
        available = True

        async def deep_read_binary(self, target: str, kb_: IntakeReport) -> list[Finding]:
            calls.append(target)
            return []

    captured: list[str] = []
    step = [0]

    def script(messages, info):
        _capture(messages, captured)
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"})]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="x",
        deep_reader=_Reader(),
    )
    assert calls == []  # the graph flag alone blocks the repeat
    assert "already-read" in "\n".join(captured)


@pytest.mark.asyncio
async def test_deep_read_consults_per_runtime_availability(evidence_ws: Workspace) -> None:
    """A router whose routed runtime is down yields a structured 'unavailable: <reason>' verdict
    (reader NOT invoked); force=true still runs the reader's always-on pure-Python half."""
    kb = _kb()
    calls: list[str] = []

    class _Router:
        available = False

        def availability(self) -> dict[str, tuple[bool, str]]:
            return {"flash": (False, "container not configured")}

        def route_runtime(self, target: str, kb_: IntakeReport) -> str:
            return "flash"

        async def deep_read_binary(self, target: str, kb_: IntakeReport) -> list[Finding]:
            calls.append(target)
            return []

    captured: list[str] = []
    step = [0]

    def script(messages, info):
        _capture(messages, captured)
        step[0] += 1
        seq = [
            ToolCallPart(tool_name="deep_read", args={"member": "blob.bin"}),
            ToolCallPart(tool_name="deep_read", args={"member": "blob.bin", "force": True}),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        return ModelResponse(parts=[_final(info)])

    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="x",
        deep_reader=_Router(),
    )
    assert report.partial is False
    assert len(calls) == 1  # only the forced call reached the reader
    joined = "\n".join(captured)
    assert "unavailable" in joined and "flash: container not configured" in joined


@pytest.mark.asyncio
async def test_unpack_notes_merge_into_existing_dest(tmp_path: Path) -> None:
    """Unpacking a member whose ``.unpacked`` dir pre-exists notes the merge in the tool result."""
    import zipfile

    unpacked = tmp_path / "ws"
    unpacked.mkdir()
    with zipfile.ZipFile(unpacked / "inner.zip", "w") as zf:
        zf.writestr("payload.txt", "hello")
    (unpacked / "inner.zip.unpacked").mkdir()  # a prior extraction's dest → this run MERGES
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(unpacked))])
    kb = _kb()

    captured: list[str] = []
    step = [0]

    def script(messages, info):
        _capture(messages, captured)
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[ToolCallPart(tool_name="unpack", args={"member": "inner.zip"})]
            )
        return ModelResponse(parts=[_final(info, endpoints=[], components=[], entry_point=None)])

    report = await run_investigation(
        kb, ws, Settings(), model=FunctionModel(script), model_name="x"
    )
    assert report.partial is False
    joined = "\n".join(captured)
    assert "merged into existing .unpacked" in joined
    assert (unpacked / "inner.zip.unpacked" / "payload.txt").is_file()


def test_unreached_members_flagged_as_leads() -> None:
    """Phase 5: members with no path from the entry node surface as residual-sweep leads
    (unvisited != unimportant), and top-ranked nodes give turn-0 orientation."""
    from autopsy.ai.investigate import _deterministic_leads, _unreached_members
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    kb = _kb()
    g = RunGraph()
    g.upsert("run.exe", NodeRole.ENTRY, label="run.exe")
    g.upsert("data.txt", NodeRole.CONFIG, label="data.txt")
    g.upsert("orphan.cfg", NodeRole.CONFIG, label="orphan.cfg")
    g.link("run.exe", "data.txt", EdgeRelation.READS, evidence="ref")
    kb.run_graph = g
    unreached = _unreached_members(kb)
    assert unreached == ["orphan.cfg [config]"]
    leads = _deterministic_leads(kb)
    assert "UNREACHED by the run graph" in leads and "orphan.cfg" in leads
    assert "Top-ranked graph nodes" in leads


def test_actionable_unknowns_surface_as_leads() -> None:
    """An ACTIONABLE node (a <form action> backend, flagged by the deterministic layer) is surfaced as
    a lead instructing the analyst to characterise it inline — read its bundled source, judge
    load-bearing vs incidental, record a revival contract. The inline-characterise hook."""
    from autopsy.ai.investigate import _deterministic_leads
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    kb = _kb()
    g = RunGraph()
    g.upsert("index.html", NodeRole.ENTRY, label="index.html")
    backend = g.upsert("gettext.pl", NodeRole.DATA, label="gettext.pl")
    backend.detail.update(
        {
            "actionable": "form-submit",
            "method": "GET",
            "backend_kind": "pl",
            "source_in_bundle": True,
            "referrer": "location.html",
        }
    )
    g.link("index.html", "gettext.pl", EdgeRelation.SUBMITS, evidence="form action")
    kb.run_graph = g
    leads = _deterministic_leads(kb)
    assert "ACTIONABLE UNKNOWNS" in leads
    assert "gettext.pl" in leads and "form-submit" in leads and "source_in_bundle=True" in leads
    assert "from location.html" in leads  # referrer surfaced
    assert "record_endpoint" in leads and "REVIVAL CONTRACT" in leads


def test_manifest_round_trips_with_surrogate_names(tmp_path: Path) -> None:
    from autopsy.report.artifacts import _model_json, load_manifest, utf8_safe

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="MAC-WORK\udcc4[mac]"))
    p = tmp_path / "manifest.json"
    p.write_text(utf8_safe(_model_json(kb)))  # the REAL writer path (write_artifacts)
    loaded = load_manifest(p)
    assert loaded.job_id == "j"


def test_net_blocks_fair_does_not_let_one_source_starve_others() -> None:
    """Anti-starvation: a noisy source (a .lasm bytecode dump repeating the same http:// literal at
    many offsets) must NOT consume the whole block budget and crowd a sibling data file's endpoint
    out — round-robin gives every source a share; normalized dedup collapses the offset duplicates."""
    from autopsy.readers.net_probe import find_net_blocks_fair

    # a noisy bytecode dump: same site, many offsets — pre-normalization these look distinct
    noisy = "\n".join(f'[{i}] pushcons {i} ...... <"http://"> call' for i in range(50))
    data = 'field member text: sendNetText "http://real.example.jp/seed"'
    blocks = find_net_blocks_fair([("noise.lasm", noisy), ("movie.dir", data)], "", total_cap=6)
    sources = {b["source"] for b in blocks}
    assert "movie.dir" in sources  # the data file is NOT starved by the noisy dump
    # the 50 offset-duplicate noise blocks collapse to ~1 after normalized dedup
    assert sum(1 for b in blocks if b["source"] == "noise.lasm") <= 2


def test_network_indicator_inventory_is_complete_not_sampled(tmp_path: Path) -> None:
    """Conservation MUST: the endpoint-review inventory must list EVERY file with a network
    indicator, uncapped — a noisy file must never crowd a data file out (that would be an
    unrestorable work). The deterministic layer only counts + mandates; the agent resolves."""
    from autopsy.domain.model import Finding, Layer
    from autopsy.readers.routing import _net_probe_persisted_output

    out = tmp_path / "decompiled"
    out.mkdir()
    # a noisy script dump with dozens of code-literal http:// + a lone data file with the seed host
    (out / "noise.lasm").write_text("\n".join(f'[{i}] push <"http://"> call' for i in range(60)))
    (out / "seed.dir").write_bytes(b"\x00field: http://real.example.jp/home\x00")
    existing = [
        Finding(
            kind="decompile",
            layer=Layer.GUEST,
            summary="d",
            detail={"outdir": str(out)},
            evidence="e",
            source_tool="t",
            target_path="x.dcr",
        )
    ]
    f = _net_probe_persisted_output("x.dcr", existing)
    assert f is not None
    inv = f.detail["indicator_files"]
    # BOTH files are in the inventory — the noisy dump cannot starve the data file
    assert "seed.dir" in inv and "noise.lasm" in inv
    assert f.detail["mandate"].startswith("MUST inventory every internet endpoint")


def test_auto_capture_safety_net_records_observed_endpoints(tmp_path: Path) -> None:
    """The MUST-capture safety net: an endpoint the agent OBSERVES via read_slice/grep is recorded
    even if the model never calls note_finding (the live failure: devstral did 95 reads, 0 notes).
    A cancel/death then composes a partial that still carries the observed endpoints."""
    from autopsy.ai.investigate import InvestigationDeps, _auto_capture_endpoints

    deps = InvestigationDeps(kb=_kb(), roots=[])
    _auto_capture_endpoints(deps, "seed http://www.example.ac.jp ; noise http:// ; x", "u:cast.dir")
    urls = [n["summary"] for n in deps.notes if n.get("auto") == "observed"]
    assert urls == ["http://www.example.ac.jp"]  # real host kept, bare prefix dropped
    # a second read of the same URL does not duplicate it
    _auto_capture_endpoints(deps, "again http://www.example.ac.jp", "u:other")
    assert sum(n["summary"] == "http://www.example.ac.jp" for n in deps.notes) == 1


# ---------------------------------------------------------------------------
# Human-in-the-loop chat: ask_researcher (pull) + unsolicited guidance (push)
# ---------------------------------------------------------------------------


def _one_tool_then_final(tool_call, seen: list[str], info_holder: dict):
    """A FunctionModel script: call ONE tool on turn 1, then the final report. Records every
    tool-result the model received into ``seen`` (the surface we assert the chat rode in on)."""
    step = [0]

    def script(messages, info):
        for m in messages:
            for part in getattr(m, "parts", []):
                content = getattr(part, "content", None)
                if content is not None:
                    seen.append(str(content))
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(parts=[tool_call])
        return ModelResponse(parts=[_final(info)])

    return script


@pytest.mark.asyncio
async def test_ask_researcher_relays_the_answer(evidence_ws: Workspace) -> None:
    """ask_researcher posts the question to the blocking ``ask`` callback and hands the answer
    back to the model; the Q and the answer both survive on the report notes."""
    kb = _kb()
    asked: list[str] = []
    seen: list[str] = []

    def ask(question: str) -> str | None:
        asked.append(question)
        return "the root .exe is the Director runtime; the real work is index.html"

    script = _one_tool_then_final(
        ToolCallPart(
            tool_name="ask_researcher", args={"question": "which launcher is the artwork?"}
        ),
        seen,
        {},
    )
    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="scripted", ask=ask
    )

    assert asked and "which launcher" in asked[0]
    assert "the real work is index.html" in "\n".join(seen)  # the answer reached the model
    kinds = {n["kind"] for n in report.notes}
    assert "question" in kinds  # the question is recorded before the wait (death-proof)
    assert any("researcher answered" in str(n["summary"]) for n in report.notes)


@pytest.mark.asyncio
async def test_ask_researcher_graceful_without_a_researcher(evidence_ws: Workspace) -> None:
    """No ``ask`` wired (headless) → the tool returns a null answer with a proceed-and-flag note;
    the session still completes normally."""
    kb = _kb()
    seen: list[str] = []
    script = _one_tool_then_final(
        ToolCallPart(tool_name="ask_researcher", args={"question": "anyone there?"}), seen, {}
    )
    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="scripted"
    )
    assert "no researcher is attached" in "\n".join(seen)
    assert report.complete is True and report.partial is False


@pytest.mark.asyncio
async def test_cancel_during_ask_aborts_to_partial(evidence_ws: Workspace) -> None:
    """A cancel that lands WHILE the analyst is blocked on ask_researcher comes back as a null
    answer; the post-wait checkpoint must then raise → a graceful PARTIAL, not a slipped cancel."""
    kb = _kb()
    state = {"asked": False}

    def ask(_q: str) -> str | None:
        state["asked"] = True  # the researcher cancelled instead of answering
        return None

    def cancel() -> bool:
        return state["asked"]  # False at the tool's entry checkpoint, True after the wait

    seen: list[str] = []
    script = _one_tool_then_final(
        ToolCallPart(tool_name="ask_researcher", args={"question": "which launcher?"}), seen, {}
    )
    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        ask=ask,
        cancel=cancel,
    )
    assert report.partial is True  # cancel honoured, not finalized as a clean report
    assert "cancelled by researcher" in (report.unknowns[-1] if report.unknowns else "")


@pytest.mark.asyncio
async def test_unsolicited_guidance_rides_on_tool_results(evidence_ws: Workspace) -> None:
    """The researcher volunteers guidance mid-run; it is drained at the per-turn checkpoint and
    surfaced as ``researcher_guidance`` on the very next tool result, and recorded as a note."""
    kb = _kb()
    pending = ["ignore the installer .exe — it is the runtime, not the artwork"]

    def guidance() -> list[str]:
        out = list(pending)
        pending.clear()  # delivered once, like store.drain_guidance
        return out

    seen: list[str] = []
    script = _one_tool_then_final(ToolCallPart(tool_name="list_tree", args={}), seen, {})
    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        guidance=guidance,
    )
    assert "installer .exe" in "\n".join(seen)  # surfaced on the list_tree result
    assert any("researcher guidance" in str(n["summary"]) for n in report.notes)


@pytest.mark.asyncio
async def test_check_messages_pulls_pending_guidance(evidence_ws: Workspace) -> None:
    """The explicit pull: check_messages returns the drained guidance and clears it."""
    kb = _kb()
    pending = ["the backend was archived at web.archive.org"]

    def guidance() -> list[str]:
        out = list(pending)
        pending.clear()
        return out

    seen: list[str] = []
    script = _one_tool_then_final(ToolCallPart(tool_name="check_messages", args={}), seen, {})
    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        guidance=guidance,
    )
    assert "web.archive.org" in "\n".join(seen)
    assert any("researcher guidance" in str(n["summary"]) for n in report.notes)


# ---------------------------------------------------------------------------
# Rich activity log — the researcher sees reasoning + tool results, not just calls
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_activity_surfaces_reasoning_and_results(evidence_ws: Workspace) -> None:
    """The live activity stream carries the analyst's OWN reasoning (text/thinking parts) AND a
    result summary per tool ('→ …'), so the researcher sees what it found and why — not just the
    bare tool name. Driven through the real agent.iter loop with a scripted FunctionModel."""
    kb = _kb()
    activity: list[str] = []
    step = [0]

    def script(messages, info):
        step[0] += 1
        if step[0] == 1:
            # the analyst narrates + reasons, then greps for network calls
            return ModelResponse(
                parts=[
                    ThinkingPart(
                        content="The entry is index.html; I should trace its network calls."
                    ),
                    TextPart(content="Searching the sources for fetch/getNetText."),
                    ToolCallPart(tool_name="grep_sources", args={"pattern": "fetch|getNetText"}),
                ]
            )
        if step[0] == 2:
            return ModelResponse(
                parts=[ToolCallPart(tool_name="read_slice", args={"path": "unpacked:sub/app.js"})]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        on_activity=activity.append,
    )

    joined = "\n".join(activity)
    # the analyst's reasoning is surfaced (both the narration and the thinking chain)
    assert any(a.startswith("thinking:") for a in activity)
    assert "trace its network calls" in joined or "Searching the sources" in joined
    # tool RESULTS surface as '→ …' summaries, not just the tool name
    assert any(a.startswith("→") for a in activity)
    assert any("match(es) in" in a for a in activity)  # grep result summary
    assert any("line(s)" in a for a in activity)  # read_slice result summary
    # the human-readable action verbs are there too
    assert any("searching for" in a for a in activity)
    assert any(a.startswith("reading ") for a in activity)


@pytest.mark.asyncio
async def test_think_tool_surfaces_inner_voice(evidence_ws: Workspace) -> None:
    """The `think` tool is the GUARANTEED inner voice — models that emit no narration text still
    surface reasoning to the researcher by calling it, as a 'thinking: …' activity line."""
    kb = _kb()
    activity: list[str] = []
    step = [0]

    def script(messages, info):
        step[0] += 1
        if step[0] == 1:
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="think",
                        args={
                            "thought": "The .dcr is afterburned; I'll try deep_read then fall back to strings."
                        },
                    )
                ]
            )
        return ModelResponse(parts=[_final(info)])

    await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        on_activity=activity.append,
    )
    think_lines = [a for a in activity if a.startswith("thinking:")]
    assert think_lines, "the think tool must emit a 'thinking:' activity line"
    assert "afterburned" in think_lines[0]


@pytest.mark.asyncio
async def test_resolve_archive_spawns_specialist_and_records(evidence_ws: Workspace) -> None:
    """The resolve_archive tool spawns the wayback specialist (spawn_wayback), hands its ground-truth
    verdict back to the model, and records it on the notes (revival is conservation-critical)."""
    kb = _kb()
    spawned: list[tuple] = []
    seen: list[str] = []

    async def spawn_wayback(endpoint, era, response_use):
        spawned.append((endpoint, era, response_use))
        return {
            "archived": True,
            "mimetype": "text/html",
            "snapshot_url": "https://web.archive.org/web/2002id_/http://idd.example",
            "revival": "serve the 2002 HTML capture",
        }

    script = _one_tool_then_final(
        ToolCallPart(
            tool_name="resolve_archive",
            args={
                "endpoint": "http://idd.example",
                "era": "2002",
                "response_use": "displayed as HTML",
            },
        ),
        seen,
        {},
    )
    report = await run_investigation(
        kb,
        evidence_ws,
        Settings(),
        model=FunctionModel(script),
        model_name="scripted",
        spawn_wayback=spawn_wayback,
    )
    assert spawned == [("http://idd.example", "2002", "displayed as HTML")]
    assert "serve the 2002 HTML capture" in "\n".join(seen)  # the verdict reached the model
    assert any("archive[http://idd.example]" in str(n["summary"]) for n in report.notes)


@pytest.mark.asyncio
async def test_resolve_archive_graceful_without_backend(evidence_ws: Workspace) -> None:
    """No wayback backend → the tool returns a fall-back-to-inference note, session completes."""
    kb = _kb()
    seen: list[str] = []
    script = _one_tool_then_final(
        ToolCallPart(tool_name="resolve_archive", args={"endpoint": "http://x"}), seen, {}
    )
    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(script), model_name="scripted"
    )
    assert "no archive backend" in "\n".join(seen)
    assert report.complete is True


def test_self_eval_notice_fires_per_window_and_escalates() -> None:
    """The within-session self-check fires once per _SELF_EVAL_EVERY window and escalates to
    'FINALIZE NOW' when the window added few findings (re-treading) — the sample-work 45-min-session fix."""
    from autopsy.ai.investigate import _SELF_EVAL_EVERY, InvestigationDeps, _self_eval_notice
    from autopsy.domain.model import IntakeReport, SourceInfo

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    deps = InvestigationDeps(kb=kb, roots=[])

    deps.tool_calls = _SELF_EVAL_EVERY - 1
    assert _self_eval_notice(deps) is None  # not yet due

    # first window, lots of new findings -> base notice, NOT escalated
    deps.tool_calls = _SELF_EVAL_EVERY
    deps.notes = [{"kind": "component", "summary": f"c{i}", "citation": ""} for i in range(20)]
    n1 = _self_eval_notice(deps)
    assert n1 and "FINALIZE" in n1 and "FINALIZE NOW" not in n1
    assert _self_eval_notice(deps) is None  # same window -> dedup

    # next window, only 2 new findings -> escalated
    deps.tool_calls = _SELF_EVAL_EVERY * 2
    deps.notes = [*deps.notes, {"kind": "note", "summary": "x"}, {"kind": "note", "summary": "y"}]
    n2 = _self_eval_notice(deps)
    assert n2 and "FINALIZE NOW" in n2


@pytest.mark.asyncio
async def test_no_tool_churn_terminates_and_partials(evidence_ws: Workspace) -> None:
    """A weak model that emits TEXT instead of tool calls loops with ZERO tools executing (the
    gemini-flash / qwen churn: 278 / 122 calls live). The idle-node detector must BREAK it — the run
    terminates with a partial instead of running forever. No finalize model → falls to the partial."""
    kb = _kb()

    def churn(messages, info):
        return ModelResponse(
            parts=[TextPart("This work reaches many endpoints — which should I pursue?")]
        )

    report = await run_investigation(
        kb, evidence_ws, Settings(), model=FunctionModel(churn), model_name="churn"
    )
    assert report.partial  # it broke out, did not hang


# ---------------------------------------------------------------------------
# A1 — line-range citation grounding (interval overlap vs lines actually read)
# ---------------------------------------------------------------------------


def test_citation_line_range_overlap(tmp_path: Path) -> None:
    """A cited ``path:line[-range]`` must overlap a window the analyst actually read — but ONLY once we
    have positive read evidence for that file. Anchor-only cites and never-read files are unaffected."""
    from autopsy.ai.investigate import InvestigationDeps, _citation_valid, _resolve_jailed

    root = tmp_path / "unpacked"
    root.mkdir()
    (root / "app.js").write_text("\n".join(f"line{i}" for i in range(1, 101)) + "\n")
    (root / "other.js").write_text("x\n")
    deps = InvestigationDeps(kb=_kb(), roots=[("unpacked", root.resolve())])
    ids: set[str] = set()

    # simulate having read lines 1..40 of app.js (as read_slice/grep would record)
    resolved = _resolve_jailed(deps, "unpacked:app.js")
    assert resolved is not None
    deps.reads_seen[str(resolved)] = [(1, 40)]

    # in-window ranges accepted (single line and span)
    assert _citation_valid(deps, "unpacked:app.js:40", ids)
    assert _citation_valid(deps, "unpacked:app.js:10-20", ids)
    assert _citation_valid(deps, "unpacked:app.js:30-60", ids)  # partial overlap still counts

    # out-of-window ranges rejected — a real file, a fabricated locator
    assert not _citation_valid(deps, "unpacked:app.js:41", ids)
    assert not _citation_valid(deps, "unpacked:app.js:500-520", ids)

    # anchor-only cite (no line suffix) unaffected — still grounded
    assert _citation_valid(deps, "unpacked:app.js", ids)

    # a file with NO read evidence: a ranged cite stays valid (backward-compatible)
    assert _citation_valid(deps, "unpacked:other.js:999", ids)

    # an invented file never grounds, range or not (unchanged hallucination contract)
    assert not _citation_valid(deps, "unpacked:ghost.js:5", ids)


@pytest.mark.asyncio
async def test_read_slice_records_window_and_out_of_window_cite_dropped(tmp_path: Path) -> None:
    """End-to-end: read_slice records the slice it returned; a component cite into an UNREAD region of
    that same real file is dropped as a fabricated locator, while the in-window cite survives."""
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir()
    body = "".join(f"const x{i} = {i}\n" for i in range(1, 61)) + "fetch('http://x.example/api')\n"
    (unpacked / "app.js").write_text(body)  # 61 lines; the fetch is the last
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(unpacked))])
    step = [0]

    def script(messages, info):
        step[0] += 1
        if (
            step[0] == 1
        ):  # read only the head — a small byte cap keeps the window to the first lines
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        tool_name="read_slice", args={"path": "unpacked:app.js", "max_bytes": 60}
                    )
                ]
            )
        return ModelResponse(
            parts=[
                _final(
                    info,
                    components=[
                        {
                            "name": "app.js",
                            "role": "entry",
                            "evidence": [
                                "unpacked:app.js:2",
                                "unpacked:app.js:61",
                            ],  # :2 read, :61 never read
                            "connections": [],
                        }
                    ],
                    endpoints=[],
                )
            ]
        )

    report = await run_investigation(
        _kb(), ws, Settings(), model=FunctionModel(script), model_name="scripted"
    )
    hallucinated = report.grounding["citations_hallucinated"]
    assert "unpacked:app.js:61" in hallucinated  # out-of-window locator into a real file → dropped
    assert "unpacked:app.js:2" not in hallucinated  # in-window locator → kept
    assert report.grounding["citations_valid"] >= 1


# ---------------------------------------------------------------------------
# A3 — plan-switch on stall (route to falsification/HITL before force-finalize)
# ---------------------------------------------------------------------------


def _trip_window(deps, i):
    """Advance to self-check window ``i`` and fire the check (each window adds no new yield → stall)."""
    from autopsy.ai.investigate import _SELF_EVAL_EVERY, _self_eval_notice

    deps.tool_calls = _SELF_EVAL_EVERY * i
    return _self_eval_notice(deps)


def test_stall_routes_to_hitl_then_finalizes() -> None:
    """When the loop detector trips, the analyst first asks the human to redirect (plan switch, no
    finalize); once the bounded reroute budget is spent, a further stall force-finalizes as before."""
    from autopsy.ai.investigate import InvestigationDeps
    from autopsy.domain.model import IntakeReport, SourceInfo

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return "focus on the serial handshake, not the installer"

    deps = InvestigationDeps(kb=kb, roots=[], ask=ask)

    # three stall windows → the breaker trips and REROUTES to the human (not finalize)
    _trip_window(deps, 1)
    _trip_window(deps, 2)
    notice = _trip_window(deps, 3)
    assert asked  # the human was consulted
    assert deps.force_finalize is False  # rerouted, NOT finalized
    assert deps.stall_windows == 0  # loop detector reset for the new direction
    assert deps.stall_reroutes == 1
    assert notice and "redirected" in notice
    # the redirect rides as guidance + a finding
    assert any("serial handshake" in n.get("summary", "") for n in deps.notes)

    # a second stall, reroute budget now spent → force-finalize as before
    _trip_window(deps, 4)
    _trip_window(deps, 5)
    _trip_window(deps, 6)
    assert deps.force_finalize is True


def test_stall_prefers_falsification_over_hitl() -> None:
    """The falsification (Tier-B1) seam takes precedence over the human ask when a backend is present."""
    from autopsy.ai.investigate import InvestigationDeps
    from autopsy.domain.model import IntakeReport, SourceInfo

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    asked: list[str] = []
    deps = InvestigationDeps(
        kb=kb,
        roots=[],
        falsify=lambda h: f"refuted: {h or 'claim'} not observed at runtime",
        ask=lambda q: asked.append(q) or "should not be reached",
    )
    deps.notes = [{"kind": "note", "summary": "endpoint X is live", "citation": "u:x"}]

    _trip_window(deps, 1)
    _trip_window(deps, 2)
    _trip_window(deps, 3)
    assert deps.force_finalize is False  # the falsification reroute prevented finalize
    assert asked == []  # human NOT asked — falsification took precedence
    assert any("falsification: refuted" in n.get("summary", "") for n in deps.notes)


def test_stall_finalizes_when_no_reroute_available() -> None:
    """Headless (no falsify, no ask): behavior is exactly as before — the stall force-finalizes."""
    from autopsy.ai.investigate import InvestigationDeps
    from autopsy.domain.model import IntakeReport, SourceInfo

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    deps = InvestigationDeps(kb=kb, roots=[])
    _trip_window(deps, 1)
    _trip_window(deps, 2)
    _trip_window(deps, 3)
    assert deps.force_finalize is True
    assert deps.stall_reroutes == 0


@pytest.mark.asyncio
async def test_think_only_loop_terminates_without_step_cap(evidence_ws: Workspace) -> None:
    """LOOP-TERMINATION (bug 3): a model churning purely on the no-yield reflective tool ``think``
    still bumps ``tool_calls`` every turn — pre-fix the idle detector keyed on ``tool_calls`` and so
    reset every turn, and with the default unlimited request_limit (step_cap=None) the run looped
    FOREVER. The idle detector now keys on ``progress_calls`` (which think/check_messages do NOT
    advance), so a think-only loop is recognised as non-progress and force-finalizes to a partial.
    The wait_for guard turns a regression (infinite loop) into a fast failure instead of a hang."""
    import asyncio

    kb = _kb()
    calls = [0]

    def think_forever(messages, info):
        calls[0] += 1
        return ModelResponse(
            parts=[
                ToolCallPart(tool_name="think", args={"thought": f"still pondering #{calls[0]}"})
            ]
        )

    report = await asyncio.wait_for(
        run_investigation(
            kb,
            evidence_ws,
            Settings(),
            model=FunctionModel(think_forever),
            model_name="churn",
            # NO step_cap → request_limit is unlimited; only the idle/stall detector can end it.
        ),
        timeout=30,
    )
    assert report.partial is True and report.complete is False
    assert "loop detected" in report.note  # the churn/loop backstop fired, not a step cap
    # It stopped well before any absurd count — the idle backstop, not a runaway.
    from autopsy.ai.investigate import _MAX_IDLE_NODES

    assert calls[0] < _MAX_IDLE_NODES + 20
