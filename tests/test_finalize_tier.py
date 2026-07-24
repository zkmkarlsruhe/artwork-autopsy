"""LAYER 3 — the FINALIZE tier: after the explorer gathers evidence, a dedicated (big/thinking) model
synthesizes the definitive verdict in one tool-free shot. The finalizer's verdict supersedes the
explorer's draft; if the finalize call fails, the run falls back to the explorer's output (never
empty-handed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.config import Settings
from autopsy.domain.model import IntakeReport, SourceInfo, Workspace, WorkspaceRoot
from autopsy.reason.investigate import run_investigation

pytest.importorskip("pydantic_ai")

from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import FunctionModel


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "index.html").write_text("<html>hi</html>\n")
    return Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(unpacked))])


def _final(info, **overrides):
    args = {
        "what_it_is": "draft",
        "runtime": "web_html",
        "entry_point": {"path": "index.html", "kind": "html", "evidence": "x"},
        "components": [],
        "endpoints": [],
        "unknowns": [],
        "unexplored": [],
        "fidelity_risks": [],
        "confidence": "medium",
        "complete": True,
        "summary": "s",
    }
    args.update(overrides)
    return ToolCallPart(tool_name=info.output_tools[0].name, args=args)


def _idents(report):
    return [f for f in report.findings if f.kind == "identification"]


@pytest.mark.asyncio
async def test_finalizer_verdict_supersedes_explorer_draft(ws: Workspace) -> None:
    def explore(messages, info):
        return ModelResponse(parts=[_final(info, what_it_is="EXPLORER draft verdict")])

    def finalize(messages, info):
        return ModelResponse(parts=[_final(info, what_it_is="FINALIZER authoritative verdict")])

    report = await run_investigation(
        _kb(),
        ws,
        Settings(),
        model=FunctionModel(explore),
        finalize_model=FunctionModel(finalize),
        model_name="explore",
        finalize_model_name="finalize",
    )
    idents = _idents(report)
    assert idents, "no identification finding produced"
    assert "FINALIZER" in idents[0].summary
    assert not any("EXPLORER" in f.summary for f in idents)


@pytest.mark.asyncio
async def test_finalize_failure_falls_back_to_explorer(ws: Workspace) -> None:
    def explore(messages, info):
        return ModelResponse(parts=[_final(info, what_it_is="EXPLORER fallback verdict")])

    def finalize(messages, info):
        raise RuntimeError("finalize model unreachable")

    report = await run_investigation(
        _kb(),
        ws,
        Settings(),
        model=FunctionModel(explore),
        finalize_model=FunctionModel(finalize),
        model_name="explore",
        finalize_model_name="finalize",
    )
    idents = _idents(report)
    assert idents and "EXPLORER" in idents[0].summary  # finalize died → explorer's verdict stands


@pytest.mark.asyncio
async def test_no_finalize_model_uses_explorer_output(ws: Workspace) -> None:
    """Back-compat: finalize_model=None (the default) keeps the pre-layer behaviour."""

    def explore(messages, info):
        return ModelResponse(parts=[_final(info, what_it_is="EXPLORER only verdict")])

    report = await run_investigation(
        _kb(), ws, Settings(), model=FunctionModel(explore), model_name="explore"
    )
    assert _idents(report) and "EXPLORER" in _idents(report)[0].summary
