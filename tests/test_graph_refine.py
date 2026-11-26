"""The structural cartographer (reason.graph_refine): grounded flow-graph authoring over the
deterministic skeleton. Drives the REAL pydantic-ai agent with a scripted FunctionModel."""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.ai.graph_refine import run_graph_refinement
from autopsy.config import Settings
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    IntakeReport,
    SourceInfo,
    Workspace,
    WorkspaceRoot,
)
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

pytest.importorskip("pydantic_ai")

from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import FunctionModel


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    # two roots, as the real evidence workspace has them: the unpacked members (primary → bare ids)
    # and the decompiled analysis tree (secondary → label:rel ids)
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "PLAY.exe").write_bytes(b"MZ projector")
    (unpacked / "movie.dcr").write_bytes(b"\x00afterburned cast")
    analysis = tmp_path / "analysis"
    (analysis / "director").mkdir(parents=True)
    (analysis / "director" / "script.ls").write_text('getNetText("http://art.example/api")\n')
    return Workspace(
        roots=[
            WorkspaceRoot(label="unpacked", path=str(unpacked)),
            WorkspaceRoot(label="analysis", path=str(analysis)),
        ]
    )


def _kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.sit"))
    kb.entry_point = EntryPoint(
        path="PLAY.exe",
        kind="director-projector",
        authority=Authority.DETERMINISTIC,
        evidence="PE",
        confidence=Confidence.HIGH,
    )
    # a deterministic skeleton with the synthetic __work__ node + containment-only edges
    g = RunGraph()
    g.upsert("PLAY.exe", NodeRole.ENTRY, label="PLAY.exe")
    g.upsert("__work__", NodeRole.ARCHIVE, label="(the work)")
    g.link("PLAY.exe", "__work__", EdgeRelation.ENTRY_OF)
    g.upsert("movie.dcr", NodeRole.ASSET, label="movie.dcr")
    kb.run_graph = g
    return kb


@pytest.mark.asyncio
async def test_cartographer_grounds_flow_and_drops_work_and_invented(ws: Workspace) -> None:
    kb = _kb()
    step = [0]

    def script(messages, info):
        step[0] += 1
        seq = [
            # map a real component (grounded)
            ToolCallPart(tool_name="map_node", args={"id": "unpacked:movie.dcr", "role": "asset"}),
            # map a decompiled-output node (grounded, analysis tree)
            ToolCallPart(
                tool_name="map_node", args={"id": "analysis:director/script.ls", "role": "data"}
            ),
            # an INVENTED node (must be dropped)
            ToolCallPart(tool_name="map_node", args={"id": "unpacked:ghost.xyz", "role": "data"}),
            # the flow: entry loads the cast, cast's script runs
            ToolCallPart(
                tool_name="map_flow",
                args={"src": "unpacked:PLAY.exe", "dst": "unpacked:movie.dcr", "relation": "reads"},
            ),
            ToolCallPart(
                tool_name="map_flow",
                args={
                    "src": "unpacked:movie.dcr",
                    "dst": "analysis:director/script.ls",
                    "relation": "reads",
                },
            ),
            # the endpoint the script fetches, reached from the script
            ToolCallPart(
                tool_name="map_endpoint",
                args={
                    "value": "http://art.example/api",
                    "reached_from": "analysis:director/script.ls",
                },
            ),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="mapped the flow")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))

    ids = {n.id for n in graph.nodes}
    # the synthetic node is gone
    assert "__work__" not in ids
    # real components are nodes (bare ids, merged with the skeleton)
    assert "PLAY.exe" in ids and "movie.dcr" in ids
    # the decompiled-tree node kept its label:rel form (new node the skeleton never had)
    assert "analysis:director/script.ls" in ids
    # the invented node was DROPPED (never entered the graph)
    assert not any("ghost" in i for i in ids)
    # the endpoint is a network node
    net = [n for n in graph.nodes if n.role is NodeRole.NETWORK]
    assert [n.id for n in net] == ["http://art.example/api"]
    # the FLOW edges exist: entry -reads-> cast -reads-> script -connects-> endpoint
    edges = {(e.src, e.relation.value, e.dst) for e in graph.edges}
    assert ("PLAY.exe", "reads", "movie.dcr") in edges
    assert ("movie.dcr", "reads", "analysis:director/script.ls") in edges
    assert ("analysis:director/script.ls", "connects", "http://art.example/api") in edges
    # the entry-of __work__ edge is gone
    assert not any(d == "__work__" for _, _, d in edges)


@pytest.mark.asyncio
async def test_map_endpoint_drops_junk(ws: Workspace) -> None:
    # bare scheme, truncated prefix, and a Lingo expression are NOT endpoints — must be dropped;
    # so is a well-formed host no file of the work names (a runtime's catalog download host)
    Path(ws.roots[0].path, "links.txt").write_text("see http://REAL.example/x\n")
    Path(ws.roots[0].path, "app.bin").write_bytes("http://wide.example/".encode("utf-16-le"))
    kb = _kb()
    step = [0]

    def script(messages, info):
        step[0] += 1
        seq = [
            ToolCallPart(tool_name="map_endpoint", args={"value": "http://"}),
            ToolCallPart(tool_name="map_endpoint", args={"value": "http://www..."}),
            ToolCallPart(tool_name="map_endpoint", args={"value": 'member("URL2").text'}),
            ToolCallPart(tool_name="map_endpoint", args={"value": "http://real.example/x"}),
            ToolCallPart(tool_name="map_endpoint", args={"value": "http://dl.runtime.example"}),
            ToolCallPart(tool_name="map_endpoint", args={"value": "http://wide.example/"}),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="done")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))
    net = {n.id for n in graph.nodes if n.role is NodeRole.NETWORK}
    # the endpoints the work's files name survive (a Windows binary's wide string too)
    assert net == {"http://real.example/x", "http://wide.example/"}


@pytest.mark.asyncio
async def test_cartographer_keeps_skeleton_on_empty_run(ws: Workspace) -> None:
    # a model that maps nothing → the deterministic skeleton (minus __work__) is preserved
    kb = _kb()

    def script(messages, info):
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="nothing to add")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))
    ids = {n.id for n in graph.nodes}
    assert "PLAY.exe" in ids and "movie.dcr" in ids  # skeleton preserved
    assert "__work__" not in ids  # synthetic node still dropped


@pytest.mark.asyncio
async def test_reconciliation_convergent_divergent_absent(tmp_path: Path) -> None:
    """A2 reflexion diff: the analyst re-maps one deterministic edge (convergent), adds one the
    skeleton never had (divergent), and leaves one deterministic edge unexplained (absent)."""
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "PLAY.exe").write_bytes(b"MZ projector")
    (unpacked / "movie.dcr").write_bytes(b"\x00afterburned cast")
    (unpacked / "config.txt").write_text("res=1024x768\n")
    analysis = tmp_path / "analysis"
    (analysis / "director").mkdir(parents=True)
    (analysis / "director" / "script.ls").write_text('getNetText("http://art.example/api")\n')
    ws = Workspace(
        roots=[
            WorkspaceRoot(label="unpacked", path=str(unpacked)),
            WorkspaceRoot(label="analysis", path=str(analysis)),
        ]
    )

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.sit"))
    g = RunGraph()
    g.upsert("PLAY.exe", NodeRole.ENTRY, label="PLAY.exe")
    g.upsert("movie.dcr", NodeRole.ASSET, label="movie.dcr")
    g.upsert("config.txt", NodeRole.DATA, label="config.txt")
    g.link("PLAY.exe", "movie.dcr", EdgeRelation.READS)  # analyst WILL re-map → convergent
    g.link("PLAY.exe", "config.txt", EdgeRelation.CONTAINS)  # analyst leaves alone → absent
    kb.run_graph = g

    step = [0]

    def script(messages, info):
        step[0] += 1
        seq = [
            # re-trace the deterministic read (convergent)
            ToolCallPart(
                tool_name="map_flow",
                args={"src": "unpacked:PLAY.exe", "dst": "unpacked:movie.dcr", "relation": "reads"},
            ),
            # a flow the skeleton never had (divergent — deep inference to audit)
            ToolCallPart(
                tool_name="map_flow",
                args={
                    "src": "unpacked:movie.dcr",
                    "dst": "analysis:director/script.ls",
                    "relation": "reads",
                },
            ),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="mapped")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))

    rec = graph.reconciliation
    assert rec is not None
    assert rec.convergent == ["PLAY.exe -reads-> movie.dcr"]
    assert rec.divergent == ["movie.dcr -reads-> analysis:director/script.ls"]
    assert rec.absent == ["PLAY.exe -contains-> config.txt"]


@pytest.mark.asyncio
async def test_reconciliation_empty_when_analyst_maps_nothing(tmp_path: Path) -> None:
    """No overlay edges → every deterministic edge is absent, nothing convergent/divergent."""
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "PLAY.exe").write_bytes(b"MZ")
    (unpacked / "movie.dcr").write_bytes(b"\x00")
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(unpacked))])
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.sit"))
    g = RunGraph()
    g.upsert("PLAY.exe", NodeRole.ENTRY)
    g.upsert("movie.dcr", NodeRole.ASSET)
    g.link("PLAY.exe", "movie.dcr", EdgeRelation.READS)
    kb.run_graph = g

    def script(messages, info):
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="nothing")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))
    rec = graph.reconciliation
    assert rec is not None
    assert rec.convergent == [] and rec.divergent == []
    assert rec.absent == ["PLAY.exe -reads-> movie.dcr"]


@pytest.mark.asyncio
async def test_map_endpoint_links_only_a_referrer_that_writes_the_address(ws: Workspace) -> None:
    # the model attributes the address to a file that never writes it: the endpoint stays, the
    # edge does not (an edge from a source file would class the address as a fetch in its code)
    kb = _kb()
    step = [0]

    def script(messages, info):
        step[0] += 1
        seq = [
            ToolCallPart(
                tool_name="map_endpoint",
                args={"value": "http://art.example/api", "reached_from": "PLAY.exe"},
            ),
            ToolCallPart(
                tool_name="map_endpoint",
                args={
                    "value": "http://art.example/api",
                    "reached_from": "analysis:director/script.ls",
                },
            ),
        ]
        if step[0] <= len(seq):
            return ModelResponse(parts=[seq[step[0] - 1]])
        from pydantic_ai.messages import TextPart

        return ModelResponse(parts=[TextPart(content="done")])

    graph = await run_graph_refinement(kb, ws, Settings(), model=FunctionModel(script))
    srcs = {e.src for e in graph.edges if e.dst == "http://art.example/api"}
    assert srcs == {"analysis:director/script.ls"}
