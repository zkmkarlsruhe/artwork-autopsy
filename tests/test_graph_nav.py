"""Graph-navigation identifier (reason.graph_nav) — deterministic scoring + graceful degradation.

The agentic LLM loop itself is exercised in the POC sweep against the live gateway; here we pin the
parts that must hold WITHOUT a network: the deterministic entry-candidate scorer (slice #25) and the
degrade-to-None contract (charter: the LLM path never crashes the pipeline)."""

from __future__ import annotations

from pathlib import Path

from autopsy.config import Settings
from autopsy.domain.model import IntakeReport
from autopsy.domain.runtime_graph import (
    EdgeRelation,
    GraphEdge,
    GraphNode,
    NodeRole,
    RunGraph,
)
from autopsy.reason import graph_nav


def _graph() -> RunGraph:
    """A tiny graph: an entry .exe that reads a config, plus a bundled runtime dll and an endpoint."""
    return RunGraph(
        nodes=[
            GraphNode(id="PLAY.exe", role=NodeRole.ENTRY, rank=0.4, confidence_tier=1),
            GraphNode(id="params.txt", role=NodeRole.CONFIG, rank=0.1),
            GraphNode(id="runtime/qtml.dll", role=NodeRole.RUNTIME, rank=0.2),
            GraphNode(id="http://192.168.122.1/", role=NodeRole.NETWORK, rank=0.05),
        ],
        edges=[
            GraphEdge(src="PLAY.exe", dst="params.txt", relation=EdgeRelation.READS),
            GraphEdge(src="PLAY.exe", dst="runtime/qtml.dll", relation=EdgeRelation.IMPORTS),
            GraphEdge(
                src="params.txt", dst="http://192.168.122.1/", relation=EdgeRelation.CONNECTS
            ),
        ],
    )


def test_score_entry_candidates_ranks_entry_first() -> None:
    cands = graph_nav.score_entry_candidates(_graph())
    assert cands, "expected at least one candidate"
    # the intrinsic tier-1 entry with in-degree 0 must outrank the imported runtime dll
    assert cands[0]["id"] == "PLAY.exe"
    top = cands[0]
    assert "intrinsic-entry(+4)" in top["signals"]
    assert "in-degree-0(+3)" in top["signals"]
    ids = [c["id"] for c in cands]
    # network endpoints are never launch candidates
    assert "http://192.168.122.1/" not in ids


def test_score_entry_candidates_downweights_imported_runtime() -> None:
    cands = {c["id"]: c["score"] for c in graph_nav.score_entry_candidates(_graph())}
    # a RUNTIME dep is neither launchable nor intrinsic-entry — it must not out-score the real entry
    assert cands["PLAY.exe"] > cands.get("runtime/qtml.dll", 0)


def test_score_entry_candidates_excludes_synthetic_and_runtime_tag() -> None:
    """The synthetic __work__ bundle sink (role ARCHIVE) and a runtime-tagged imported dll must NOT
    surface as candidates (codex P1/P2): __work__ can't be launched; detail.runtime marks a dep."""
    g = RunGraph(
        nodes=[
            GraphNode(id="APP.exe", role=NodeRole.ENTRY, confidence_tier=1),
            GraphNode(id="__work__", role=NodeRole.ARCHIVE, label="(the work)"),
            GraphNode(id="qtmlclient.dll", role=NodeRole.RUNTIME, detail={"runtime": "quicktime"}),
        ],
        edges=[GraphEdge(src="APP.exe", dst="qtmlclient.dll", relation=EdgeRelation.IMPORTS)],
    )
    ids = [c["id"] for c in graph_nav.score_entry_candidates(g)]
    assert "__work__" not in ids
    # the runtime-tagged dll must not get the intrinsic-entry(+4) boost → below the >=4 cutoff
    assert "qtmlclient.dll" not in ids
    assert ids == ["APP.exe"]


def test_match_citation_tolerates_verbose_formatting() -> None:
    """A citation grounds if it resolves to a real node even when the model wrote it verbosely — only
    a citation anchoring to NO node is a hallucination (the general grounding contract)."""
    ids = {"PLAY.exe", "assets/main.dcr", "http://192.168.122.1/"}
    assert graph_nav.match_citation("PLAY.exe", ids) == "PLAY.exe"  # bare
    assert (
        graph_nav.match_citation("PLAY.exe get_node: gui deterministic", ids) == "PLAY.exe"
    )  # leading token
    assert (
        graph_nav.match_citation("read_member of assets/main.dcr showed RIFX", ids)
        == "assets/main.dcr"
    )  # substring
    assert (
        graph_nav.match_citation("some.dll version 7.1 (invented)", ids) is None
    )  # genuine hallucination


def test_identify_returns_none_on_empty_graph(tmp_path: Path, empty_kb: IntakeReport) -> None:
    empty_kb.run_graph = RunGraph()  # no nodes → nothing to navigate
    assert graph_nav.identify(empty_kb, tmp_path, Settings()) is None


def test_identify_degrades_when_gateway_unreachable(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A bogus base_url must degrade to None (kept deterministic verdict), never raise (charter)."""
    kb = empty_kb
    kb.run_graph = _graph()
    s = Settings()
    s.llm.base_url = "http://127.0.0.1:9/v1"  # nothing listens → connection refused
    s.llm.api_key = "sk-test"
    assert graph_nav.identify(kb, tmp_path, s, model="test-model") is None
