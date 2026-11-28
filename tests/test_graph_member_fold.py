"""Run-graph sidecar folding + the node budget's ledger: an AppleDouble ``._name`` sidecar folds into
its data fork's node (losslessly — the node lists it and its strings are that member's references),
and the node budget records what it still leaves out by kind.

Synthetic ``*.unpacked/`` trees only.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph import build_run_graph
from autopsy.domain.graph_dot import _MAX_NODES, _select_run_nodes
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import Authority, EntryPoint, IntakeReport, SourceInfo
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph


def _kb(entry: str | None = None) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    if entry:
        kb.entry_point = EntryPoint(
            path=entry, kind="app", authority=Authority.DETERMINISTIC, evidence="e"
        )
    return kb


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "a.zip.unpacked"
    root.mkdir()
    return root


def test_sidecar_folds_into_its_data_fork_and_its_strings_are_scanned(tmp_path: Path) -> None:
    root = _root(tmp_path)
    (root / "movie.dat").write_bytes(b"\x00\x01data")
    (root / "._movie.dat").write_bytes(b"\x00\x05\x16\x07 links to sounds.aif here")
    (root / "sounds.aif").write_bytes(b"FORM....AIFF")
    (root / "._orphan").write_bytes(b"sidecar without a data fork")

    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    ids = {n.id for n in graph.nodes}
    assert "._movie.dat" not in ids
    assert "._orphan" in ids  # no data fork to fold into: stays its own node
    movie = graph.get("movie.dat")
    assert movie is not None and movie.detail["folded"] == ["._movie.dat"]
    # the resource fork's file-name string is the data fork's reference
    assert any(
        e.src == "movie.dat" and e.dst == "sounds.aif" and e.relation is EdgeRelation.READS
        for e in graph.edges
    )
    # a finding naming the sidecar resolves to the node that stands for it
    assert graph.member_aliases() == {"._movie.dat": "movie.dat"}
    midx = MemberIndex([n.id for n in graph.nodes], aliases=graph.member_aliases())
    assert midx.resolve("._movie.dat") == "movie.dat"


def test_node_budget_records_what_it_leaves_out_by_kind(tmp_path: Path) -> None:
    root = _root(tmp_path)
    (root / "deep").mkdir()
    for i in range(6):
        (root / "deep" / f"s{i}.aif").write_bytes(f"sound {i}".encode())
        (root / "deep" / f"._s{i}.aif").write_bytes(f"fork {i}".encode())
    (root / "entry.txt").write_text("x")

    graph = build_run_graph(
        _kb(entry="entry.txt"), tmp_path, node_budget=3, analysis=STATIC_ANALYSIS
    )
    ids = {n.id for n in graph.nodes}
    assert "entry.txt" in ids
    assert not any("._" in i for i in ids)
    # 4 of 6 sounds dropped, each with its sidecar: 8 members, under the data fork's kind
    assert graph.ungraphed == {".aif": 8}
    # a dropped member's sidecar is no alias of a node that does not exist
    assert set(graph.member_aliases().values()) <= ids


def test_report_svg_selection_is_bounded_even_when_everything_is_important() -> None:
    graph = RunGraph()
    n = _MAX_NODES * 3
    for i in range(n):
        graph.upsert(f"m{i}", NodeRole.ASSET).important = True
        graph.link(f"m{i}", f"m{(i + 1) % n}", EdgeRelation.READS)
    nodes, truncated, total = _select_run_nodes(graph)
    assert truncated and total == n
    assert len(nodes) == _MAX_NODES


def test_a_folded_resource_fork_is_part_of_content_identity(tmp_path: Path) -> None:
    """Same name, same (empty) data fork, different resource forks: not copies."""
    root = _root(tmp_path)
    for d, fork in (("a", b"icon one"), ("b", b"icon two"), ("c", b"icon one")):
        (root / d).mkdir()
        (root / d / "Icon\r").write_bytes(b"")
        (root / d / "._Icon\r").write_bytes(fork)
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    digest = {n.id: n.digest for n in graph.nodes if n.id.endswith("Icon\r")}
    assert digest["a/Icon\r"] == digest["c/Icon\r"] != digest["b/Icon\r"]


def test_report_svg_selection_keeps_the_entry_point() -> None:
    graph = RunGraph()
    graph.upsert("launcher", NodeRole.ENTRY).important = True
    for i in range(_MAX_NODES + 1):
        graph.upsert(f"movie{i}", NodeRole.ASSET).important = True
        graph.link("launcher", f"movie{i}", EdgeRelation.NAVIGATES)
        graph.get(f"movie{i}").rank = 1.0  # outranks the launcher
    nodes, truncated, _total = _select_run_nodes(graph)
    assert truncated and "launcher" in {n.id for n in nodes}
