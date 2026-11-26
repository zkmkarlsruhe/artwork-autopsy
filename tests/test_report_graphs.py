"""Tests for the pre-rendered report graphs + the at-a-glance summary (feat/prerender-report-graphs).

Covers the server-side graph pipeline that replaced live client-side mermaid:
  * ``graph_dot`` emits valid DOT with SHORT labels (the capability prose is folded out, not spelled
    on the node) and clusters a big run graph by directory;
  * ``behaviour_rows`` carries the full capability sentences the graph no longer shows;
  * ``build_report_summary`` assembles the ~10-second read deterministically from manifest fields
    (headline from the analyst's identification, deduped endpoints, honest uncertainty);
  * ``render_report_html`` embeds pictures (SVG when ``dot`` is present, DOT source always) and ships
    NO mermaid.
"""

from __future__ import annotations

import pytest

from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNodeKind,
    BehaviorRelation,
    Provenance,
)
from autopsy.domain.graph_dot import (
    behavior_map_dot,
    behavior_map_legend_html,
    behaviour_rows,
    run_graph_dot,
    run_graph_legend_html,
)
from autopsy.domain.model import (
    Finding,
    IntakeReport,
    InvestigationReport,
    KBBundle,
    Layer,
    NetworkEndpoint,
    SourceInfo,
)
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.summary import (
    behavior_map_reading,
    build_report_summary,
    run_graph_reading,
)
from autopsy.report.report_html import render_report_html
from autopsy.report.svg_render import dot_available, render_dot_svg

_LONG_CAP = (
    "wave.maxpat: patch reaches the network via jit.uldl HTTP/FTP download "
    "— endpoint(s) need LLM interpretation"
)


def _run_graph() -> RunGraph:
    g = RunGraph()
    g.upsert("app/play.exe", NodeRole.ENTRY, label="play.exe")
    g.get("app/play.exe").important = True
    g.upsert("app/data/params.txt", NodeRole.CONFIG, label="params.txt")
    g.upsert("http://dead.example/x", NodeRole.NETWORK, label="http://dead.example/x")
    g.link("app/play.exe", "app/data/params.txt", EdgeRelation.READS)
    g.link("app/play.exe", "http://dead.example/x", EdgeRelation.CONNECTS)
    return g


def _dup_graph() -> RunGraph:
    """Entry references three same-named patches: two are byte-identical copies (fold), one differs
    (keep, disambiguate)."""
    g = RunGraph()
    g.upsert("app/main.exe", NodeRole.ENTRY, label="main.exe")
    for d in ("dirA", "dirB", "dirC"):
        g.upsert(f"app/{d}/patch.maxpat", NodeRole.DATA, label="patch.maxpat")
        g.link("app/main.exe", f"app/{d}/patch.maxpat", EdgeRelation.READS)
    g.get("app/dirA/patch.maxpat").digest = "a" * 64  # identical copies
    g.get("app/dirB/patch.maxpat").digest = "a" * 64
    g.get("app/dirC/patch.maxpat").digest = "b" * 64  # different version
    return g


def test_digest_fold_merges_identical_copies_and_dedups_edges() -> None:
    from autopsy.domain.graph_dot import folded_copies

    g = _dup_graph()
    dot = run_graph_dot(g)
    # the identical pair folds to ONE node with a plain-language badge
    assert "2 identical copies" in dot
    # the different-content same-name file stays, marked as a version
    assert "different version" in dot
    # edges: main.exe -> patch (folded) is ONE edge, not two parallel copies
    from autopsy.domain.graph_dot import _dot_id

    assert dot.count(f"{_dot_id('app/main.exe')} -> ") <= 2  # folded copy-node + dirC's version
    # the fold set is listed for the report, with both folders
    sets = folded_copies(g)
    assert len(sets) == 1
    name, folders = sets[0]
    assert name == "patch.maxpat"
    assert "app/dirA" in folders and "app/dirB" in folders


def test_digest_fold_never_merges_different_role_or_no_digest() -> None:
    g = RunGraph()
    g.upsert("app/a/x.dat", NodeRole.DATA, label="x.dat")
    g.upsert("app/b/x.dat", NodeRole.ASSET, label="x.dat")  # same digest, DIFFERENT role
    g.get("app/a/x.dat").digest = "c" * 64
    g.get("app/b/x.dat").digest = "c" * 64
    g.upsert("app/c/y.dat", NodeRole.DATA, label="y.dat")  # no digest at all
    from autopsy.domain.graph_dot import folded_copies

    assert folded_copies(g) == []  # role differs -> never fold; missing digest -> never fold


def test_digest_fold_never_merges_different_basenames() -> None:
    # two DIFFERENTLY-named files with identical bytes (e.g. empty/placeholder) are NOT the same file.
    g = RunGraph()
    g.upsert("app/a/placeholder.txt", NodeRole.DATA, label="placeholder.txt")
    g.upsert("app/b/spacer.txt", NodeRole.DATA, label="spacer.txt")
    g.get("app/a/placeholder.txt").digest = "d" * 64  # identical bytes...
    g.get("app/b/spacer.txt").digest = "d" * 64  # ...but different names
    from autopsy.domain.graph_dot import folded_copies

    assert (
        folded_copies(g) == []
    )  # same bytes, different name -> keep separate, do not call "same file"


def test_dot_id_is_injective_for_punctuation_variants() -> None:
    # ids differing only in punctuation must map to DISTINCT DOT nodes (not overwrite each other).
    from autopsy.domain.graph_dot import _dot_id

    assert _dot_id("dir/a-b.txt") != _dot_id("dir/a_b.txt")
    g = RunGraph()
    g.upsert("dir/a-b.txt", NodeRole.DATA, label="a-b.txt")
    g.upsert("dir/a_b.txt", NodeRole.DATA, label="a_b.txt")
    dot = run_graph_dot(g)
    # both nodes are declared with their own label line
    assert dot.count('label="a-b.txt"') == 1
    assert dot.count('label="a_b.txt"') == 1


def _behavior_map() -> BehaviorMap:
    b = BehaviorMap()
    b.upsert("component:app/play.exe", BehaviorNodeKind.COMPONENT, label="play.exe")
    b.upsert(
        "capability:reach-net",
        BehaviorNodeKind.BEHAVIOR,
        label=_LONG_CAP,
        summary=f"the work has capability: {_LONG_CAP}",
        provenance=[Provenance(source="max", observed="runtime")],
    )
    b.upsert("endpoint:dead", BehaviorNodeKind.NETWORK_ENDPOINT, label="http://dead.example/x")
    b.link("component:app/play.exe", "capability:reach-net", BehaviorRelation.INVOKES)
    b.link("component:app/play.exe", "endpoint:dead", BehaviorRelation.TALKS_TO)
    return b


# --- DOT emitters ------------------------------------------------------------


def test_run_graph_dot_is_valid_and_encodes_roles() -> None:
    dot = run_graph_dot(_run_graph())
    assert dot.startswith("digraph {")
    assert dot.rstrip().endswith("}")
    assert "rankdir=LR" in dot
    # entry role -> distinctive shape; connects edge -> its colour
    assert "doubleoctagon" in dot
    assert "hexagon" in dot  # the network endpoint
    assert "->" in dot  # edges present


def test_behavior_dot_folds_out_the_capability_sentence() -> None:
    dot = behavior_map_dot(_behavior_map())
    # the full sentence + the analyst hint must NOT appear as a node label in the picture
    assert "need LLM interpretation" not in dot
    assert "the work has capability" not in dot
    # runtime-observed marker is kept (tiny, load-bearing)
    assert "!" in dot


def test_behaviour_rows_carry_the_full_prose() -> None:
    rows = behaviour_rows(_behavior_map())
    assert len(rows) == 1
    comp, text, observed = rows[0]
    assert comp == "play.exe"  # attributed to the invoking component
    assert "reaches the network" in text
    assert "the work has capability" not in text  # boilerplate stripped
    assert "need LLM interpretation" not in text  # processing hint stripped
    assert observed is True


def test_run_graph_dot_clusters_a_large_graph() -> None:
    g = RunGraph()
    for i in range(30):
        g.upsert(f"dir{i % 3}/file{i}.dat", NodeRole.DATA, label=f"file{i}.dat")
    dot = run_graph_dot(g)
    assert "subgraph cluster_" in dot  # grouped by directory above the threshold


def test_run_graph_dot_caps_a_huge_graph() -> None:
    g = RunGraph()
    g.upsert("app/entry.exe", NodeRole.ENTRY, label="entry.exe")
    g.get("app/entry.exe").important = True
    for i in range(400):
        g.upsert(f"pool/f{i}.dat", NodeRole.DATA, label=f"f{i}.dat")
    dot = run_graph_dot(g)
    assert "showing" in dot and "of 401 nodes" in dot


# --- SVG render --------------------------------------------------------------


@pytest.mark.skipif(not dot_available(), reason="graphviz dot not installed")
def test_render_dot_svg_is_inline_and_responsive() -> None:
    svg = render_dot_svg(run_graph_dot(_run_graph()))
    assert svg is not None
    assert svg.lstrip().startswith("<svg")  # no XML prolog / doctype
    assert 'class="graph-svg"' in svg
    assert "max-width:100%" in svg


# --- summary -----------------------------------------------------------------


def _kb_with_investigation() -> IntakeReport:
    kb = IntakeReport(
        job_id="j",
        source=SourceInfo(key="local", filename="a.zip"),
        verdict="Unresolved bundle",
    )
    kb.behavior_map = _behavior_map()
    kb.run_graph = _run_graph()
    kb.layers.host.base_os = "macos-10.6"
    kb.layers.host.peripherals = ["Arduino servo controller over serial"]
    kb.layers.guest.runtime = ["Max/MSP/Jitter patch"]
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://a.example/x", status="likely-dead"),
        NetworkEndpoint(url="http://a.example/x", status="likely-dead"),  # dupe collapses
        NetworkEndpoint(url="http://b.example/y", status="likely-dead"),
    ]
    # the patch's code fetches a.example (a network API resolved to its host): "uses the internet"
    kb.findings.append(
        Finding(
            kind="fetch-mechanism",
            layer=Layer.NETWORK,
            summary="jit.uldl → http://a.example/x",
            detail={"host": "a.example"},
            evidence="patch object",
            source_tool="codesem",
        )
    )
    kb.investigation = InvestigationReport(
        what_it_is="A networked Max patch that drives a servo array.",
        runtime="Max/MSP on macOS 10.6",
        unknowns=["No deterministic entry point recorded."],
        confidence="medium",  # type: ignore[arg-type]
        complete=True,
        grounding={"citations_valid": 13, "citations_hallucinated": ["host:peripherals:servo"]},
    )
    return kb


def test_build_report_summary_sources_from_manifest() -> None:
    s = build_report_summary(_kb_with_investigation())
    assert s.headline == "A networked Max patch that drives a servo array."
    assert s.host == "macos-10.6"
    assert "Max/MSP/Jitter patch" in s.runtimes
    # curator-facing plain phrases (not the analyst's raw capability jargon)
    assert any("pulls data from the internet" in b for b in s.behaviours)
    assert any("physical hardware" in b for b in s.behaviours)
    assert not any("jit.uldl" in b for b in s.behaviours)
    assert len(s.endpoints) == 2  # the duplicate url collapsed
    assert s.peripherals == ["Arduino servo controller over serial"]
    assert s.citations_valid == 13
    assert s.hallucinated == ["host:peripherals:servo"]  # surfaced honestly
    assert s.unknowns
    assert s.verdict == "Unresolved bundle"


def test_graph_readings_are_plain_language() -> None:
    kb = _kb_with_investigation()
    run = run_graph_reading(kb)
    beh = behavior_map_reading(kb)
    # leads with meaning, translates jargon — a non-coder should follow it
    assert "files that make up the work" in run
    assert "internet" in run and "cable connection" in run
    assert "endpoint" not in run.lower()  # jargon translated away
    assert "what the work actually does" in beh
    assert "pulls data from the internet" in beh
    assert "runs inside Max/MSP/Jitter patch" in beh


def test_legends_are_visual_and_plain() -> None:
    run_leg = run_graph_legend_html(_run_graph())
    beh_leg = behavior_map_legend_html(_behavior_map())
    # visual swatches (inline SVG), not just text
    assert "<svg" in run_leg and 'class="swatch"' in run_leg
    assert "swatch-line" in run_leg  # an edge/relation line sample
    # plain-language names, no raw enum jargon
    assert "internet address it contacts" in run_leg
    assert "start file (opens first)" in run_leg
    assert "part of the work" in beh_leg


def test_run_graph_dot_gathers_endpoints_into_one_cluster() -> None:
    g = RunGraph()
    for i in range(20):
        g.upsert(f"app/f{i}.dat", NodeRole.DATA, label=f"f{i}.dat")
    g.upsert("http://a.example/x", NodeRole.NETWORK, label="a.example")
    g.upsert("http://b.example/y", NodeRole.NETWORK, label="b.example")
    dot = run_graph_dot(g)
    assert "external endpoints" in dot  # the dedicated endpoint cluster label


def test_build_report_summary_falls_back_to_verdict_headline() -> None:
    kb = IntakeReport(
        job_id="j", source=SourceInfo(key="local", filename="a.zip"), verdict="A thing"
    )
    s = build_report_summary(kb)
    assert s.headline == "A thing"  # no investigation.what_it_is -> verdict leads


# --- report html -------------------------------------------------------------


def test_render_report_html_has_summary_and_no_mermaid() -> None:
    kb = _kb_with_investigation()
    html = render_report_html(KBBundle(manifest=kb, docs=[]))
    assert "mermaid" not in html.lower()  # live client render removed for these graphs
    assert "At a glance" in html
    assert "Behaviours (capabilities)" in html
    assert "What is uncertain" in html
    assert "not backed by evidence" in html  # the hallucinated-citation warning (plain wording)
    # a picture is present: inline SVG when dot is available, else the DOT fallback block
    assert ("<svg" in html) or ("Graphviz DOT" in html)


def test_render_report_html_has_section_explainers_and_graph_keys() -> None:
    kb = _kb_with_investigation()
    html = render_report_html(KBBundle(manifest=kb, docs=[]))
    # per-section plain-language lead-ins + the per-graph "how to read this" key
    assert 'class="section-help"' in html
    assert "How to read this graph" in html
    assert 'class="graph-reading"' in html
    assert 'class="graph-legend"' in html
