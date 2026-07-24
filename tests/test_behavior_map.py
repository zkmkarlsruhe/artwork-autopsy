"""Tests for the understand layer: BehaviorMap merge semantics + the deterministic lift + narration.

Synthetic, no-network / no-LLM tests for the deterministic core (understand-layer design):
  * ``BehaviorMap.upsert``/``link`` MERGE provenance, keep the highest-confidence summary, and
    record a conflict when a contradicting summary arrives;
  * ``build_behavior_map`` LIFTS a synthetic kb (findings + run graph) into semantic nodes/edges;
  * the ``StubUnderstander`` template narration fills every section, citing behavior-node ids.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNodeKind,
    BehaviorRelation,
    Provenance,
)
from autopsy.domain.graph import build_run_graph, project
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.reason.understand import (
    StubUnderstander,
    render_understand_md,
    template_understand_doc,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


# ---------------------------------------------------------------------------
# BehaviorMap merge semantics (understand-layer: idempotent upsert/link, conflicts surfaced)
# ---------------------------------------------------------------------------


def test_upsert_merges_provenance_and_dedups() -> None:
    bmap = BehaviorMap()
    bmap.upsert(
        "component:x",
        BehaviorNodeKind.COMPONENT,
        summary="does a thing",
        confidence=Confidence.MEDIUM,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=["x"],
    )
    # A second contribution to the SAME id accretes provenance/source_refs, never duplicating.
    bmap.upsert(
        "component:x",
        BehaviorNodeKind.COMPONENT,
        provenance=[
            Provenance(source="run-graph", observed="static"),  # identical -> deduped
            Provenance(source="java", from_finding="dependency", observed="static"),
        ],
        source_refs=["x"],
    )
    node = bmap.get("component:x")
    assert node is not None
    assert len(bmap.nodes) == 1  # idempotent — no duplicate node
    assert len(node.provenance) == 2  # merged + deduped
    assert node.source_refs == ["x"]


def test_upsert_keeps_highest_confidence_summary_and_records_conflict() -> None:
    bmap = BehaviorMap()
    bmap.upsert(
        "behavior:b", BehaviorNodeKind.BEHAVIOR, summary="renders slowly", confidence=Confidence.LOW
    )
    # A HIGHER-confidence, DIFFERING claim wins; the old summary is recorded as a conflict.
    bmap.upsert(
        "behavior:b",
        BehaviorNodeKind.BEHAVIOR,
        summary="renders full-screen",
        confidence=Confidence.HIGH,
    )
    node = bmap.get("behavior:b")
    assert node is not None
    assert node.summary == "renders full-screen"
    assert node.confidence is Confidence.HIGH
    assert any("renders slowly" in c for c in node.conflicts)
    # A LOWER-confidence, differing claim does NOT win, but is still surfaced as a conflict.
    bmap.upsert(
        "behavior:b",
        BehaviorNodeKind.BEHAVIOR,
        summary="renders windowed",
        confidence=Confidence.LOW,
    )
    assert node.summary == "renders full-screen"
    assert any("renders windowed" in c for c in node.conflicts)


def test_upsert_promotes_stronger_kind() -> None:
    bmap = BehaviorMap()
    bmap.upsert("n", BehaviorNodeKind.STATE_STORE)
    bmap.upsert("n", BehaviorNodeKind.COMPONENT)  # stronger kind wins
    node = bmap.get("n")
    assert node is not None and node.kind is BehaviorNodeKind.COMPONENT


def test_link_is_idempotent_and_merges() -> None:
    bmap = BehaviorMap()
    bmap.link("a", "b", BehaviorRelation.DEPENDS_ON, summary="needs b", confidence=Confidence.LOW)
    bmap.link(
        "a",
        "b",
        BehaviorRelation.DEPENDS_ON,
        summary="needs b",
        confidence=Confidence.HIGH,  # confidence upgrade on the same edge
        provenance=[Provenance(source="run-graph", observed="static")],
        evidence="PE imports",
    )
    assert len(bmap.edges) == 1
    edge = bmap.edges[0]
    assert edge.confidence is Confidence.HIGH
    assert edge.evidence == "PE imports"
    assert len(edge.provenance) == 1


def test_runtime_observation_upgrades_confidence() -> None:
    """A static talks-to (low-conf) is upgraded to high when a runtime observation confirms it."""
    bmap = BehaviorMap()
    bmap.upsert(
        "endpoint:e",
        BehaviorNodeKind.NETWORK_ENDPOINT,
        summary="reaches host:80",
        confidence=Confidence.LOW,
        provenance=[Provenance(source="run-graph", observed="static")],
    )
    bmap.upsert(
        "endpoint:e",
        BehaviorNodeKind.NETWORK_ENDPOINT,
        summary="reaches host:80",  # SAME claim, runtime-observed -> confidence upgrade
        confidence=Confidence.HIGH,
        provenance=[Provenance(source="rvmc-observation", observed="runtime")],
    )
    node = bmap.get("endpoint:e")
    assert node is not None
    assert node.confidence is Confidence.HIGH
    assert any(p.observed == "runtime" for p in node.provenance)
    assert not node.conflicts  # identical summary -> upgrade, not a conflict


# ---------------------------------------------------------------------------
# The deterministic lift (build_behavior_map over a synthetic findings + run graph)
# ---------------------------------------------------------------------------


def _synthetic_tree(tmp_path: Path) -> Path:
    unpacked = tmp_path / "a.zip.unpacked"
    app = unpacked / "app"
    app.mkdir(parents=True)
    (app / "play.exe").write_bytes(b"MZ\x90\x00 code params208.txt loader\x00 image.png more")
    (app / "params208.txt").write_text("http://192.168.122.1/?query=\n")
    (app / "image.png").write_bytes(b"\x89PNG\r\n fake image bytes")
    return tmp_path


def _lifted(tmp_path: Path) -> tuple[IntakeReport, BehaviorMap]:
    ws = _synthetic_tree(tmp_path)
    kb = _kb()
    kb.entry_point = EntryPoint(
        path="app/play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="play.exe imports",
            detail={"from": "app/play.exe", "needs": ["qtmlClient.dll"], "format": "pe"},
            evidence="PE import table",
            source_tool="pefile",
        )
    )
    kb.run_graph = build_run_graph(kb, ws)
    project(kb)  # populate layers/runtime/verdict so the lift has canonical inputs
    kb.behavior_map = build_behavior_map(kb)  # ride on the kb, as the pipeline does
    return kb, kb.behavior_map


def test_lift_builds_root_component_and_main_behavior(tmp_path: Path) -> None:
    _, bmap = _lifted(tmp_path)
    root = bmap.get("component:app/play.exe")
    assert root is not None and root.kind is BehaviorNodeKind.COMPONENT
    beh = bmap.get("behavior:main")
    assert beh is not None and beh.kind is BehaviorNodeKind.BEHAVIOR
    # the root component invokes the main behaviour
    assert any(
        e.src == "component:app/play.exe"
        and e.dst == "behavior:main"
        and e.relation is BehaviorRelation.INVOKES
        for e in bmap.edges
    )


def test_lift_runtime_dependency_and_endpoint_and_state(tmp_path: Path) -> None:
    _, bmap = _lifted(tmp_path)

    # runtime-dependency: the imported QuickTime DLL (+ the canonical QuickTime runtime from project)
    deps = bmap.dependencies()
    dep_labels = {d.label for d in deps}
    assert "qtmlClient.dll" in dep_labels
    assert any(e.relation is BehaviorRelation.DEPENDS_ON for e in bmap.edges)

    # network-endpoint + talks-to (the config's endpoint string)
    endpoints = bmap.endpoints()
    assert any("192.168.122.1" in e.id for e in endpoints), [e.id for e in endpoints]
    assert any(e.relation is BehaviorRelation.TALKS_TO for e in bmap.edges)

    # state-store: the referenced config member + a reads edge from the exe
    state = bmap.nodes_of_kind(BehaviorNodeKind.STATE_STORE)
    assert any("params208.txt" in s.id for s in state)
    assert any(
        e.relation is BehaviorRelation.READS and "params208.txt" in e.dst for e in bmap.edges
    )

    # media-asset: the png is rendered
    assets = bmap.nodes_of_kind(BehaviorNodeKind.MEDIA_ASSET)
    assert any("image.png" in a.id for a in assets)


def test_lift_fidelity_risk_annotates_output(tmp_path: Path) -> None:
    """A host-layer fidelity risk annotates an ``output:display`` node (identity-defining)."""
    kb, _ = _lifted(tmp_path)
    from autopsy.domain.model import FidelityRisk

    kb.fidelity_risks.append(
        FidelityRisk(
            layer=Layer.HOST,
            property="display (CRT vs LCD)",
            note="full-screen OpenGL designed for a CRT",
            evidence="imports opengl32.dll",
        )
    )
    bmap = build_behavior_map(kb)
    out = bmap.get("output:display")
    assert out is not None and out.kind is BehaviorNodeKind.OUTPUT
    assert out.detail.get("fidelity_risks")


def test_bundled_asset_without_evidence_gets_no_renders_edge(tmp_path: Path) -> None:
    """A bundled ASSET with no reads/render evidence is SEEDED but gets NO ``root --RENDERS--> asset``.

    Only an evidence-backed ``reads``-edge to an asset emits RENDERS — a bundled-but-unused media file
    must not become a false "the work renders this" claim in the conservation record.
    """
    from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="app/play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    g = RunGraph()
    g.upsert("app/play.exe", NodeRole.ENTRY)
    g.upsert("app/unused.png", NodeRole.ASSET, label="unused.png")  # bundled, no reads edge
    g.upsert("app/shown.png", NodeRole.ASSET, label="shown.png")
    g.link("app/play.exe", "app/shown.png", EdgeRelation.READS, evidence="loads shown.png")
    kb.run_graph = g

    bmap = build_behavior_map(kb)
    # BOTH assets are seeded as nodes ...
    assert bmap.get("asset:app/unused.png") is not None
    assert bmap.get("asset:app/shown.png") is not None
    # ... but only the evidence-backed one is RENDERED.
    renders = {e.dst for e in bmap.edges if e.relation is BehaviorRelation.RENDERS}
    assert "asset:app/shown.png" in renders
    assert "asset:app/unused.png" not in renders


def test_runtime_lift_unifies_node_id_no_bogus_conflict(tmp_path: Path) -> None:
    """The projected runtime + its raw finding fold into ONE node (no duplicate, no bogus conflict)."""
    from autopsy.domain.runtime_graph import NodeRole, RunGraph

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="app/play.exe", kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="PE"
    )
    kb.layers.guest.runtime = ["Director"]
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="required runtime: Director",
            detail={"runtime": "Director", "module_id": "director"},
            evidence="projector marker",
            source_tool="runtime-dispatch (catalog)",
        )
    )
    g = RunGraph()
    g.upsert("app/play.exe", NodeRole.ENTRY)
    kb.run_graph = g

    bmap = build_behavior_map(kb)
    # Canonicalised via ``canon_runtime``: the projection "Director" + the finding (runtime="Director",
    # module_id="director") both collapse to the ONE canonical node ``runtime:Director/Shockwave``.
    director_nodes = [n for n in bmap.dependencies() if n.id == "runtime:Director/Shockwave"]
    assert len(director_nodes) == 1  # unified — not split into several nodes
    assert not director_nodes[0].conflicts  # neutral node summary → no fabricated conflict
    # no prose/module-id-keyed duplicates survive
    assert not any(n.id in ("runtime:Director", "runtime:director") for n in bmap.dependencies())


def test_capability_finding_lifts_to_behavior_and_network_endpoint() -> None:
    """A deep-reader CAPABILITY finding (signal=capability) becomes a ``behavior`` node the report can
    narrate — and a network-reaching one seeds a ``network-endpoint`` so the network layer isn't a
    false "none". Regression for the mac-work gap: sockets/Net-Lingo were extracted yet the write-up
    said network:none. Lifted by the STRUCTURED signal field, not by string-matching prose."""
    from autopsy.domain.runtime_graph import NodeRole, RunGraph

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="MAC-WORK", kind="classic-mac-app", authority=Authority.DETERMINISTIC, evidence="rsrc"
    )
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="MAC-WORK: Director Net-Lingo — Lingo fetches URLs at runtime",
            detail={
                "signal": "capability",
                "identified": "Director Net-Lingo (InetUrl/NetLingo/NetFile Xtras)",
                "reaches_network": True,
                "note": "Lingo fetches URLs at runtime — likely dead → serve-from-archive",
            },
            evidence="content-scan matched Net-Lingo signature strings",
            source_tool="content-scan",
            # ABSOLUTE workspace path, as deep readers actually report it — must normalise to the
            # relative member id so it merges onto the entry component (no duplicate top-level node).
            target_path="/tmp/ws/mac-work.sit.unpacked/MAC-WORK",
        )
    )
    g = RunGraph()
    g.upsert("MAC-WORK", NodeRole.ENTRY)
    kb.run_graph = g

    bmap = build_behavior_map(kb)
    cap = bmap.get("capability:Director Net-Lingo (InetUrl/NetLingo/NetFile Xtras)")
    assert cap is not None and cap.kind is BehaviorNodeKind.BEHAVIOR
    # the component invokes the capability, and the capability reaches a network endpoint
    assert any(e.relation is BehaviorRelation.INVOKES and e.dst == cap.id for e in bmap.edges)
    assert bmap.endpoints(), "a network-reaching capability must seed a network endpoint (not none)"
    assert any(e.relation is BehaviorRelation.TALKS_TO for e in bmap.edges)
    # the absolute-path capability must NOT spawn a second component node (the two-top-level-nodes bug)
    comps = [n for n in bmap.nodes if n.kind is BehaviorNodeKind.COMPONENT]
    assert len(comps) == 1, [c.id for c in comps]
    assert comps[0].id == "component:MAC-WORK"


def test_prose_runtime_finding_does_not_fabricate_a_node() -> None:
    """A ``[runtime]`` finding carrying only prose (no runtime/module_id key) must NOT become a
    dependency node keyed on a whole sentence (the garbage-node regression)."""
    from autopsy.domain.runtime_graph import NodeRole, RunGraph

    kb = _kb()
    kb.entry_point = EntryPoint(
        path="APP", kind="classic-mac-app", authority=Authority.DETERMINISTIC, evidence="rsrc"
    )
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="APP is a classic Mac OS application entry point",  # prose, no key
            detail={},
            evidence="llm narration",
            source_tool="reason (pydantic-ai)",
        )
    )
    g = RunGraph()
    g.upsert("APP", NodeRole.ENTRY)
    kb.run_graph = g

    bmap = build_behavior_map(kb)
    assert not any("is a classic Mac OS application" in n.id for n in bmap.nodes)


def test_lift_folds_detail_map_seam(tmp_path: Path) -> None:
    """The richer post-MVP seam: a finding's ``detail['map']`` contributes semantic nodes/edges."""
    kb, _ = _lifted(tmp_path)
    kb.findings.append(
        Finding(
            kind="behavior",
            layer=Layer.GUEST,
            summary="captures webcam",
            detail={
                "map": {
                    "nodes": [
                        {
                            "id": "input:webcam",
                            "kind": "input-device",
                            "label": "webcam",
                            "summary": "captures a webcam via QTJava",
                            "confidence": "high",
                        }
                    ],
                    "edges": [
                        {
                            "src": "component:app/play.exe",
                            "dst": "input:webcam",
                            "relation": "reads",
                            "summary": "reads the webcam",
                        }
                    ],
                }
            },
            evidence="java module map side-output",
            source_tool="java",
        )
    )
    bmap = build_behavior_map(kb)
    webcam = bmap.get("input:webcam")
    assert webcam is not None and webcam.kind is BehaviorNodeKind.INPUT_DEVICE
    assert any(e.src == "component:app/play.exe" and e.dst == "input:webcam" for e in bmap.edges)
    assert any(p.source == "java" for p in webcam.provenance)


def test_fold_skips_malformed_kind_and_relation_and_keeps_detail(tmp_path: Path) -> None:
    """A bad module payload must NOT fabricate a false component/invokes; valid detail rides along."""
    kb, _ = _lifted(tmp_path)
    kb.findings.append(
        Finding(
            kind="behavior",
            layer=Layer.GUEST,
            summary="module map with a bad node + a good one",
            detail={
                "map": {
                    "nodes": [
                        {"id": "bogus:x", "kind": "not-a-kind", "label": "x"},  # SKIPPED
                        {
                            "id": "state:cfg",
                            "kind": "state-store",
                            "label": "cfg",
                            "detail": {"format": "ini"},  # richer detail preserved
                        },
                    ],
                    "edges": [
                        {"src": "component:app/play.exe", "dst": "state:cfg", "relation": "huh?"},
                    ],  # bad relation → SKIPPED (no false 'invokes')
                }
            },
            evidence="module map side-output",
            source_tool="mod",
        )
    )
    bmap = build_behavior_map(kb)
    assert bmap.get("bogus:x") is None  # malformed kind → not fabricated
    cfg = bmap.get("state:cfg")
    assert cfg is not None and cfg.detail.get("format") == "ini"  # detail folded through
    # the malformed-relation edge was skipped (no component->state:cfg edge from this payload)
    assert not any(e.src == "component:app/play.exe" and e.dst == "state:cfg" for e in bmap.edges)


def test_lift_is_idempotent(tmp_path: Path) -> None:
    kb, first = _lifted(tmp_path)
    second = build_behavior_map(kb)
    assert len(first.nodes) == len(second.nodes)
    assert len(first.edges) == len(second.edges)


# ---------------------------------------------------------------------------
# The template-fallback narration (StubUnderstander — --no-llm always emits understand.md)
# ---------------------------------------------------------------------------


async def test_stub_understander_fills_sections_and_cites_ids(tmp_path: Path) -> None:
    kb, _ = _lifted(tmp_path)
    doc = await StubUnderstander().narrate(kb)
    assert doc.job_id == kb.job_id
    assert doc.identity and doc.what_it_does and doc.what_it_needs_to_run
    # citations: the identity/needs sections reference behavior-node ids
    assert "component:app/play.exe" in doc.identity
    assert "`runtime:" in doc.what_it_needs_to_run or "`lib:" in doc.what_it_needs_to_run
    # the likely-dead endpoint becomes an open question
    assert any("192.168.122.1" in q for q in doc.open_questions)


def test_ground_citations_drops_hallucinated_ids() -> None:
    """LLM-cited node ids absent from the map are dropped (never ship a hallucinated citation)."""
    from autopsy.reason.understand import _ground_citations, _UnderstandOutput

    bmap = BehaviorMap()
    bmap.upsert("component:app/play.exe", BehaviorNodeKind.COMPONENT)
    out = _UnderstandOutput(
        identity="The entry `component:app/play.exe` runs; needs `runtime:ghostframework`.",
        open_questions=["see `endpoint:http://real` and `endpoint:http://fake`"],
    )
    bmap.upsert("endpoint:http://real", BehaviorNodeKind.NETWORK_ENDPOINT)

    grounded, dropped = _ground_citations(out, bmap)
    assert "`component:app/play.exe`" in grounded.identity  # real id kept verbatim
    assert "runtime:ghostframework" not in grounded.identity  # hallucination stripped
    assert "[unverified citation removed]" in grounded.identity
    assert "`endpoint:http://real`" in grounded.open_questions[0]
    assert "endpoint:http://fake" not in grounded.open_questions[0]
    assert dropped == {"runtime:ghostframework", "endpoint:http://fake"}


def test_empty_llm_response_falls_back_to_template(tmp_path: Path) -> None:
    """A schema-valid-but-EMPTY LLM doc merges the deterministic template (never '_none recorded_')."""
    from autopsy.domain.model import UnderstandDoc
    from autopsy.reason.understand import _merge_with_template

    kb, _ = _lifted(tmp_path)
    empty = UnderstandDoc(job_id=kb.job_id)  # every section blank
    merged = _merge_with_template(empty, kb)
    assert merged.identity and merged.what_it_does and merged.what_it_needs_to_run
    # the template grounds identity in a node id, so the merged doc is useful, not empty
    assert "component:app/play.exe" in merged.identity


def test_template_doc_renders_markdown(tmp_path: Path) -> None:
    kb, _ = _lifted(tmp_path)
    md = render_understand_md(template_understand_doc(kb))
    assert md.startswith("# Understand")
    for heading in (
        "## Identity",
        "## What it does",
        "## What it needs to run",
        "## Open questions",
    ):
        assert heading in md
