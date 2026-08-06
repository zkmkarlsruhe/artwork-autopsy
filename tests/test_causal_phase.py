"""Pipeline-level test for ``_causal_phase`` — the ONE post-decompile invocation-causality pass.

The domain runs ``_causal_phase`` ONCE, after all decompilers finish, over a source inventory it
builds from every ``decompile`` / ``disasm`` finding's persisted ``detail['outdir']`` (plus the
original members). For a DECOMPILED tree the pass produces BOTH the per-language BEHAVIOURS and the
causal ENDPOINTS via ``codesem.facade.causal_source``, stamps provenance (``source_kind`` +
``decompiled_from`` / runtime / tool), re-anchors every finding to the OWNING artifact, and dedups a
class decompiled by MULTIPLE tools (Java CFR + Vineflower) down to one.

This is the fold-in the inline per-decompiler ``analyze_text`` calls were replaced BY: no decompiler
extracts behaviours itself any more; the central phase reads every persisted tree uniformly, so a tool
with no inline call (Unity, HyperTalk-when-a-grammar-lands, any future decompiler) is covered too.
Java-focused because the real artworks include Java applets.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.domain.model import (
    Confidence,
    DecompileResult,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.pipeline import _causal_phase
from autopsy.readers.codesem import parse as P
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.routing import build_routing_deep_reader

pytestmark = pytest.mark.skipif(
    not P.availability("java")[0], reason="tree-sitter java grammar not installed"
)

# A decompiled-Java applet: a URL literal reach (causal endpoint), a process exec + a listener
# registration (behaviours) — enough to prove both finding shapes flow through the phase.
_JAVA = """
public class Demo extends java.applet.Applet {
    public void init() {
        URL u = new URL("http://example.com/data.txt");
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        Runtime.getRuntime().exec("helper.sh --go");
        addMouseListener(this);
    }
}
"""


def _decompile_finding(outdir: Path, tool: str, artifact: str = "Demo.jar") -> Finding:
    """A ``decompile`` finding shaped exactly like the real decompilers emit (``detail['outdir']`` +
    ``from`` + ``tool``) — the only thing ``_causal_phase`` needs to discover a decompiled tree."""
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{tool} -> Demo.java",
        detail={"outdir": str(outdir), "from": artifact, "tool": tool},
        evidence=f"{tool} decompile persisted to {outdir}",
        source_tool=tool,
        confidence=Confidence.HIGH,
        target_path=artifact,
    )


def _write_tree(root: Path, tool: str) -> Path:
    """Persist ``Demo.java`` under ``analysis/java/Demo/<tool>/`` so ``_runtime_of_outdir`` reads the
    ``java`` runtime segment (mirrors ``reason._analysis_root.analysis_root``)."""
    outdir = root / "analysis" / "java" / "Demo" / tool
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "Demo.java").write_text(_JAVA)
    return outdir


async def _run(tmp_path: Path, findings: list[Finding]) -> tuple[IntakeReport, int]:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="Demo.jar"))
    kb.findings.extend(findings)
    reader = build_routing_deep_reader(NullDeepReader())
    added = await _causal_phase(kb, tmp_path, [], deep_reader=reader)
    return kb, added


async def test_causal_phase_lifts_decompiled_java_behaviours_and_endpoints(tmp_path: Path) -> None:
    """The core fold-in invariant: over a decompiled ``.java`` tree the phase emits BOTH the causal
    ENDPOINT and the per-language BEHAVIOURS, each stamped decompiled + re-anchored to ``Demo.jar``."""
    outdir = _write_tree(tmp_path, "cfr")
    kb, added = await _run(tmp_path, [_decompile_finding(outdir, "CFR")])
    assert added > 0

    endpoints = [
        f
        for f in kb.findings
        if f.kind == "fetch-mechanism" and f.detail.get("host") == "example.com"
    ]
    assert endpoints, "no causal endpoint lifted from the decompiled .java"

    behaviors = [
        f
        for f in kb.findings
        if f.kind == "behavior" and f.detail.get("source_kind") == "decompiled"
    ]
    assert behaviors, "no per-language behaviours lifted from the decompiled .java"

    # provenance rides through + re-anchor to the OWNING artifact (not the export file path)
    for f in endpoints + behaviors:
        assert f.detail.get("source_kind") == "decompiled"
        assert f.detail.get("decompiled_from") == "Demo.jar"
        assert f.target_path == "Demo.jar"


async def test_causal_phase_dedups_the_same_class_across_two_decompilers(tmp_path: Path) -> None:
    """A class decompiled by CFR AND Vineflower must COLLAPSE — the phase reads every tool's persisted
    tree, so without dedup every endpoint/behaviour would double. The dedup key carries the behaviour
    fields (behaviour_kind/ref) so distinct behaviours are NOT collapsed, only cross-tool duplicates."""
    cfr = _write_tree(tmp_path, "cfr")
    vf = _write_tree(tmp_path, "vineflower")

    kb_one, _ = await _run(tmp_path, [_decompile_finding(cfr, "CFR")])
    kb_two, _ = await _run(
        tmp_path, [_decompile_finding(cfr, "CFR"), _decompile_finding(vf, "Vineflower")]
    )

    def _hosts(kb: IntakeReport) -> int:
        return len(
            [
                f
                for f in kb.findings
                if f.kind == "fetch-mechanism" and f.detail.get("host") == "example.com"
            ]
        )

    def _net_behaviours(kb: IntakeReport) -> int:
        return len(
            [
                f
                for f in kb.findings
                if f.kind == "behavior"
                and f.detail.get("source_kind") == "decompiled"
                and f.detail.get("behavior_kind") == "network-call"
            ]
        )

    assert _hosts(kb_two) == _hosts(kb_one) >= 1, "cross-tool endpoints were not deduped"
    assert _net_behaviours(kb_two) == _net_behaviours(kb_one) >= 1, (
        "cross-tool network behaviours were not deduped"
    )


async def _run_typed(tmp_path: Path, results: list[DecompileResult]) -> tuple[IntakeReport, int]:
    """Drive ``_causal_phase`` with the reader-driven TYPED channel populated (no decompile finding on
    ``kb.findings``) — proving the phase consumes ``kb.decompile_results`` directly, not a findings scan."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="Demo.jar"))
    kb.decompile_results.extend(results)
    reader = build_routing_deep_reader(NullDeepReader())
    added = await _causal_phase(kb, tmp_path, [], deep_reader=reader)
    return kb, added


async def test_causal_phase_consumes_reader_populated_typed_channel(tmp_path: Path) -> None:
    """The #35 invariant: a DecompileResult a reader appended to ``kb.decompile_results`` is scanned by
    the causal pass EVEN WITH NO decompile finding on ``kb.findings`` — so a reader that populates the
    typed channel can't be silently invisible to causal, and the findings scan is not needed."""
    outdir = _write_tree(tmp_path, "cfr")
    kb, added = await _run_typed(
        tmp_path,
        [DecompileResult(from_member="Demo.jar", outdir=str(outdir), runtime="java", tool="CFR")],
    )
    assert added > 0
    endpoints = [
        f
        for f in kb.findings
        if f.kind == "fetch-mechanism" and f.detail.get("host") == "example.com"
    ]
    assert endpoints, "typed DecompileResult was not consumed by the causal pass"
    for f in endpoints:
        assert f.detail.get("source_kind") == "decompiled"
        assert f.detail.get("decompiled_from") == "Demo.jar"
        assert f.target_path == "Demo.jar"


async def test_causal_phase_typed_channel_and_finding_share_a_tree_dedups(tmp_path: Path) -> None:
    """When the SAME tree is carried by both the typed channel and a decompile finding, the tree is
    scanned once (typed channel wins; the finding-scan fallback is skipped) — no double-count."""
    outdir = _write_tree(tmp_path, "cfr")
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="Demo.jar"))
    kb.findings.append(_decompile_finding(outdir, "CFR"))
    kb.decompile_results.append(
        DecompileResult(from_member="Demo.jar", outdir=str(outdir), runtime="java", tool="CFR")
    )
    reader = build_routing_deep_reader(NullDeepReader())
    await _causal_phase(kb, tmp_path, [], deep_reader=reader)
    hosts = [
        f
        for f in kb.findings
        if f.kind == "fetch-mechanism" and f.detail.get("host") == "example.com"
    ]
    assert len(hosts) == 1, "a tree in both channels was scanned twice"


async def test_causal_phase_no_decompile_findings_is_a_noop(tmp_path: Path) -> None:
    """No decompile findings + no members → the phase adds nothing and never raises."""
    _kb, added = await _run(tmp_path, [])
    assert added == 0
