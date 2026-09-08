"""The commodity-scope HITL gate — the file-layer parallel of the network-scope gate (marc's rule:
the genuinely-undecidable "is this version-named jar the artist's OWN work or a third-party lib?"
call is a conservator's, not a heuristic's). CONFIDENT commodity (prevalence-hash / vendored subtree /
generated) is auto-subtracted; AMBIGUOUS version-named jars are surfaced to the researcher. Extraction
stays complete either way.
"""

from __future__ import annotations

from autopsy.domain.behavior import classify_commodity_members
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.pipeline import _commodity_scope_gate
from autopsy.domain.runtime_graph import NodeRole, RunGraph


def _meta(member: str, *, coord: str | None = None, manifest: dict | None = None) -> Finding:
    """A java_fingerprint ``metadata`` finding carrying the jar's self-declared CONTENT signal."""
    detail: dict = {
        "from": member.rsplit("/", 1)[-1],
        "manifest": manifest or {},
        "via": "manifest",
    }
    if coord:
        detail["maven_coordinate"] = coord
    return Finding(
        kind="metadata",
        layer=Layer.GUEST,
        summary=f"{member}: manifest",
        detail=detail,
        evidence="MANIFEST.MF",
        source_tool="java_fingerprint (python)",
        target_path=member,
    )


def _kb() -> IntakeReport:
    """A bundle (root ``SB-1.0/``): authored launcher (entry) + own unversioned jar + a bare
    name-matching jar (``SB-1.0.jar`` — the artwork) + two libs that SELF-DECLARE a Maven coordinate
    (guava/byte-buddy) + a bare old lib (antlr) + a node_modules member + a minified vendor file."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.entry_point = EntryPoint(
        path="SB-1.0/bin/Work",
        kind="executable-guess",
        authority=Authority.LLM_FALLBACK,
        evidence="launcher",
    )
    g = RunGraph()
    g.upsert("SB-1.0/bin/Work", NodeRole.ENTRY)
    for dep in (
        "SB-1.0/lib/app.jar",  # the work's OWN jar — unversioned → authored (not commodity)
        "SB-1.0/lib/SB-1.0.jar",  # bare, name matches the work → the one AMBIGUOUS case
        "SB-1.0/lib/guava-33.4.0-jre.jar",  # self-declared Maven coord → CONTENT → confident
        "SB-1.0/lib/byte-buddy-1.15.11.jar",  # self-declared Maven coord → CONTENT → confident
        "SB-1.0/lib/antlr-2.7.7.jar",  # bare, name != work → NAME fallback → confident
        "SB-1.0/node_modules/left-pad/index.js",  # vendored subtree → confident
        "SB-1.0/vendor/jquery.min.js",  # minified → confident
    ):
        g.upsert(dep, NodeRole.DATA)
    kb.run_graph = g
    # CONTENT signals from java_fingerprint: guava + byte-buddy self-declare a coordinate; antlr and
    # the artwork jar are bare (no metadata finding), so they fall to the name rule.
    kb.findings.append(_meta("SB-1.0/lib/guava-33.4.0-jre.jar", coord="com.google.guava/guava"))
    kb.findings.append(_meta("SB-1.0/lib/byte-buddy-1.15.11.jar", coord="net.bytebuddy/byte-buddy"))
    return kb


def test_classify_content_primary_name_fallback() -> None:
    v = classify_commodity_members(_kb())
    assert "SB-1.0/lib/app.jar" not in v  # authored, unversioned → not commodity
    # CONTENT: a self-declared Maven coordinate → confident, regardless of the version-named filename.
    assert v["SB-1.0/lib/guava-33.4.0-jre.jar"].confidence == "confident"
    assert "Maven coordinate" in v["SB-1.0/lib/guava-33.4.0-jre.jar"].reason
    assert v["SB-1.0/lib/byte-buddy-1.15.11.jar"].confidence == "confident"
    # NAME fallback: a bare lib whose name != the work → confident; the bare name-matching jar → ambiguous.
    assert v["SB-1.0/lib/antlr-2.7.7.jar"].confidence == "confident"
    assert v["SB-1.0/lib/SB-1.0.jar"].confidence == "ambiguous"
    assert v["SB-1.0/node_modules/left-pad/index.js"].confidence == "confident"
    assert v["SB-1.0/vendor/jquery.min.js"].confidence == "confident"


def test_content_index_blank_metadata_does_not_clobber_coordinate() -> None:
    """Clobber regression: a jar member gets a ``metadata`` finding from BOTH Tika (bulk, NO coordinate)
    and java_fingerprint (the coordinate). Order is not guaranteed — the priority-cap fold appends
    identity findings late — so a blank Tika finding folded AFTER the coordinate must not erase it. guava
    stays confident-via-COORDINATE, not the name fallback (the real surface-browser regression)."""
    kb = _kb()
    kb.findings.append(_meta("SB-1.0/lib/guava-33.4.0-jre.jar"))  # Tika-style blank, appended LAST
    v = classify_commodity_members(kb)
    assert v["SB-1.0/lib/guava-33.4.0-jre.jar"].confidence == "confident"
    assert "Maven coordinate" in v["SB-1.0/lib/guava-33.4.0-jre.jar"].reason


def test_jar_whose_coordinate_matches_work_is_exempt() -> None:
    """A jar that self-declares a Maven coordinate whose artifactId NAMES the work is the artist's own
    published jar → AUTHORED (exempt), not surfaced as commodity."""
    kb = _kb()
    # the artwork jar now carries a coordinate naming the work.
    kb.findings.append(_meta("SB-1.0/lib/SB-1.0.jar", coord="com.artist/sb"))
    v = classify_commodity_members(kb)
    assert "SB-1.0/lib/SB-1.0.jar" not in v  # coordinate matches work → authored/exempt


def test_gate_flags_ambiguous_headless() -> None:
    kb = _kb()
    _commodity_scope_gate(kb, ask=None)  # headless: no researcher
    flag = next(f for f in kb.findings if f.detail.get("signal") == "commodity-scope")
    # 5 auto-subtracted (guava + byte-buddy + antlr + node_modules + min.js); only the bare
    # name-matching artwork jar is ambiguous.
    assert flag.detail["confident_count"] == 5
    assert flag.detail["ambiguous_count"] == 1
    assert set(flag.detail["ambiguous_members"]) == {"SB-1.0/lib/SB-1.0.jar"}
    assert "researcher_scope" not in flag.detail  # never scoped headless
    assert any("researcher confirmation required" in t for t in kb.phase_trace)


def test_gate_records_researcher_answer() -> None:
    kb = _kb()
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return "app.jar is the authored work; the rest are libraries"

    _commodity_scope_gate(kb, ask=ask)
    assert asked and "AMBIGUOUS" in asked[0]
    flag = next(f for f in kb.findings if f.detail.get("signal") == "commodity-scope")
    assert flag.detail["researcher_scope"].startswith("app.jar is the authored work")
    assert any("researcher provided authored/commodity guidance" in t for t in kb.phase_trace)


def test_gate_silent_when_no_ambiguous() -> None:
    """Only confident commodity + authored → no researcher question, no fidelity-risk finding."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.entry_point = EntryPoint(
        path="w/bin/Work", kind="jar", authority=Authority.DETERMINISTIC, evidence="x"
    )
    g = RunGraph()
    g.upsert("w/bin/Work", NodeRole.ENTRY)
    g.upsert("w/node_modules/left-pad/index.js", NodeRole.DATA)  # confident only
    kb.run_graph = g
    _commodity_scope_gate(kb, ask=lambda q: "should not be asked")
    assert not any(f.detail.get("signal") == "commodity-scope" for f in kb.findings)
    assert any("0 ambiguous" in t for t in kb.phase_trace)


def test_authored_anchor_jar_flagged_ambiguous() -> None:
    """A gradle app jar named like the bundle (SurfaceBrowser-1.2.jar in SurfaceBrowser-1.2/) is
    structurally a library but a plausible AUTHORED anchor — surfaced ambiguous with an anchor note,
    never silently subtracted."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    g = RunGraph()
    g.upsert("SurfaceBrowser-1.2/bin/SurfaceBrowser", NodeRole.ENTRY)
    g.upsert("SurfaceBrowser-1.2/lib/SurfaceBrowser-1.2.jar", NodeRole.DATA)
    g.upsert("SurfaceBrowser-1.2/lib/guava-33.4.0-jre.jar", NodeRole.DATA)
    kb.run_graph = g
    kb.entry_point = EntryPoint(
        path="SurfaceBrowser-1.2/bin/SurfaceBrowser",
        kind="executable-guess",
        authority=Authority.LLM_FALLBACK,
        evidence="x",
    )
    v = classify_commodity_members(kb)
    anchor = v["SurfaceBrowser-1.2/lib/SurfaceBrowser-1.2.jar"]
    assert anchor.confidence == "ambiguous"
    assert "plausible authored anchor" in anchor.reason
    # a genuine third-party lib in the same bundle is CONFIDENT (auto-subtracted, no HITL).
    assert v["SurfaceBrowser-1.2/lib/guava-33.4.0-jre.jar"].confidence == "confident"
