"""Host-layer projection: the facts the readers already established reach the host chapter."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo

# ---------------------------------------------------------------------------
# The host chapter. `_project_host` only ever knew PE machine codes, so any work for another
# processor reported "Arch: unknown / Resolution: unknown" while every finding carried the answer.
# ---------------------------------------------------------------------------


def _f(kind: str, detail: dict) -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary="x",
        detail=detail,
        evidence="e",
        source_tool="t",
        confidence=Confidence.HIGH,
    )


def test_host_arch_comes_from_the_readers_that_already_decided_it() -> None:
    """mac_resource decides 68k vs ppc from resource types; amiga_hunk reports m68k."""
    from autopsy.domain.graph.projection import _arch_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [
        _f("content-type", {"arch": "68k"}),
        _f("content-type", {"arch": "m68k"}),  # same processor, other reader's vocabulary
        _f("content-type", {"arch": "unknown"}),  # honest unknowns must not become an answer
        _f("content-type", {}),
    ]
    assert _arch_from_findings(kb) == "68k"


def test_two_machine_installation_names_both_architectures() -> None:
    """A work spanning two machines is a fact about the work, not a majority to resolve away."""
    from autopsy.domain.graph.projection import _arch_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [_f("content-type", {"arch": "68k"}), _f("content-type", {"arch": "ppc"})]
    assert _arch_from_findings(kb) == "68k, ppc"


def test_no_arch_evidence_stays_unknown() -> None:
    from autopsy.domain.graph.projection import _arch_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(_f("content-type", {"arch": "unknown"}))
    assert _arch_from_findings(kb) is None


def test_display_takes_the_dominant_geometry_and_its_mode() -> None:
    """The artwork's own frames outnumber stray icons; the mode is identity-defining, not decor."""
    from autopsy.domain.graph.projection import _display_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [
        _f("content-type", {"width": 736, "height": 482, "display_modes": ["hires", "lace"]}),
        _f("content-type", {"width": 736, "height": 482}),
        _f("content-type", {"width": 32, "height": 32}),  # an icon must not win
    ]
    resolution, display = _display_from_findings(kb)
    assert resolution == "736x482 (2 images)"
    assert display == "hires+lace"


def test_display_without_images_stays_unknown() -> None:
    from autopsy.domain.graph.projection import _display_from_findings

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert _display_from_findings(kb) == (None, None)


def test_codesem_gate_admits_every_imperative_language_we_can_parse() -> None:
    """Grammar without a gate entry is dead work: analyzers, queries and tests exist and never run.

    `.tcl` / `.awk` / `.ps1` / `.jsx` were in exactly that state. The remaining difference to
    `LANG_BY_EXT` is deliberate and is spelled out at the definition — not-imperative markup, and
    the compiled languages that arrive as decompiled output on the causal path instead.
    """
    from autopsy.domain.phases.codesem import _SOURCE_EXTS
    from autopsy.readers.codesem.parse import LANG_BY_EXT

    for ext in (".tcl", ".awk", ".ps1", ".jsx", ".ts", ".tsx"):
        assert ext in _SOURCE_EXTS, f"{ext} has a grammar but the phase never reads it"
        assert ext in LANG_BY_EXT

    # everything the gate admits must be parseable, or the pass reads a file it cannot analyse
    assert not (_SOURCE_EXTS - set(LANG_BY_EXT))

    # the excluded set stays excluded on purpose (see the comment at _SOURCE_EXTS)
    for ext in (".css", ".xml", ".c", ".java", ".cs", ".ls"):
        assert ext not in _SOURCE_EXTS


def test_source_map_recovers_the_authored_sources(tmp_path: Path) -> None:
    """A build that shipped its map usually shipped the sources inside it — verbatim, not rebuilt.

    For a work of net art from the bundler era that array is the only place the artist's own naming,
    structure and comments survive; the minified bundle beside it says nothing.
    """
    import json as _json

    from autopsy.static.tools.source_map import source_map

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    work = tmp_path / "w.zip.unpacked" / "js"
    work.mkdir(parents=True)
    m = work / "bundle.min.js.map"
    m.write_text(
        _json.dumps(
            {
                "version": 3,
                "file": "bundle.min.js",
                "sources": ["webpack://app/src/sketch.js", "webpack://app/node_modules/three.js"],
                "sourcesContent": ["// the drawing loop\nfunction draw(){}\n", "/* vendor */\n"],
            }
        )
    )

    out = source_map(str(m), kb)
    container = next(f for f in out if f.kind == "content-type")
    assert container.detail["source_count"] == 2
    assert container.detail["authored_sources"] == [
        "webpack://app/src/sketch.js"
    ]  # vendor excluded

    dec = next(f for f in out if f.kind == "decompile")
    root = Path(dec.detail["outdir"])
    assert (root / "app/src/sketch.js").read_text().startswith("// the drawing loop")
    assert [r.tool for r in kb.decompile_results] == ["source_map-sourcesContent"]


def test_source_map_without_contents_still_names_the_sources(tmp_path: Path) -> None:
    """A map with no `sourcesContent` still names the files the work was built from."""
    import json as _json

    from autopsy.static.tools.source_map import source_map

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    m = tmp_path / "b.js.map"
    m.write_text(_json.dumps({"version": 3, "sources": ["src/a.js", "src/b.js"]}))

    out = source_map(str(m), kb)
    assert len(out) == 1 and out[0].detail["has_contents"] is False
    assert kb.decompile_results == []


def test_non_source_map_json_is_not_claimed(tmp_path: Path) -> None:
    from autopsy.static.tools.source_map import source_map

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    f = tmp_path / "package.map"
    f.write_text('{"name": "not-a-map"}')
    assert source_map(str(f), kb) == []


def test_vrml_comments_reach_the_artist_hand(tmp_path: Path) -> None:
    """VRML/X3D is plain text with '#' comments — a 1990s web-3D work has its notes nowhere else."""
    from autopsy.domain.artist_hand import _SOURCE_EXTS, harvest_artist_hand

    assert {".wrl", ".x3d"} <= _SOURCE_EXTS
    ws = tmp_path / "unpacked"
    ws.mkdir()
    (ws / "world.wrl").write_text("# scene by the artist, 1997\nShape { }\n")
    assert any("scene by the artist" in n.summary for n in harvest_artist_hand(ws))
