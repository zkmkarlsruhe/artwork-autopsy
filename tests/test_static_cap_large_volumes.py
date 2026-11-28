"""A budget cut on a large volume is stated precisely, and the analyst's digest leads with what was read.

Measured on a 2,357-member classic-Mac disc: static-1's per-member type facts filled the 8,000
budget, the truncation record said only "5,633+ more ... were NOT examined", the 24 k digest listed
~40 per-member format lines and none of 466 decompiled movies, and the synthesis panel asked for "a
re-run without path truncation so the Director cast and score can be read" — a cast and score the
deep-read had already decompiled.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.ai.pydanticai import _bounded_digest
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain import pipeline as _pipeline
from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.phases.synthesis import report_fact_table


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _f(kind: str, i: int, tool: str = "t", summary: str = "") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary=summary or f"{kind} {i}",
        evidence="e",
        source_tool=tool,
        target_path=f"vol.unpacked/m{i}",
    )


def test_truncation_names_dropped_kinds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_pipeline, "_DEFAULT_MAX_FINDINGS", 10)
    kb = _kb()
    _add_findings(kb, [_f("behavior", i) for i in range(10)], phase="static-1")
    _add_findings(kb, [_f("metadata", i) for i in range(7)], phase="static-1")
    _add_findings(kb, [_f("media", i) for i in range(3)] + [_f("metadata", 50)], phase="static-1")
    (trunc,) = [f for f in kb.findings if f.kind == "path-truncated"]
    assert trunc.detail["dropped"] == 11
    assert trunc.detail["dropped_by_kind"] == {"metadata": 8, "media": 3}
    assert "8 metadata, 3 media" in trunc.summary
    assert "NOT examined" not in trunc.summary  # the tools ran; only the facts were not kept

    table = report_fact_table(kb)
    assert "8 metadata, 3 media" in table
    assert "the members were scanned" in table


def test_fact_table_says_what_the_deep_read_did_cover() -> None:
    kb = _kb()
    kb.findings += [_f("decompile", i, tool="decompiler-x") for i in range(4)]
    kb.findings += [_f("file-reference", i) for i in range(3)]
    table = report_fact_table(kb)
    assert "4 by decompiler-x" in table
    assert "3 behaviour / file-reference" in table


def test_digest_leads_with_code_read_facts_and_names_what_it_omits() -> None:
    kb = _kb()
    # KB order = fold order: a volume's worth of per-member type facts first, the reads last.
    kb.findings += [_f("content-type", i, tool="typer") for i in range(400)]
    kb.findings += [_f("format", i, tool="ider") for i in range(400)]
    kb.findings += [_f("behavior", i, tool="lingo", summary=f"nav {i}") for i in range(300)]
    kb.findings.append(_f("decompile", 1, tool="decompiler-x", summary="movie: 4 scripts"))
    kb.findings.append(_f("file-reference", 2, tool="score", summary="movie: score jumps"))
    digest = _bounded_digest(kb, max_chars=12_000)
    listed = digest[digest.index("FINDINGS (") :]
    assert "movie: 4 scripts" in listed and "movie: score jumps" in listed
    # code-derived behaviour outranks per-member bulk, and the omitted bulk is named by kind
    assert '"behavior"' in listed
    assert '"content-type"' not in listed
    assert "400 content-type" in listed and "400 format" in listed
    assert len(digest) <= 12_000


class _AllFiles:
    """An all-files static tool (no extension / magic filter) that records what it was run on."""

    handles_ext = None
    handles_magic = ()

    def __init__(self, fn) -> None:  # type: ignore[no-untyped-def]
        self.name = "allfiles"
        self._fn = fn

    def __call__(self, target: str, kb: IntakeReport) -> list[Finding]:
        return self._fn(target)


def test_all_files_tools_skip_appledouble_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.domain.phases import static as static_phase

    for name in ("movie", "._movie", "._orphan"):
        (tmp_path / name).write_bytes(b"x")
    seen: list[str] = []
    tool = _AllFiles(lambda t: seen.append(Path(t).name) or [])
    monkeypatch.setattr(STATIC_ANALYSIS, "for_phase", lambda phase: [tool])
    static_phase._run_static_tools(
        _kb(), tmp_path, 1, ["movie", "._movie", "._orphan"], analysis=STATIC_ANALYSIS
    )
    # the sidecar of a present data fork is that member's resource fork; an orphan stays a member
    assert sorted(seen) == ["._orphan", "movie"]


def test_repeated_member_facts_fold_into_one_finding() -> None:
    from autopsy.domain.phases.static import _AGGREGATE_MIN, _aggregate_repeats

    def carrier(i: int, types: list[str]) -> Finding:
        return Finding(
            kind="fork-carrier",
            layer=Layer.HOST,
            summary=f"m{i}: PRESERVE the resource fork",
            detail={"target": f"m{i}", "carrier": "appledouble", "resource_types": types},
            evidence="fork present",
            source_tool="forks",
            target_path=f"vol.unpacked/m{i}",
        )

    n = _AGGREGATE_MIN + 5
    found = [carrier(i, ["ICN#"]) for i in range(n)]
    found += [carrier(200 + i, ["snd "]) for i in range(n)]  # same count + summary, other fact
    found += [carrier(100 + i, ["CODE"]) for i in range(3)]  # a different fact, too few to fold
    found += [_f("format", i) for i in range(n)]  # identity: never folded
    found += [  # keyed by detail["from"] downstream: never folded
        _f("runtime", i, summary="same").model_copy(update={"detail": {"from": f"m{i}"}})
        for i in range(n)
    ]
    out = _aggregate_repeats(found)
    aggs = [f for f in out if f.detail.get("aggregated_members")]
    assert [a.detail["resource_types"] for a in aggs] == [["ICN#"], ["snd "]]
    agg = aggs[0]
    assert agg.detail["aggregated_members"] == n
    assert agg.summary == f"{n} member(s), e.g. m0: PRESERVE the resource fork"
    assert "target" not in agg.detail
    assert agg.detail["members"] == [f"vol.unpacked/m{i}" for i in range(n)]
    assert sum(1 for f in out if f.kind == "fork-carrier" and f.target_path) == 3
    assert sum(1 for f in out if f.kind == "format") == n
    assert sum(1 for f in out if f.kind == "runtime") == n
    # both aggregates survive the content-dedup fold
    kb = _kb()
    _add_findings(kb, aggs, phase="static-1")
    assert len(kb.findings) == 2


def test_unrecognised_file_yields_no_media_track(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.static.tools import media_info as mi

    blank = {"track_type": "General", "codec": None, "container": None}
    monkeypatch.setattr(mi.shutil, "which", lambda b: "/bin/true")
    monkeypatch.setattr(mi, "_probe", lambda t: ([blank], "mediainfo"))
    f = tmp_path / "picture"
    f.write_bytes(b"\x00" * 64)
    assert mi.media_info(str(f), _kb()) == []


def _rifx(codec: bytes) -> bytes:
    return b"RIFX" + (1000).to_bytes(4, "big") + codec + b"\x00" * 52


def _appledouble_type(ftype: bytes) -> bytes:
    """A minimal AppleDouble v2 sidecar with only a FinderInfo entry (type ``ftype``)."""
    import struct

    finder = ftype + b"MD93" + b"\x00" * 24
    header = struct.pack(">II16sH", 0x00051607, 0x00020000, b"\x00" * 16, 1)
    entry = struct.pack(">III", 9, len(header) + 12, len(finder))
    return header + entry + finder


def test_director_movies_route_by_content_whatever_their_name(tmp_path: Path) -> None:
    from autopsy.readers.director import build_director_deep_reader
    from autopsy.readers.ghidra import NullDeepReader
    from autopsy.readers.routing import build_routing_deep_reader
    from autopsy.static.tools.director_cast import looks_like_director_container

    router = build_routing_deep_reader(
        NullDeepReader(), subreaders={"director": build_director_deep_reader(None)}
    )
    kb = _kb()
    forked = tmp_path / "N_X.DIR"  # has a resource fork: mac_resource tags it classic_mac
    forked.write_bytes(_rifx(b"MV93"))
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.HOST,
            summary="N_X.DIR: classic Mac appledouble carrier",
            detail={"module_id": "classic_mac", "carrier": "appledouble"},
            evidence="e",
            source_tool="mac_resource",
            target_path=str(forked),
        )
    )
    bare = tmp_path / "3:1_Chapter"  # no extension at all
    bare.write_bytes(_rifx(b"MV93"))
    xfir = tmp_path / "scene"  # little-endian container, codec stored reversed
    xfir.write_bytes(b"XFIR" + b"\x00" * 4 + b"39VM" + b"\x00" * 52)
    typed = tmp_path / "typed"  # no magic in the data fork; the Finder type says movie
    typed.write_bytes(b"\x00" * 64)
    (tmp_path / "._typed").write_bytes(_appledouble_type(b"MV95"))
    for movie in (forked, bare, xfir, typed):
        assert router.route_runtime(str(movie), kb) == "director", movie.name
    projector = tmp_path / "proj"  # a projector's APPL wrapper is not a decompilable movie
    projector.write_bytes(_rifx(b"APPL"))
    assert not looks_like_director_container(str(projector))
    assert router.route_runtime(str(projector), _kb()) == "content"


def test_extensionless_director_movie_becomes_a_deep_read_node(tmp_path: Path) -> None:
    from autopsy.domain.graph.build import build_run_graph
    from autopsy.domain.runtime_graph import NodeRole

    root = tmp_path / "disc.unpacked"
    root.mkdir()
    (root / "3:1_Chapter").write_bytes(_rifx(b"MV93"))
    (root / "notes").write_bytes(b"plain data")
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)
    movie = graph.get("3:1_Chapter")
    assert movie is not None and movie.role is NodeRole.BINARY and movie.important
    other = graph.get("notes")
    assert other is not None and other.role is NodeRole.DATA


def test_persisted_output_inventory_reads_the_report_beside_a_large_tree(tmp_path: Path) -> None:
    """Order-independent and not starved by file count: the report holding every indicator site
    must be read even when a decompiled tree of thousands of files sits beside it."""
    from autopsy.readers.routing import _net_probe_persisted_output

    tree = tmp_path / "out"
    tree.mkdir()
    for i in range(600):
        (tree / f"script{i:04}.ls").write_text("on exitFrame\n  go to frame 1\nend\n")
    report = tmp_path / "report.json"
    report.write_text('{"strings": ["getNetText(\\"http://feed.example.org/a.txt\\")"]}')
    found = [
        Finding(
            kind="decompile",
            layer=Layer.GUEST,
            summary="m: decompiled",
            detail={"outdir": str(tree), "report_path": str(report)},
            evidence="e",
            source_tool="t",
            target_path=str(tmp_path / "m.dir"),
        )
    ]
    out = _net_probe_persisted_output(str(tmp_path / "m.dir"), found)
    assert out is not None and "report.json" in out.detail["indicator_files"]
    assert "files_unread" not in out.detail
