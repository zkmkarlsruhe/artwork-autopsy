"""Finding-budget noise + decompile-target dedup (synthetic fixtures only).

* a missing tool is ONE finding per job, carrying how many runs it skipped — not one per member;
* bulk ``metadata`` folds after structural facts, so the per-phase budget drops the firehose first;
* Tika blocks with only bookkeeping keys (EmptyParser answers) are not emitted;
* byte-identical decompile targets are deep-read once, the cap counts distinct contents, and the
  copies are recorded as provenance.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import (
    ContentCopies,
    DecompileResult,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.phases import static as static_phase
from autopsy.domain.phases.deepread import _deep_read_phase
from autopsy.domain.ports import Limits
from autopsy.domain.runtime_graph import GraphNode, NodeRole, RunGraph
from autopsy.static.tools import extract_meta as em


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


class _Spec:
    handles_ext = None
    handles_magic = ()

    def __init__(self, name: str, fn) -> None:  # type: ignore[no-untyped-def]
        self.name = name
        self._fn = fn

    def __call__(self, target: str, kb: IntakeReport) -> list[Finding]:
        return self._fn(target)


def _f(kind: str, target: str, tool: str = "t", **detail: object) -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary=f"{kind} {Path(target).name}",
        detail=dict(detail),
        evidence="synthetic",
        source_tool=tool,
        target_path=target,
    )


def _missing(target: str) -> Finding:
    return Finding(
        kind="tool-missing",
        layer=Layer.GUEST,
        summary="fakebin not installed; extraction skipped",
        detail={"binary": "fakebin"},
        evidence="which returned None",
        source_tool="fake (fakebin)",
        target_path=target,
    )


def _use(monkeypatch: pytest.MonkeyPatch, *specs: _Spec) -> None:
    monkeypatch.setattr(STATIC_ANALYSIS, "for_phase", lambda phase: list(specs))


@pytest.mark.parametrize("workers", [1, 4])
def test_tool_missing_is_one_finding_per_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, workers: int
) -> None:
    _use(monkeypatch, _Spec("fake", lambda t: [_missing(t)]))
    kb = _kb()
    targets = [f"m{i}" for i in range(30)]
    static_phase._run_static_tools(
        kb, tmp_path, 1, targets, max_workers=workers, analysis=STATIC_ANALYSIS
    )
    static_phase._run_static_tools(
        kb, tmp_path, 1, ["bundle.zip"], analysis=STATIC_ANALYSIS
    )  # a later pass merges in
    hits = [f for f in kb.findings if f.kind == "tool-missing"]
    assert len(hits) == 1
    assert hits[0].target_path is None
    assert hits[0].detail["skipped_runs"] == 31
    assert "31 target run(s)" in hits[0].summary
    assert len(hits[0].detail["sample"]) == 5  # type: ignore[arg-type]


def test_unpack_does_not_reextract_an_expanded_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-run replaced the tree wholesale, deleting files derived next to its members since."""
    calls: list[str] = []
    _use(monkeypatch, _Spec("unpack", lambda t: calls.append(Path(t).name) or []))
    (tmp_path / "disc.iso").write_bytes(b"x")
    (tmp_path / "disc.iso.unpacked").mkdir()
    (tmp_path / "other.zip").write_bytes(b"x")
    static_phase._run_static_tools(
        _kb(), tmp_path, 1, ["disc.iso", "other.zip"], analysis=STATIC_ANALYSIS
    )
    assert calls == ["other.zip"]


def test_bulk_metadata_yields_to_structural_findings_under_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autopsy.domain import pipeline

    monkeypatch.setattr(pipeline, "_DEFAULT_MAX_FINDINGS", 10)
    # The bulk tool sorts (and runs) FIRST; before the fix it spent the whole budget.
    _use(
        monkeypatch,
        _Spec("a_bulk", lambda t: [_f("metadata", t)]),
        _Spec("z_struct", lambda t: [_f("runtime", t)]),
    )
    kb = _kb()
    static_phase._run_static_tools(
        kb, tmp_path, 1, [f"m{i}" for i in range(8)], analysis=STATIC_ANALYSIS
    )
    kinds = [f.kind for f in kb.findings]
    assert kinds.count("runtime") == 8
    assert kinds.count("metadata") == 2
    assert any(f.kind == "path-truncated" for f in kb.findings)


def test_tika_bookkeeping_only_block_is_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = {
        "X-TIKA:Parsed-By": "org.apache.tika.parser.EmptyParser",
        "X-TIKA:Parsed-By-Full-Set": "org.apache.tika.parser.EmptyParser",
        "X-TIKA:parse_time_millis": "1",
        "X-TIKA:embedded_depth": "0",
        "Content-Length": "608",
        "Content-Type": "application/octet-stream",
    }
    monkeypatch.setattr(em, "_tika_base_url", lambda: "http://tika")
    sample = tmp_path / "fork"
    sample.write_bytes(b"\x00\x05\x16\x07" + b"\x00" * 60)

    monkeypatch.setattr(em, "_request_rmeta", lambda url, data: [empty])
    assert em.extract_meta(str(sample), _kb()) == []

    monkeypatch.setattr(
        em, "_request_rmeta", lambda url, data: [{**empty, "X-TIKA:content": " \n"}]
    )
    assert em.extract_meta(str(sample), _kb()) == []

    for extra in ({"tiff:ImageWidth": "64"}, {"X-TIKA:content": "hello"}):
        monkeypatch.setattr(em, "_request_rmeta", lambda url, data, x=extra: [{**empty, **x}])
        out = em.extract_meta(str(sample), _kb())
        assert [f.kind for f in out] == ["metadata"]


class _Recorder:
    available = True

    def __init__(self) -> None:
        self.seen: list[str] = []

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        name = Path(target).name
        self.seen.append(name)
        kb.decompile_results.append(DecompileResult(from_member=name, outdir=f"/out/{name}"))
        ref = _f("file-reference", target, tool="recorder", references=["payload.cst"])
        ref = ref.model_copy(update={"detail": {**ref.detail, "from": name}})
        return [_f("behavior", target, tool="recorder"), ref]


def _casts(tmp_path: Path, important: str | None = None) -> IntakeReport:
    # Three carriers ship the same movie A; one ships a distinct movie B.
    blobs = {"p1.cast-0.dir": b"A", "p2.cast-0.dir": b"A", "p3.cast-0.dir": b"A"}
    blobs["p4.cast-0.dir"] = b"B"
    for name, data in blobs.items():
        (tmp_path / name).write_bytes(b"RIFX" + data * 32)
    kb = _kb()
    nodes = [GraphNode(id="readme.txt", role=NodeRole.DATA, important=True)]
    nodes += [GraphNode(id=n, role=NodeRole.ASSET, important=n == important) for n in blobs]
    (tmp_path / "readme.txt").write_text("hi")
    kb.run_graph = RunGraph(nodes=nodes)
    return kb


@pytest.mark.asyncio
async def test_identical_casts_are_decompiled_once_and_cap_counts_distinct(
    tmp_path: Path,
) -> None:
    kb = _casts(tmp_path)
    reader = _Recorder()
    await _deep_read_phase(
        kb,
        tmp_path,
        deep_reader=reader,
        limits=Limits(decompile_target_cap=2),
        analysis=STATIC_ANALYSIS,
    )
    # cap 2 over 4 nodes used to read p1 + p2 (identical); now it reads both DISTINCT movies.
    assert sorted(reader.seen) == ["p1.cast-0.dir", "p4.cast-0.dir"]
    assert all(n.deep_read for n in kb.run_graph.nodes)
    notes = [f for f in kb.findings if f.source_tool == "deep-read (content dedup)"]
    assert len(notes) == 1
    assert notes[0].detail["identical_copies"] == [
        "p1.cast-0.dir",
        "p2.cast-0.dir",
        "p3.cast-0.dir",
    ]
    assert [(c.read_as, c.copies, c.outdirs) for c in kb.content_copies] == [
        (
            "p1.cast-0.dir",
            ["p1.cast-0.dir", "p2.cast-0.dir", "p3.cast-0.dir"],
            ["/out/p1.cast-0.dir"],
        )
    ]
    # each copy keeps its own outgoing references (re-anchored), so its graph edges survive
    refs = {f.detail["from"] for f in kb.findings if f.kind == "file-reference"}
    assert refs == {"p1.cast-0.dir", "p2.cast-0.dir", "p3.cast-0.dir", "p4.cast-0.dir"}


@pytest.mark.asyncio
async def test_cast_copy_of_a_top_n_read_is_not_reread(tmp_path: Path) -> None:
    kb = _casts(tmp_path, important="p2.cast-0.dir")
    reader = _Recorder()
    await _deep_read_phase(
        kb,
        tmp_path,
        deep_reader=reader,
        limits=Limits(decompile_target_cap=1),
        analysis=STATIC_ANALYSIS,
    )
    assert sorted(reader.seen) == ["p2.cast-0.dir", "p4.cast-0.dir"]
    notes = [f for f in kb.findings if f.source_tool == "deep-read (content dedup)"]
    assert notes[0].detail["read_as"] == "p2.cast-0.dir"
    assert len(notes[0].detail["identical_copies"]) == 3  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_identical_executables_are_not_deduplicated(tmp_path: Path) -> None:
    """An exe's reader may resolve the layout around it, so equal bytes are not equal input."""
    for d in ("one", "two"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "player.exe").write_bytes(b"MZ" + b"\x00" * 64)
    kb = _kb()
    kb.run_graph = RunGraph(
        nodes=[
            GraphNode(id=f"{d}/player.exe", role=NodeRole.BINARY, important=True)
            for d in ("one", "two")
        ]
    )
    reader = _Recorder()
    await _deep_read_phase(kb, tmp_path, deep_reader=reader, analysis=STATIC_ANALYSIS)
    assert reader.seen == ["player.exe", "player.exe"]
    assert not [f for f in kb.findings if f.source_tool == "deep-read (content dedup)"]


class _Scanner:
    """Emits one seam-causal finding per decompiled source, owned like the real codesem pass."""

    def __init__(self, seam: str) -> None:
        self.seam = seam

    async def causal_scan(self, sources: list[tuple[str, ...]]) -> list[Finding]:
        out = []
        for _abs, label, kind, owner, _rt, _tool in sources:
            if kind != "decompiled":
                continue
            f = _f("causal-endpoint", owner, tool="code-semantics")
            detail = {"via": "seam-causal", "seam": self.seam, "source_kind": kind}
            out.append(f.model_copy(update={"detail": {**detail, "source_file": label}}))
        return out


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("seam", "members", "want"),
    [
        # bare name, present ONLY next to the copy: the read keeps the reader's seam
        (
            "data.txt",
            ["d2/data.txt"],
            {"d1/m.dir": "data.txt", "d2/m.dir": "d2/data.txt"},
        ),
        # relative path, present next to BOTH: the read's seam is recovered to d1/ in place; the
        # copy must re-anchor from the ORIGINAL seam (was: d2/d1/assets/... -> stuck on d1's file)
        (
            "assets/data.txt",
            ["d1/assets/data.txt", "d2/assets/data.txt"],
            {"d1/m.dir": "d1/assets/data.txt", "d2/m.dir": "d2/assets/data.txt"},
        ),
    ],
)
async def test_causal_results_reanchor_onto_copies_in_other_directories(
    tmp_path: Path, seam: str, members: list[str], want: dict[str, str]
) -> None:
    """Decompiled once; a copy in ANOTHER directory gets the read's causal facts with its relative
    seam bound to the sibling next to IT. A same-directory copy gets nothing new (provenance only)."""
    from autopsy.domain.phases.causal import _causal_phase

    outdir = tmp_path / "analysis" / "director" / "m"
    outdir.mkdir(parents=True)
    (outdir / "main.ls").write_text("on startMovie\nend\n")
    kb = _kb()
    kb.decompile_results.append(DecompileResult(from_member="d1/m.dir", outdir=str(outdir)))
    kb.content_copies.append(
        ContentCopies(
            read_as="d1/m.dir",
            copies=["d1/m.dir", "d1/m-copy.dir", "d2/m.dir"],
            sha256="0" * 64,
            outdirs=[str(outdir)],
        )
    )
    all_members = ["d1/m.dir", "d1/m-copy.dir", "d2/m.dir", *members]
    await _causal_phase(kb, tmp_path, all_members, deep_reader=_Scanner(seam))  # type: ignore[arg-type]
    got = {f.target_path: f.detail["seam"] for f in kb.findings if f.kind == "causal-endpoint"}
    assert got == want  # and the same-directory copy d1/m-copy.dir is not duplicated


@pytest.mark.asyncio
async def test_same_basename_groups_keep_distinct_owners_through_to_causal(tmp_path: Path) -> None:
    """Readers report the BASENAME as from_member; two different movies of the same name (each with
    a copy elsewhere) collided on the causal label, so neither copy got results. Deep-read now stamps
    the canonical member id on the results it owns."""
    from autopsy.domain.phases.causal import _causal_phase

    class _Decompiler:
        available = True

        async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
            out = tmp_path / "analysis" / "director" / f"t{len(kb.decompile_results)}"
            out.mkdir(parents=True)
            (out / "main.ls").write_text("on x\nend\n")
            name = Path(target).name
            kb.decompile_results.append(DecompileResult(from_member=name, outdir=str(out)))
            return [_f("decompile", target, tool="dec")]

    ids = {"a/m.dir": b"X", "b/m.dir": b"Y", "c/m.dir": b"X", "d/m.dir": b"Y"}
    for rel, data in ids.items():
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_bytes(b"RIFX" + data * 16)
    kb = _kb()
    kb.run_graph = RunGraph(
        nodes=[GraphNode(id=i, role=NodeRole.ASSET, important=True) for i in ids]
    )
    await _deep_read_phase(kb, tmp_path, deep_reader=_Decompiler(), analysis=STATIC_ANALYSIS)
    assert sorted(r.from_member for r in kb.decompile_results) == ["a/m.dir", "b/m.dir"]
    await _causal_phase(kb, tmp_path, list(ids), deep_reader=_Scanner("x.txt"))  # type: ignore[arg-type]
    owners = sorted(str(f.target_path) for f in kb.findings if f.kind == "causal-endpoint")
    assert owners == ["a/m.dir", "b/m.dir", "c/m.dir", "d/m.dir"]


class _SourceRecorder:
    def __init__(self) -> None:
        self.sources: list[tuple[str, ...]] = []

    async def causal_scan(self, sources: list[tuple[str, ...]]) -> list[Finding]:
        self.sources = list(sources)
        return []


def _trees(tmp_path: Path, kb: IntakeReport, sizes: list[int]) -> None:
    for t, n in enumerate(sizes):
        out = tmp_path / "analysis" / "director" / f"m{t}"
        out.mkdir(parents=True)
        for i in range(n):
            (out / f"s{i}.ls").write_text("on x\nend\n")
        kb.decompile_results.append(DecompileResult(from_member=f"m{t}.dir", outdir=str(out)))


@pytest.mark.asyncio
async def test_causal_cap_binds_per_tree_so_no_tree_is_starved(tmp_path: Path) -> None:
    """A flat cap let the first trees' scripts starve the rest; every tree under its cap is read."""
    from autopsy.domain.phases.causal import _causal_phase

    kb = _kb()
    _trees(tmp_path, kb, [2, 2, 2])  # 6 scripts in total, more than the cap of 2
    rec = _SourceRecorder()
    await _causal_phase(
        kb, tmp_path, [], deep_reader=rec, limits=Limits(causal_cap=2, causal_tree_cap=2)
    )  # type: ignore[arg-type]
    assert len(rec.sources) == 6
    assert not [f for f in kb.findings if f.kind == "coverage-gap"]
    assert any(t.startswith("causal: scanned 0 original + 6 decompiled") for t in kb.phase_trace)


@pytest.mark.asyncio
async def test_causal_cap_overflow_is_a_finding_with_true_counts(tmp_path: Path) -> None:
    from autopsy.domain.phases.causal import _causal_phase

    kb = _kb()
    _trees(tmp_path, kb, [3, 1])
    members = ["a.js", "b.js", "c.js"]
    rec = _SourceRecorder()
    limits = Limits(causal_cap=2, causal_tree_cap=2)
    await _causal_phase(kb, tmp_path, members, deep_reader=rec, limits=limits)  # type: ignore[arg-type]
    kinds = [s[2] for s in rec.sources]
    assert kinds.count("decompiled") == 3 and kinds.count("original") == 2
    gap = [f for f in kb.findings if f.kind == "coverage-gap"]
    assert len(gap) == 1
    assert (gap[0].detail["skipped_decompiled"], gap[0].detail["skipped_original"]) == (1, 1)
    assert any(
        "scanned 2 original + 3 decompiled" in t and "1 decompiled + 1 original" in t
        for t in kb.phase_trace
    )


class _RiskRecorder(_Recorder):
    """Every read movie carries a fidelity risk (e.g. a CPU-paced tempo)."""

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        self.seen.append(Path(target).name)
        return [_f("fidelity_risk", target, tool="recorder", behavior="cpu-paced-tempo")]


@pytest.mark.asyncio
async def test_fidelity_risk_of_identical_copies_is_one_risk_naming_them(tmp_path: Path) -> None:
    kb = _casts(tmp_path)
    await _deep_read_phase(
        kb, tmp_path, deep_reader=_RiskRecorder(), limits=Limits(), analysis=STATIC_ANALYSIS
    )
    risks = [f for f in kb.findings if f.kind == "fidelity_risk"]
    assert len(risks) == 2  # one per DISTINCT movie (A, B), not one per copy
    by_movie = {Path(str(f.target_path)).name: f.detail.get("identical_copies") for f in risks}
    assert by_movie == {
        "p1.cast-0.dir": ["p1.cast-0.dir", "p2.cast-0.dir", "p3.cast-0.dir"],
        "p4.cast-0.dir": None,  # no copies — nothing to list
    }
