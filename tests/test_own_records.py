"""Autopsy's own record under ``analysis/`` is never read back as evidence about the work.

A job's ``analysis/`` dir holds the deep readers' decompiled trees (real evidence) AND the record
autopsy writes about the work. The record carries the runtime catalog's tool suggestions (decompiler
project URLs); read back through the analyst's workspace they became "observed" artwork endpoints
and were then archive-falsified as if the work phoned home to them.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.own_records import from_own_record, is_own_record

TOOL_URL = "https://github.com/NationalSecurityAgency/ghidra"
WORK_URL = "http://work-backend.example.net/cgi-bin/feed"


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


def _job(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A local-storage job dir: ``<job>/work.zip.unpacked/`` members + ``<job>/analysis/`` holding
    autopsy's own record (with a catalog tool URL) next to a decompiled tree (with a real URL)."""
    job = tmp_path / "jobs" / "job-1"
    unpacked = job / "work.zip.unpacked"
    unpacked.mkdir(parents=True)
    (unpacked / "readme.txt").write_text("a work\n")
    analysis = job / "analysis"
    (analysis / "kb").mkdir(parents=True)
    record = {"findings": [{"kind": "runtime-suggestion", "detail": {"url": TOOL_URL}}]}
    for name in ("manifest.checkpoint.json", "manifest.json", "behavior-map.json"):
        (analysis / name).write_text(json.dumps(record, indent=2))
    (analysis / "kb" / "40-runtime.md").write_text(f"- tool: {TOOL_URL}\n")
    (analysis / "report.html").write_text(f"<a href='{TOOL_URL}'>tool</a>\n")
    (analysis / ".manifest.json.abc123.tmp").write_text(TOOL_URL)
    dec = analysis / "director" / "movie-1"
    dec.mkdir(parents=True)
    (dec / "movie.ls").write_text(f'on startMovie\n  getNetText("{WORK_URL}")\nend\n')
    return job, unpacked, analysis


def test_is_own_record_names_the_record_not_the_decompile() -> None:
    assert is_own_record("/state/jobs/j/analysis/manifest.checkpoint.json")
    assert is_own_record("analysis:manifest.checkpoint.json:4071")
    assert is_own_record("analysis/kb/40-runtime.md")
    assert is_own_record("analysis/finder-layout/ab12.png")
    assert is_own_record("/d/analysis/.report.pdf.tmp")
    assert is_own_record("/d/analysis/.runbook.md.x9y.tmp")
    assert not is_own_record("analysis:director/movie-1/movie.ls:2")
    assert not is_own_record("/d/analysis/director/m/manifest.json")  # a decompiled file's name
    assert not is_own_record("work.zip.unpacked/manifest.json")  # a work's own manifest
    assert not is_own_record("")


def test_every_file_the_record_writers_produce_is_an_own_record(tmp_path: Path) -> None:
    """The ONE place the record's names live must cover every file the writers create — a new
    deliverable added without registering it would be read back as evidence again."""
    from autopsy.domain.kb import build_kb
    from autopsy.domain.preflight import PreflightReport
    from autopsy.domain.runbook import build_runbook, build_suggestions
    from autopsy.jobs.execute import confirm_marker_path, write_preflight
    from autopsy.report.artifacts import write_artifacts, write_checkpoint

    dest = tmp_path / "analysis"
    kb = _kb()
    png = tmp_path / "schematic.png"
    png.write_bytes(b"\x89PNG\r\n")
    kb.findings.append(
        Finding(
            kind="finder-layout",
            layer=Layer.GUEST,
            summary="volume layout",
            detail={"schematic": "finder-layout/ab12.png", "schematic_file": str(png)},
            evidence="t",
            source_tool="t",
            confidence=Confidence.LOW,
        )
    )
    write_preflight(str(dest), PreflightReport())
    confirm_marker_path(str(dest)).touch()
    write_checkpoint(dest, build_kb(kb))
    seen = {p for p in dest.rglob("*") if p.is_file()}
    write_artifacts(
        dest, build_kb(kb), build_runbook(kb), build_suggestions(kb), understand_md="x", pdf=False
    )
    seen |= {p for p in dest.rglob("*") if p.is_file()}
    (dest / "report.pdf").write_bytes(b"%PDF")  # the export (subprocess) writes this name
    seen.add(dest / "report.pdf")
    assert len(seen) > 10
    assert [p for p in seen if not is_own_record(p)] == []


def test_analyst_workspace_hides_the_record_but_keeps_the_decompile(tmp_path: Path) -> None:
    """list_tree / grep_sources / read_slice never see the record; the decompiled tree stays
    visible and its URL is auto-captured. Both layouts: ``analysis`` as its own root, and nested
    inside the member root (no single ``*.unpacked`` subtree)."""
    from autopsy.ai.investigate import (
        InvestigationDeps,
        _to_report,
        grep_sources,
        list_tree,
        read_slice,
    )
    from autopsy.ai.investigate.report import _InvestigationOutput
    from autopsy.domain.pipeline import _evidence_workspace

    job, _unpacked, analysis = _job(tmp_path)
    ws = _evidence_workspace(job, str(analysis))
    assert [r.label for r in ws.roots] == ["unpacked", "analysis"]
    for roots in (
        [(r.label, Path(r.path).resolve()) for r in ws.roots],
        [("unpacked", job.resolve())],  # the record nested under the member root
    ):
        deps = InvestigationDeps(kb=_kb(), roots=roots)
        ctx = SimpleNamespace(deps=deps)
        listed = " ".join(list_tree(ctx)["entries"])
        assert "movie.ls" in listed
        assert "manifest" not in listed and "report.html" not in listed and "kb/" not in listed
        hits = grep_sources(ctx, r"https?://")["hits"]
        assert hits and all(WORK_URL in h for h in hits)
        lbl = roots[-1][0]
        rel = "" if lbl == "analysis" else "analysis/"
        assert "error" in read_slice(ctx, f"{lbl}:{rel}manifest.checkpoint.json")
        assert "error" in read_slice(ctx, f"{lbl}:{rel}kb/40-runtime.md")
        assert WORK_URL in read_slice(ctx, f"{lbl}:{rel}director/movie-1/movie.ls")["text"]

        urls = {
            f.detail["url"]
            for f in _to_report(_InvestigationOutput(), deps, steps=1, model_name="m").findings
            if f.kind == "dead-link"
        }
        assert urls == {WORK_URL}


def test_auto_capture_and_folds_drop_own_record_provenance() -> None:
    """Defence in depth: even if a URL from the record reaches the analyst (a future reader, a
    prompt), it is never captured, and a finding sourced from the record never enters the KB."""
    from autopsy.ai.investigate import InvestigationDeps
    from autopsy.ai.investigate.tools.accumulator import _auto_capture_endpoints, _merge_findings
    from autopsy.domain.phases.findings import _add_findings, _add_findings_priority

    deps = InvestigationDeps(kb=_kb(), roots=[])
    _auto_capture_endpoints(deps, TOOL_URL, "analysis:manifest.checkpoint.json:4071")
    _auto_capture_endpoints(deps, WORK_URL, "analysis:director/movie-1/movie.ls:2")
    assert [n["summary"] for n in deps.notes] == [WORK_URL]

    def _f(url: str, where: str) -> Finding:
        return Finding(
            kind="dead-link",
            layer=Layer.NETWORK,
            summary=f"endpoint {url}",
            detail={"url": url},
            evidence="t",
            source_tool="investigate/t",
            confidence=Confidence.LOW,
            target_path=where,
        )

    own = [
        _f(TOOL_URL, "analysis:manifest.checkpoint.json:4071"),
        _f(TOOL_URL, "analysis/behavior-map.checkpoint.json"),
    ]
    real = _f(WORK_URL, "analysis:director/movie-1/movie.ls:2")
    assert all(from_own_record(f) for f in own) and not from_own_record(real)
    for fold in (_add_findings, _add_findings_priority, _merge_findings):
        kb = _kb()
        fold(kb, [*own, real])
        assert [f.detail["url"] for f in kb.findings] == [WORK_URL], fold.__name__


def test_artist_hand_never_harvests_the_record(tmp_path: Path) -> None:
    from autopsy.domain.artist_hand import harvest_artist_hand

    job, _unpacked, analysis = _job(tmp_path)
    (analysis / "manifest.checkpoint.json").write_text('{"x": "// Copyright the catalog"}\n')
    (analysis / "director" / "movie-1" / "movie.ls").write_text("-- written by hand\nend\n")
    sources = {n.target_path for n in harvest_artist_hand(job)}
    assert sources and not any(is_own_record(s or "") for s in sources)
    assert any("director/movie-1/movie.ls" in (s or "") for s in sources)


def test_catalog_tool_urls_never_become_endpoints() -> None:
    """The runtime-suggestion finding carries the catalog's analysis_plan / re_runner tool URLs; no
    record builder (graph projection, network config, runbook) turns them into an endpoint."""
    from autopsy.domain.graph.projection import project
    from autopsy.domain.network_profile import build_network_profile
    from autopsy.domain.runbook import build_runbook
    from autopsy.runtime.catalog import load_catalog

    mods, _fallback = load_catalog()
    tool_urls: set[str] = set()
    kb = _kb()
    for mod in mods:
        urls = {
            str(s["url"]) for s in mod.analysis_plan if isinstance(s, dict) and s.get("url")
        } | {u for u in json.dumps(mod.re_runner).split('"') if "://" in u}
        if not urls:
            continue
        tool_urls |= urls
        kb.findings.append(
            Finding(
                kind="runtime-suggestion",
                layer=Layer.GUEST,
                summary=f"supply the engine: {mod.suggested_engine}",
                detail={
                    "module_id": mod.id,
                    "analysis_plan": mod.analysis_plan,
                    "re_runner": mod.re_runner,
                },
                evidence="t",
                source_tool="runtime-dispatch (catalog)",
                confidence=Confidence.MEDIUM,
            )
        )
    assert TOOL_URL in tool_urls
    project(kb)
    out = json.dumps(build_network_profile(kb)) + build_runbook(kb).model_dump_json()
    out += json.dumps([f.detail.get("url", "") for f in kb.findings])
    assert not [u for u in tool_urls if u in out]


@pytest.mark.parametrize("name", ["report.pdf", "suggestions.json", "network-config.json"])
def test_mcp_import_gate_refuses_a_record_file(tmp_path: Path, name: str) -> None:
    """The model-written ``binary_path`` of a decompiler import goes through the same jail."""
    import asyncio

    from autopsy.ai.pydanticai import _binary_import_gate
    from autopsy.domain.model import Workspace, WorkspaceRoot

    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / name).write_bytes(b"x")
    gate = _binary_import_gate(
        Workspace(roots=[WorkspaceRoot(label="analysis", path=str(analysis))])
    )
    out = asyncio.run(gate(None, None, "import_binary", {"binary_path": str(analysis / name)}))
    assert str(out).startswith("REFUSED")
