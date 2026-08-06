"""The typed decompile→causal handback (P4/H6): domain.pipeline.decompile_results parses each
decompile/disasm Finding into a validated DecompileResult, and flags — never silently drops — a
finding that carries no outdir."""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.pipeline import decompile_results, record_decompile_results


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _decompile(outdir: str | None, *, frm="app/x.jar", tool="jadx", kind="decompile") -> Finding:
    detail: dict[str, object] = {"from": frm, "tool": tool}
    if outdir is not None:
        detail["outdir"] = outdir
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary="decompiled",
        detail=detail,
        evidence="e",
        source_tool="java",
        target_path=frm,
    )


def test_parses_decompile_and_disasm_findings_with_runtime_from_outdir() -> None:
    kb = _kb()
    kb.findings.append(_decompile("/state/j/analysis/java/x/src", frm="app/x.jar", tool="jadx"))
    kb.findings.append(
        _decompile("/state/j/analysis/java/x/bytecode", tool="krakatau", kind="disasm")
    )
    results = decompile_results(kb)
    assert len(results) == 2
    r = results[0]
    assert (r.from_member, r.tool, r.runtime) == ("app/x.jar", "jadx", "java")
    assert r.outdir.endswith("/analysis/java/x/src")


def test_missing_outdir_is_a_logged_coverage_gap_not_a_silent_drop() -> None:
    kb = _kb()
    kb.findings.append(_decompile(None))  # mis-stamped: no outdir
    kb.findings.append(_decompile("/state/j/analysis/flash/y/src", frm="ui/y.swf", tool="ffdec"))
    results = decompile_results(kb)
    assert len(results) == 1  # the good one parses
    assert results[0].from_member == "ui/y.swf"
    # the mis-stamped one is FLAGGED on the trace (never silently invisible to the causal pass)
    assert any("no outdir" in t and "coverage gap" in t for t in kb.phase_trace)


def test_non_decompile_findings_are_ignored() -> None:
    kb = _kb()
    kb.findings.append(
        Finding(kind="dependency", layer=Layer.GUEST, summary="s", evidence="e", source_tool="t")
    )
    assert decompile_results(kb) == []


def test_record_decompile_results_populates_typed_channel_matching_the_scan() -> None:
    """A reader hands its findings to ``record_decompile_results`` → the typed channel carries exactly
    what the findings scan would derive (same shared reader), and a non-outdir finding is not recorded
    (it stays the scan's coverage-gap concern, not a typed-channel entry)."""
    kb = _kb()
    findings = [
        _decompile("/state/j/analysis/java/x/src", frm="app/x.jar", tool="jadx"),
        _decompile("/state/j/analysis/java/x/bytecode", tool="krakatau", kind="disasm"),
        _decompile(None),  # mis-stamped: no outdir → not recorded on the typed channel
        Finding(kind="dependency", layer=Layer.GUEST, summary="s", evidence="e", source_tool="t"),
    ]
    record_decompile_results(kb, findings)
    assert len(kb.decompile_results) == 2
    typed = {(r.from_member, r.tool, r.runtime, r.outdir) for r in kb.decompile_results}
    # exactly the scan-derived values (the shared reader guarantees byte-for-byte parity)
    kb.findings.extend(findings)
    scanned = {(r.from_member, r.tool, r.runtime, r.outdir) for r in decompile_results(kb)}
    assert typed == scanned
