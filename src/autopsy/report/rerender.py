"""Re-render the DETERMINISTIC parts of a stored analysis record, without any model call.

A fix to the projection (base pick, runbook, display requirement, verdict) only reached a work by
re-running the whole analysis — minutes of LLM calls for a record whose findings did not change.
``rerender`` reloads ``manifest.json`` and rebuilds what code derives from the findings and the
graph: the catalog steps, the scoping class of the work's own installers and system additions,
the host projection (base, CPU, display, requirements), the verdict, the runbook, the suggestions,
the KB docs and the reports. The LLM narrative (``understand.md``, the synthesis, the analyst
findings, the artist-note translations) is kept as the run wrote it. The record before the re-render
is copied read-only to ``<analysis>.pre-rerender-<date>/``; the manifest carries ``rerender``.
"""

from __future__ import annotations

import datetime as _dt
import os
import shutil
from pathlib import Path

from autopsy import code_version
from autopsy.domain.graph import project
from autopsy.domain.kb import build_kb
from autopsy.domain.model import IntakeReport, KBDoc, Rerender
from autopsy.domain.phases._shared import _unpacked_members
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.domain.scoping import WORK_PROVIDED_KINDS, subtree_items, work_provided_kind
from autopsy.report.artifacts import load_manifest, write_artifacts
from autopsy.runtime.catalog import load_catalog


def backup_record(analysis: Path, now: _dt.datetime) -> Path:
    """Copy ``analysis`` to a sibling ``<name>.pre-rerender-<YYYYMMDD>`` (``-HHMMSS`` appended when
    that exists) and make the copy read-only."""
    dest = analysis.with_name(f"{analysis.name}.pre-rerender-{now:%Y%m%d}")
    if dest.exists():
        dest = dest.with_name(f"{dest.name}-{now:%H%M%S}")
    shutil.copytree(analysis, dest, symlinks=True)
    for root, dirs, files in os.walk(dest, topdown=False):
        for name in files:
            p = Path(root, name)
            if not p.is_symlink():
                p.chmod(0o444)
        for name in dirs:
            Path(root, name).chmod(0o555)
    dest.chmod(0o555)
    return dest


def _rescope(kb: IntakeReport, members: list[str]) -> list[str]:
    """Re-apply the deterministic work-provided rule to the recorded opaque subtrees."""
    changed: list[str] = []
    for r in kb.opaque_subtrees:
        if not r.opaque or r.kind in WORK_PROVIDED_KINDS:
            continue
        wk = work_provided_kind(r.root, members)
        if wk is None:
            continue
        r.reason = f"{wk} (the work's own delivery); {r.reason}"
        r.kind, r.items = wk, subtree_items(r.root, members)
        changed.append(r.root)
        for n in kb.run_graph.nodes:
            if n.id == r.root and n.detail.get("opaque"):
                n.detail["kind"] = wk
                n.label = f"{r.label} (work-provided — {r.member_count} files)"
        for i, f in enumerate(kb.findings):
            if f.kind == "runtime" and f.detail.get("opaque_subtree") == r.root:
                kb.findings[i] = f.model_copy(
                    update={
                        "detail": {**f.detail, "kind": wk},
                        "summary": f"work-provided ({wk}): {r.label} — {r.member_count} file(s); "
                        "shipped by the work itself, not a third-party runtime",
                    }
                )
    return changed


def _refresh_catalog(kb: IntakeReport) -> None:
    """The catalog facts ride on the dispatcher's findings: take them from the current catalog."""
    mods = {m.id: m for m in load_catalog(None)[0]}
    for f in kb.findings:
        mod = mods.get(str(f.detail.get("module_id") or ""))
        if mod is None or not f.source_tool.startswith("runtime-dispatch"):
            continue
        if f.kind == "runtime-suggestion":
            f.detail["env_recipe"] = mod.env_recipe
            f.detail["suggested_engine"] = mod.suggested_engine
        elif f.kind == "runtime":
            f.detail["base_vm"] = mod.base_vm
            f.detail["era_os_hint"] = mod.era_os_hint


def rerender_kb(kb: IntakeReport, members: list[str] | None) -> list[str]:
    """Rebuild the deterministic projection of ``kb`` in place; returns trace lines."""
    trace: list[str] = []
    if members is None:
        trace.append("rerender: no unpacked workspace — scoping classes kept as recorded")
    elif changed := _rescope(kb, members):
        trace.append(f"rerender: work-provided subtrees {', '.join(changed)}")
    _refresh_catalog(kb)
    # The projection keeps a specific base/arch/display it finds; start where a fresh run starts:
    # nothing but the conservator's own host_os (seeded as a context finding).
    host = kb.layers.host
    host.base_os = next(
        (str(f.detail["host_os"]) for f in kb.findings if f.detail.get("host_os")), None
    )
    host.base_vm_rationale = host.arch = host.resolution = host.display = None
    project(kb)
    return trace


def rerender(
    analysis: str | Path,
    *,
    workspace: str | Path | None = None,
    backup: bool = True,
    pdf: bool = True,
    now: _dt.datetime | None = None,
) -> dict[str, object]:
    """Re-render the record in ``analysis`` (the job's ``analysis/`` dir). ``workspace`` = the
    unpacked tree (default: the sibling ``unpacked/`` of a drive). Returns a summary."""
    analysis = Path(analysis)
    if analysis.name == "manifest.json":
        analysis = analysis.parent
    if not (analysis / "manifest.json").is_file():
        raise FileNotFoundError(f"no manifest.json in {analysis}")
    now = now or _dt.datetime.now(_dt.UTC)
    kb = load_manifest(analysis / "manifest.json")
    before = (kb.layers.host.base_os, kb.layers.host.arch, kb.layers.host.resolution, kb.verdict)
    saved = backup_record(analysis, now) if backup else None
    ws = Path(workspace) if workspace else analysis.parent / "unpacked"
    members = _unpacked_members(ws) if ws.is_dir() else None
    trace = rerender_kb(kb, members)
    kb.rerender = Rerender(
        at=now.isoformat(timespec="seconds"),
        code_version=code_version(),
        backup=saved.name if saved else None,
    )
    kb.phase_trace += [*trace, f"rerender: {kb.rerender.at} by autopsy {kb.rerender.code_version}"]
    understand = analysis / "understand.md"
    understand_md = understand.read_text(encoding="utf-8") if understand.is_file() else None
    bundle = build_kb(kb)
    if understand_md is not None:
        bundle.docs.append(KBDoc(name="70-understand.md", title="Understand", body=understand_md))
    written = write_artifacts(
        analysis,
        bundle,
        build_runbook(kb),
        suggestions := build_suggestions(kb),
        understand_md=understand_md,
        pdf=pdf,
    )
    host = kb.layers.host
    return {
        "analysis": str(analysis),
        "backup": str(saved) if saved else None,
        "before": dict(zip(("base_os", "arch", "resolution", "verdict"), before, strict=True)),
        "after": {
            "base_os": host.base_os,
            "arch": host.arch,
            "resolution": host.resolution,
            "verdict": kb.verdict,
        },
        "base_pick": suggestions.suggested_base_vm.pick,
        "rerender": kb.rerender.model_dump(),
        "written": written,
    }


__all__ = ["backup_record", "rerender", "rerender_kb"]
