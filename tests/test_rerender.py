"""``autopsy rerender``: the deterministic parts of a stored record are rebuilt by the current code,
the narrative stays, the old record is kept read-only. And a disc whose every candidate starter is a
self-contained projector does not ask for the Director player to be installed."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from autopsy.domain.graph import project
from autopsy.domain.kb import build_kb
from autopsy.domain.model import Finding, IntakeReport, Layer, OpaqueSubtreeRecord, SourceInfo
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import load_manifest, write_artifacts
from autopsy.report.rerender import rerender

_DISC = "disc.iso.unpacked"
_SYS = f"{_DISC}/To Your System Folder "


def _app(name: str, arch: str) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.HOST,
        summary=f"{name}: classic Mac appledouble carrier — arch={arch}, kind=application",
        detail={
            "module_id": "classic_mac",
            "arch": arch,
            "kind": "application",
            "type_code": "APPL",
        },
        evidence="appledouble header parse",
        source_tool="mac_resource (python/struct)",
        target_path=f"/drives/p/unpacked/{_DISC}/{name}",
    )


def _stored_record(tmp_path: Path) -> Path:
    """A record as an older build wrote it: the 68k work on the PowerPC base, the disc's
    "To Your System Folder" judged a vendored runtime."""
    kb = IntakeReport(job_id="p", source=SourceInfo(key="local", filename="disc.iso"))
    kb.structure.fork_carriers = [f"{_DISC}/._x"]
    kb.findings.append(_app("Work Navigator", "68k"))
    kb.opaque_subtrees = [
        OpaqueSubtreeRecord(
            root=_SYS, kind="vendored-runtime", label="To Your System Folder ", member_count=3
        )
    ]
    project(kb)
    kb.layers.host.base_os = "mac-os-9"  # what the older projection picked
    analysis = tmp_path / "analysis"
    bundle = build_kb(kb)
    write_artifacts(
        analysis,
        bundle,
        build_runbook(kb),
        build_suggestions(kb),
        understand_md="NARRATIVE",
        pdf=False,
    )
    root = tmp_path / "unpacked" / "upload.zip.unpacked"
    for m in (f"{_SYS}/QuickTime™", f"{_SYS}/Sound Manager", f"{_DISC}/Work Navigator"):
        (root / m).parent.mkdir(parents=True, exist_ok=True)
        (root / m).write_bytes(b"")
    return analysis


def test_rerender_rebuilds_the_deterministic_parts_and_keeps_the_narrative(tmp_path: Path) -> None:
    analysis = _stored_record(tmp_path)
    old_suggestions = (analysis / "suggestions.json").read_text()
    assert json.loads(old_suggestions)["suggested_base_vm"]["pick"] == "mac-os-9"

    out = rerender(analysis, pdf=False)

    assert out["base_pick"] == "system-7.5.3"
    assert json.loads((analysis / "suggestions.json").read_text())["suggested_base_vm"]["pick"] == (
        "system-7.5.3"
    )
    kb = load_manifest(analysis / "manifest.json")
    assert kb.rerender is not None and kb.rerender.backup == out["backup"].rsplit("/", 1)[-1]
    assert kb.opaque_subtrees[0].kind == "system-additions"
    assert (analysis / "understand.md").read_text() == "NARRATIVE"
    assert (analysis / "kb" / "70-understand.md").read_text() == "NARRATIVE"
    assert "Re-rendered" in (analysis / "report.html").read_text()
    # the old record, read-only and unchanged
    backup = Path(str(out["backup"]))
    assert backup.name.startswith("analysis.pre-rerender-")
    assert (backup / "suggestions.json").read_text() == old_suggestions
    assert not (backup / "manifest.json").stat().st_mode & stat.S_IWUSR
    assert not backup.stat().st_mode & stat.S_IWUSR


def test_a_second_rerender_the_same_day_keeps_both_backups(tmp_path: Path) -> None:
    analysis = _stored_record(tmp_path)
    first = rerender(analysis, pdf=False)["backup"]
    second = rerender(analysis, pdf=False)["backup"]
    assert first != second and Path(str(first)).is_dir() and Path(str(second)).is_dir()


# -- every candidate starter a projector -----------------------------------------------------------


def _projector(name: str) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=f"{name}: Director projector",
        detail={"module_id": "director", "kind": "projector", "projector_header": "PJ95"},
        evidence="RIFX/PJ95",
        source_tool="director-cast-extract",
        target_path=f"/drives/p/unpacked/{_DISC}/Desktop Folder/{name}",
    )


def _candidates(*names: str) -> Finding:
    return Finding(
        kind="entry-candidates",
        layer=Layer.GUEST,
        summary="several applications, no autorun",
        detail={"applications": [{"path": f"Desktop Folder/{n}"} for n in names]},
        evidence="hfs catalog",
        source_tool="entry_point",
    )


def _guest_steps(*findings: Finding) -> str:
    kb = IntakeReport(job_id="p", source=SourceInfo(key="local", filename="disc.iso"))
    kb.findings.extend(findings)
    kb.layers.guest.runtime = ["Director/Shockwave"]
    return "\n".join(s.text for s in build_runbook(kb).steps)


def test_all_projector_candidates_need_no_installed_player() -> None:
    text = _guest_steps(_projector("%20"), _projector("0,000"), _candidates("%20", "0,000"))
    assert "Install runtime: Director/Shockwave" not in text
    assert "Runtime Director/Shockwave: embedded in the work's own projector" in text


def test_one_candidate_that_is_no_projector_keeps_the_install_step() -> None:
    text = _guest_steps(_projector("%20"), _candidates("%20", "movie.dir"))
    assert "Install runtime: Director/Shockwave" in text
    assert "Install runtime: Director/Shockwave" in _guest_steps(_projector("%20"))
