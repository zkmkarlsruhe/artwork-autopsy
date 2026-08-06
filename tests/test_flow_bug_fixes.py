"""Regression tests for the flow/correctness fixes on fix/flow-bugs-autopsy.

Each test pins the DEFECT (not just the happy path): it would fail against the pre-fix code.
"""

from __future__ import annotations

from pathlib import Path

import autopsy.static.tools.unpack as unpack_mod
from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.behavior_map import BehaviorRelation
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.runtime_graph import NodeRole, RunGraph


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


# --- HIGH bug 1 (+ its MEDIUM twin bug 6): the behavior-kind / exec-sink lift must preserve the
#     outbound ref (detail) AND the owning member (source_refs) so the cross-module linker can weld ---


def test_behavior_lift_preserves_detail_and_owner() -> None:
    """A ``behavior`` finding's detail (behavior_kind + ref) and its owner (target member) must ride
    onto the lifted node — the linker's stranded-ref weld reads both. Pre-fix they were dropped."""
    kb = _kb()
    g = RunGraph()
    g.upsert("scene1.dcr", NodeRole.ENTRY, label="scene1.dcr")
    g.upsert("scene2.dcr", NodeRole.ASSET, label="scene2.dcr")
    kb.run_graph = g
    # target_path is a deep-reader ABSOLUTE path — the owner must normalise to the canonical member id
    # so _owning_component's fallback resolves to the real component node (not component:/abs/...).
    kb.findings.append(
        Finding(
            kind="behavior",
            layer=Layer.GUEST,
            target_path="/ws/work.unpacked/scene1.dcr",
            confidence=Confidence.HIGH,
            source_tool="lingo_behavior",
            evidence="go to movie in scene1",
            summary="navigates to scene2.dcr",
            detail={"behavior_kind": "score-navigation", "ref": "scene2.dcr"},
        )
    )
    bmap = build_behavior_map(kb)
    node = bmap.get("behavior:score-navigation:/ws/work.unpacked/scene1.dcr")
    assert node is not None, "the behavior finding was not lifted"
    assert node.detail.get("ref") == "scene2.dcr", "detail dropped through the lift (bug 1)"
    assert node.detail.get("behavior_kind") == "score-navigation"
    # owner NORMALISED to the canonical run-graph member (not the raw absolute target_path)
    assert node.source_refs == ["scene1.dcr"], "owner not preserved/normalised (bug 1)"


def test_exec_sink_lift_preserves_behavior_kind_and_ref() -> None:
    """An ``exec-sink`` finding must lift with behavior_kind + ref/argv_script so the shelled-out
    script welds to its exec sink. Pre-fix behavior_kind/ref were dropped (bug 6)."""
    kb = _kb()
    g = RunGraph()
    g.upsert("backend.php", NodeRole.ENTRY, label="backend.php")
    kb.run_graph = g
    kb.findings.append(
        Finding(
            kind="exec-sink",
            layer=Layer.GUEST,
            target_path="backend.php",
            confidence=Confidence.HIGH,
            source_tool="codesem",
            evidence="shell_exec(getnews.sh)",
            summary="backend.php shells out",
            detail={"sink": "shell_exec", "command": "./getnews.sh", "argv_script": "getnews.sh"},
        )
    )
    bmap = build_behavior_map(kb)
    node = bmap.get("behavior:exec:backend.php")
    assert node is not None, "the exec-sink finding was not lifted"
    assert node.detail.get("behavior_kind") in ("exec", "shells-out"), (
        "behavior_kind dropped (bug 6)"
    )
    assert node.detail.get("ref") == "getnews.sh" or node.detail.get("argv_script") == "getnews.sh"
    assert "backend.php" in node.source_refs


def test_behavior_lift_weld_reconnects_stranded_reference() -> None:
    """END-TO-END: with detail+owner preserved, the linker welds the referrer component to the
    referenced script (both real components). Pre-fix the reference stayed stranded."""
    kb = _kb()
    g = RunGraph()
    # two source components: the PHP front shells out to a bash script (both graph members)
    g.upsert("index.php", NodeRole.ENTRY, label="index.php")
    g.upsert("getnews.sh", NodeRole.BINARY, label="getnews.sh")
    kb.run_graph = g
    # both members carry an authored behaviour finding → both become COMPONENT nodes (weld candidates)
    kb.findings.append(
        Finding(
            kind="exec-sink",
            layer=Layer.GUEST,
            target_path="index.php",
            confidence=Confidence.HIGH,
            source_tool="codesem",
            evidence="shell_exec(getnews.sh)",
            summary="index.php shells out to getnews.sh",
            detail={"sink": "shell_exec", "command": "./getnews.sh", "argv_script": "getnews.sh"},
        )
    )
    # a fetch-mechanism finding lifts getnews.sh as a COMPONENT (a weld candidate) + a net endpoint
    kb.findings.append(
        Finding(
            kind="fetch-mechanism",
            layer=Layer.NETWORK,
            target_path="getnews.sh",
            confidence=Confidence.HIGH,
            source_tool="script_behavior",
            evidence="curl in getnews.sh",
            summary="getnews.sh fetches from nun.ch",
            detail={"host": "nun.ch", "mechanism": "curl", "tool": "script_behavior"},
        )
    )
    bmap = build_behavior_map(kb)
    # the exec sink welds index.php -> getnews.sh (the stranded argv_script resolved to its component)
    welded = any(
        e.relation is BehaviorRelation.INVOKES
        and e.src == "file:index.php"
        and e.dst == "file:getnews.sh"
        for e in bmap.edges
    )
    assert welded, "linker failed to weld the exec sink to its script (detail/owner regression)"


# --- HIGH bug 2: _container_extract must be RE-ENTRANT — a second pass over an already-populated
#     dest must overwrite cleanly, not nest the source inside the prior entry (dest/d/d) ---


def test_container_extract_is_reentrant(tmp_path: Path, monkeypatch) -> None:
    """The pipeline re-runs unpack each round; the container promote must be idempotent."""
    archive = tmp_path / "installer.exe"
    archive.write_bytes(b"fake installer")
    dest = tmp_path / "installer.exe.unpacked"

    def fake_runner(_archive: Path, staging: Path) -> None:
        # a file + a directory-with-a-file, mirroring a real extractor's output tree
        (staging / "payload.bin").write_bytes(b"payload-v1")
        (staging / "d").mkdir()
        (staging / "d" / "inner.txt").write_text("inner-v1")

    # "sh" is always on PATH → the recipe's tool-presence check passes; the runner is our fake.
    monkeypatch.setattr(unpack_mod, "_recipes_for", lambda route: ((("sh",), fake_runner),))

    dest.mkdir(parents=True, exist_ok=True)
    unpack_mod._container_extract(archive, dest, "installer:test")  # first pass
    unpack_mod._container_extract(archive, dest, "installer:test")  # SECOND pass (the bug trigger)

    # No double-nesting: the dir was replaced, not moved INSIDE the prior one.
    assert not (dest / "d" / "d").exists(), "second pass nested the subtree (non-re-entrant)"
    assert (dest / "d" / "inner.txt").read_text() == "inner-v1"
    assert (dest / "payload.bin").read_bytes() == b"payload-v1"
    # exactly the two expected top-level entries survive
    assert sorted(p.name for p in dest.iterdir()) == ["d", "payload.bin"]
