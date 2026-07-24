"""Tests for opaque-subtree scoping — the vendored-runtime/web-archive detector + its effect on the
run graph (the fix for the bundled-MRJ-runtime node-explosion + wall-clock timeouts).

Detector tests are pure (synthetic path lists); the graph tests use a tiny synthetic ``*.unpacked/``
tree with a bundled MRJ runtime beside two artwork files.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph import build_run_graph
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.scoping import (
    detect_opaque_subtrees,
    is_library_artifact_name,
    is_under_opaque,
)

# ── the detector ─────────────────────────────────────────────────────────────────────────────


def test_marker_subtree_is_auto_opaque_at_the_marker_root() -> None:
    """A ``Mac OS Runtime For Java`` segment marks a vendored runtime, rooted AT that segment."""
    members = [
        "_mrj-work_/launcher.jar",  # the artwork
        "_mrj-work_/MRJ Install/Parts/Mac OS Runtime For Java/Applets/Sun/SunSphereMRJ.jar",
        "_mrj-work_/MRJ Install/Parts/Mac OS Runtime For Java/lib/classes.jar",
    ]
    subs = detect_opaque_subtrees(members)
    assert len(subs) == 1
    s = subs[0]
    assert s.auto is True
    assert s.kind == "vendored-runtime"
    assert s.root == "_mrj-work_/MRJ Install/Parts/Mac OS Runtime For Java"
    assert s.member_count == 2
    # the artwork jar is NOT under the opaque runtime
    assert is_under_opaque("_mrj-work_/launcher.jar", subs) is None
    assert is_under_opaque(members[1], subs) == s.root


def test_unpacked_installer_exe_is_auto_opaque_installer() -> None:
    """The wrapped-director fix: a ``*.exe.unpacked`` dir is the unpacker's extraction of a self-extracting
    installer — a bundled player/redistributable, auto-opaque, so the entry-point resolver never
    elects a stub inside it (``SWDNLD.EXE``) over the real artwork beside it (``Wrapper.app``)."""
    members = [
        "Wrapper.app/Contents/MacOS/wrapped-Director",  # the artwork, KEEP
        "Projector.exe",  # the Director projector, KEEP
        "Downloads/Shockwave_Installer_Full_12.3.5.205.exe.unpacked/Director/SWDNLD.EXE",
        "Downloads/Shockwave_Installer_Full_12.3.5.205.exe.unpacked/$PLUGINSDIR/System.dll",
    ]
    subs = detect_opaque_subtrees(members)
    installer = [s for s in subs if s.kind == "installer"]
    assert installer, "unpacked installer .exe should be flagged"
    s = installer[0]
    assert s.auto is True
    assert s.root == "Downloads/Shockwave_Installer_Full_12.3.5.205.exe.unpacked"
    # the installer stub is excluded; the real artwork is not under any auto-opaque root
    assert is_under_opaque(members[2], subs) == s.root  # SWDNLD.EXE
    assert is_under_opaque(members[3], subs) == s.root  # $PLUGINSDIR (collapsed into the .unpacked root)
    assert is_under_opaque("Wrapper.app/Contents/MacOS/wrapped-Director", subs) is None
    assert is_under_opaque("Projector.exe", subs) is None


def test_work_delivered_as_single_installer_is_not_dropped() -> None:
    """A work delivered AS one self-installing .exe is the bundle WRAPPER → not auto-collapsed."""
    members = [
        "TheWork.exe.unpacked/data/scene.dcr",
        "TheWork.exe.unpacked/$PLUGINSDIR/System.dll",
    ]
    subs = detect_opaque_subtrees(members)
    assert all(s.root != "TheWork.exe.unpacked" for s in subs)
    assert is_under_opaque("TheWork.exe.unpacked/data/scene.dcr", subs) is None


def test_node_modules_segment_is_auto_opaque() -> None:
    subs = detect_opaque_subtrees(["app/main.js", "app/node_modules/left-pad/index.js"])
    assert [s.root for s in subs] == ["app/node_modules"]
    assert subs[0].auto is True


def test_jre_fingerprint_marks_the_containing_dir() -> None:
    """A directory holding ``bin/java`` is a JRE root even without a naming marker."""
    members = ["work.jar", "runtime/bin/java", "runtime/lib/rt.jar", "runtime/lib/x.so"]
    subs = detect_opaque_subtrees(members)
    assert any(s.root == "runtime" and s.auto for s in subs)


def test_web_archive_is_detected_but_NOT_auto() -> None:
    """A ``*_archive`` tree could BE the artwork, so it is flagged but never auto-excluded."""
    members = ["work/index.html", "work/_archive/cgi/pages/00001.DOBJ", "work/_archive/img/a.gif"]
    subs = detect_opaque_subtrees(members)
    archive = [s for s in subs if s.kind == "web-archive"]
    assert archive and archive[0].auto is False
    # is_under_opaque only matches auto subtrees → a non-auto web-archive is never collapsed
    assert is_under_opaque("work/_archive/cgi/pages/00001.DOBJ", subs) is None


def test_dense_subtree_flagged_non_auto() -> None:
    """A directory dominating the bundle (>=40% and >=200 files) is a candidate — human call."""
    members = ["art/main"] + [f"deps/vendor/f{i}.bin" for i in range(300)]
    subs = detect_opaque_subtrees(members)
    dense = [s for s in subs if s.kind == "dense-subtree"]
    # collapses to the OUTERMOST dominating dir ("deps"), not the leaf
    assert dense and dense[0].root == "deps" and dense[0].auto is False


def test_small_ordinary_tree_has_no_opaque_subtrees() -> None:
    assert detect_opaque_subtrees(["a/x.dir", "a/y.cst", "a/z.txt"]) == []


def test_is_library_artifact_name_flags_versioned_lib_files() -> None:
    """A runtime LABEL that is itself a versioned library filename is a bundled dep, not an engine."""
    for name in (
        "byte-buddy-1.15.1.jar",
        "antlr-2.7.7.jar",
        "selenium-api-4.28.0.jar",
        "guava-33.4.0-jre.jar",
        "lib/commons-io-2.16.1.jar",  # bare path tail is still a lib filename
        "libfoo-2.5.0.so",
        "helper-1.0.dll",
    ):
        assert is_library_artifact_name(name), name


def test_is_library_artifact_name_keeps_engines_and_unversioned() -> None:
    """Engine names and a work's OWN unversioned artifact are NOT libraries."""
    for name in (
        "Java",
        "QuickTime",
        "Director/Shockwave",
        ".NET Framework",
        "Wrapper.app (opaque dependency — 7468 files)",
        "TheWork.jar",  # the work's own jar — no version token
        "game.exe",
    ):
        assert not is_library_artifact_name(name), name


def test_nested_detections_collapse_to_outermost_root() -> None:
    """node_modules inside an MRJ tree → ONE root (the outermost), not two."""
    members = [
        "w/Mac OS Runtime For Java/a.jar",
        "w/Mac OS Runtime For Java/node_modules/p/i.js",
    ]
    roots = [s.root for s in detect_opaque_subtrees(members)]
    assert roots == ["w/Mac OS Runtime For Java"]


# ── graph integration ────────────────────────────────────────────────────────────────────────


def _kb(entry: str | None = None) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(
        Finding(
            kind="tree",
            layer=Layer.GUEST,
            summary="unpacked",
            evidence="unpack",
            source_tool="unpack",
            target_path="a.zip",
        )
    )
    if entry:
        kb.entry_point = EntryPoint(
            path=entry, kind="app", authority=Authority.DETERMINISTIC, evidence="e"
        )
    return kb


def test_graph_collapses_vendored_runtime_to_one_node(tmp_path: Path) -> None:
    """The MRJ subtree becomes ONE opaque RUNTIME node; its files are not seeded per-member."""
    unpacked = tmp_path / "a.zip.unpacked"
    (unpacked / "app").mkdir(parents=True)
    (unpacked / "app" / "launcher.jar").write_bytes(b"PK\x03\x04 artwork")
    mrj = unpacked / "app" / "Mac OS Runtime For Java" / "Applets"
    mrj.mkdir(parents=True)
    for i in range(5):
        (mrj / f"demo{i}.jar").write_bytes(b"PK\x03\x04 runtime")

    graph = build_run_graph(_kb(entry="app/launcher.jar"), tmp_path)
    ids = {n.id for n in graph.nodes}
    # the 5 MRJ files are NOT nodes; the runtime root IS one opaque node
    assert not any("Applets/demo" in i for i in ids)
    opaque = [n for n in graph.nodes if n.detail.get("opaque")]
    assert len(opaque) == 1
    assert opaque[0].role is NodeRole.RUNTIME
    assert opaque[0].detail["member_count"] == 5
    # the artwork jar survived
    assert "app/launcher.jar" in ids


def test_graph_node_budget_caps_member_seeding(tmp_path: Path) -> None:
    """A big non-runtime tree is capped by node_budget, always keeping the entry point."""
    unpacked = tmp_path / "a.zip.unpacked"
    d = unpacked / "content"
    d.mkdir(parents=True)
    for i in range(40):
        (d / f"page{i:03d}.html").write_text("<html>x</html>")
    (unpacked / "entry.html").write_text("<html>entry</html>")

    graph = build_run_graph(_kb(entry="entry.html"), tmp_path, node_budget=10)
    member_nodes = [n for n in graph.nodes if n.id.startswith("content/") or n.id == "entry.html"]
    assert len(member_nodes) <= 10
    assert "entry.html" in {n.id for n in graph.nodes}  # entry always kept


# ── the scoping SPECIALIST phase (judge overrides deterministic; empty → fallback) ──────────────


class _FakeReasoner:
    """Only the one method _scope_phase calls."""

    def __init__(self, verdicts: list) -> None:
        self._v = verdicts

    async def scope_subtrees(self, candidates, kb, *, on_activity=None):
        return self._v


def _tree_with_archive(tmp_path: Path) -> Path:
    """A 250-file `_archive` tree (deterministic NON-auto) beside one artwork file."""
    unpacked = tmp_path / "a.zip.unpacked"
    d = unpacked / "site" / "_archive"
    d.mkdir(parents=True)
    for i in range(250):
        (d / f"p{i:03d}.html").write_text("x")
    (unpacked / "site" / "index.html").write_text("home")
    return tmp_path


async def test_scope_phase_specialist_verdict_promotes_ambiguous_tree(tmp_path: Path) -> None:
    """A web-archive is deterministic-NON-auto, but the specialist can judge it opaque → collapsed."""
    from autopsy.domain.pipeline import _scope_phase
    from autopsy.domain.scoping import ScopeVerdict

    ws = _tree_with_archive(tmp_path)
    kb = _kb(entry="site/index.html")
    reasoner = _FakeReasoner(
        [ScopeVerdict(root="site/_archive", opaque=True, kind="web-archive", confidence="high", reason="mirror")]
    )
    await _scope_phase(kb, ws, reasoner=reasoner)

    rec = [r for r in kb.opaque_subtrees if r.root == "site/_archive"]
    assert rec and rec[0].opaque and rec[0].judged_by == "specialist"
    graph = build_run_graph(kb, ws)
    assert not any(n.id.startswith("site/_archive/") for n in graph.nodes)  # collapsed
    assert "site/index.html" in {n.id for n in graph.nodes}  # artwork kept


async def test_scope_phase_no_llm_falls_back_to_deterministic_auto(tmp_path: Path) -> None:
    """Empty specialist verdicts → the deterministic auto flag decides: a web-archive stays KEPT."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _tree_with_archive(tmp_path)
    kb = _kb(entry="site/index.html")
    await _scope_phase(kb, ws, reasoner=_FakeReasoner([]))

    rec = [r for r in kb.opaque_subtrees if r.root == "site/_archive"]
    assert rec and rec[0].opaque is False and rec[0].judged_by == "deterministic"


# ── broadened cross-ecosystem signals (2026-07-21 survey) ──────────────────────────────────────


def test_python_venv_fingerprint_is_auto_opaque() -> None:
    subs = detect_opaque_subtrees(["art/main.py", "art/env/pyvenv.cfg", "art/env/lib/python3.11/site-packages/x/__init__.py"])
    roots = {s.root: s for s in subs}
    assert "art/env" in roots and roots["art/env"].auto  # pyvenv.cfg fingerprint


def test_fingerprint_matching_is_case_insensitive() -> None:
    """A Windows venv shipped with `SCRIPTS/PYTHON.EXE` casing must still fingerprint."""
    subs = detect_opaque_subtrees(["w/app.py", "w/py/SCRIPTS/PYTHON.EXE", "w/py/Lib/site.py"])
    assert any(s.root == "w/py" and s.auto for s in subs)


def test_director_xtras_and_classic_mac_are_auto_but_casts_kept() -> None:
    members = [
        "PIECE/MAC-WORK.dxr",  # the artwork cast — KEEP
        "PIECE/Xtras/NetLingo.x32",  # player plugin — OPAQUE
        "PIECE/Xtras/GLU32.x32",
    ]
    subs = detect_opaque_subtrees(members)
    assert any(s.root == "PIECE/Xtras" and s.auto for s in subs)
    assert is_under_opaque("PIECE/MAC-WORK.dxr", subs) is None  # cast never collapsed


def test_unity_data_tree_is_NOT_auto_opaque() -> None:
    """A Unity `*_Data/` holds the artist's scenes/assets — must NOT auto-collapse (specialist call).
    Only MonoBleedingEdge is a clean auto."""
    members = (
        ["Game.exe", "UnityPlayer.dll"]
        + [f"Game_Data/level{i}" for i in range(250)]
        + ["MonoBleedingEdge/etc/mono/config", "MonoBleedingEdge/bin/mono.dll"]
    )
    subs = detect_opaque_subtrees(members)
    # Game_Data is dense but has no runtime fingerprint → flagged, NOT auto
    data = [s for s in subs if s.root == "Game_Data"]
    assert data and data[0].auto is False
    assert is_under_opaque("Game_Data/level0", subs) is None  # scenes/assets kept
    # MonoBleedingEdge IS a clean auto runtime
    assert "monobleedingedge" in {s.root.lower() for s in subs if s.auto}


def test_generic_names_are_not_auto_segments() -> None:
    """vendor/lib/dist/build/data must never auto-collapse (a built bundle can BE the work)."""
    for seg in ("vendor", "lib", "dist", "build", "data", "target", "platforms"):
        subs = detect_opaque_subtrees([f"w/{seg}/a", f"w/{seg}/b", "w/main"])
        assert all(not s.auto for s in subs), f"{seg} should not be auto-opaque"


# ── Linguist generated/minified per-file heuristic (Phase B) ────────────────────────────────────


def test_is_generated_file_names_and_content() -> None:
    from autopsy.domain.scoping import is_generated_file

    # by name (no content needed)
    assert is_generated_file("web/jquery.min.js")
    assert is_generated_file("app/bundle.min.css")
    assert is_generated_file("app.js.map")
    assert is_generated_file("package-lock.json")
    assert is_generated_file("pkg/go.sum")
    # by content banner
    assert is_generated_file("gen/api.py", b"# @generated by protoc\nimport x\n")
    assert is_generated_file("x.cs", b"// &lt;auto-generated&gt; DO NOT EDIT\n")
    # minified by mean-line-length
    assert is_generated_file("app/min.js", b"var a=1;" * 40)  # one long line
    # the artist's own hand — NOT generated
    assert not is_generated_file("sketch.js", b"// my artwork\nfunction setup(){\n  createCanvas(800,600);\n}\n")
    assert not is_generated_file("main.py", b"import os\n\n\ndef run():\n    print('art')\n")
