"""Tests for opaque-subtree scoping — the vendored-runtime/web-archive detector + its effect on the
run graph (the fix for the bundled-MRJ-runtime node-explosion + wall-clock timeouts).

Detector tests are pure (synthetic path lists); the graph tests use a tiny synthetic ``*.unpacked/``
tree with a bundled MRJ runtime beside two artwork files.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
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
    commodity_signal,
    coordinate_matches_work,
    detect_opaque_subtrees,
    is_authored_anchor,
    is_library_artifact_name,
    is_under_opaque,
    sole_bundle_root,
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
    assert (
        is_under_opaque(members[3], subs) == s.root
    )  # $PLUGINSDIR (collapsed into the .unpacked root)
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


def test_dense_subtree_with_artwork_source_is_not_a_candidate() -> None:
    """Regression (job-2690bf6326a8): a dense dir carrying the artwork's OWN analyzable source
    (php/sh the code-semantics probe reads) is CODE, not a vendored dep, so it must NOT be offered
    for collapse — else the LLM specialist non-deterministically collapsed the PHP backend and
    starved code-semantics of the dispatcher/RFI/scrape (0 findings vs 173 on an identical bundle).
    Here a backend dir of 15 .php/.sh source files + 290 cached scraped assets stays a candidate-free
    tree, while a genuine vendored tree of the same size still collapses."""
    src = [f"work/backend/btn/handler{i}.php" for i in range(12)] + [
        "work/backend/btn/getImages.sh",
        "work/backend/btn/getMp3.sh",
        "work/backend/btn/xml.php",
    ]
    backend = src + [f"work/backend/btn/cache/scrape{i}.html" for i in range(290)]
    subs = detect_opaque_subtrees(["work/index.html", *backend])
    # The invariant: NO artwork source file is swallowed by a collapsed subtree. (A pure-asset
    # cache/ subdir may still collapse — that's fine; the .php/.sh in btn/ stay analyzable.)
    for f in src:
        assert not any(f.startswith(s.root + "/") for s in subs), f
    assert not any(s.root in ("work/backend", "work/backend/btn") for s in subs)
    # control: same size but NO artwork source (pure binaries) still collapses as dense
    vend = ["work/index.html"] + [f"work/blob/f{i}.bin" for i in range(305)]
    subs2 = detect_opaque_subtrees(vend)
    assert any(s.root == "work/blob" and s.kind == "dense-subtree" for s in subs2)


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


def test_commodity_signal_flags_versioned_library_anywhere() -> None:
    """A version-named library artifact is commodity by its NAME, in a lib dir OR loose at the root —
    the generic published-artifact signal, never a hardcoded 'byte-buddy is commodity'."""
    for member in (
        "Strata-1.0/lib/byte-buddy-1.15.11.jar",
        "byte-buddy-1.15.11.jar",  # loose at the bundle root — still commodity
        "app/lib/antlr-2.7.7.jar",
    ):
        v = commodity_signal(member)
        assert v is not None and v.signal == "library-artifact", member


def test_commodity_signal_spares_authored_and_engines() -> None:
    """An artist's hand-named unversioned artifact, a real engine label, and plain source trip NOTHING
    (so an authored component is never subtracted)."""
    for member in ("Work.jar", "bin/Strata", "Java", "src/main.py", "index.html"):
        assert commodity_signal(member) is None, member


def test_commodity_signal_vendored_subtree_and_generated() -> None:
    """A member under an auto-opaque vendored subtree is commodity; so is a machine-generated file."""
    subs = detect_opaque_subtrees(["w/main.js", "w/node_modules/left-pad/index.js"])
    m = "w/node_modules/left-pad/index.js"
    v = commodity_signal(m, under_opaque=is_under_opaque(m, subs))
    assert v is not None and v.signal == "vendored-runtime"
    gen = commodity_signal("w/vendor/jquery.min.js")
    assert gen is not None and gen.signal == "generated"


def test_commodity_signal_content_primary_maven_coordinate() -> None:
    """CONTENT beats filename: a jar that SELF-DECLARES a Maven coordinate is CONFIDENT commodity even
    with a version-named filename (guava/byte-buddy), regardless of the authored-anchor name hint."""
    v = commodity_signal("lib/guava-33.4.0-jre.jar", maven_coordinate="com.google.guava/guava")
    assert v.confidence == "confident" and "Maven coordinate" in v.reason
    # even if the NAME matched the work, a non-work coordinate reaching here is a third-party lib.
    v2 = commodity_signal("SB-1.2.jar", maven_coordinate="com.other/thing", authored_anchor=True)
    assert v2.confidence == "confident"


def test_commodity_signal_content_primary_vendor_manifest() -> None:
    """A bare-but-branded jar (vendor/bundle/module manifest, no Maven coord) is CONFIDENT commodity."""
    v = commodity_signal("lib/somelib-1.0.jar", vendor_manifest=True)
    assert v.confidence == "confident" and "vendor manifest" in v.reason


def test_commodity_signal_vendor_manifest_respects_authored_anchor() -> None:
    """A vendor/build manifest on a jar whose NAME matches the work is AMBIGUOUS, not confident: every
    gradle/maven-built jar carries a build-tool ``Created-By`` (the artist's own included), so without a
    Maven coordinate it can't confidently be subtracted. Regression for the gradle artist-jar bug."""
    v = commodity_signal("lib/Strata-1.25.jar", vendor_manifest=True, authored_anchor=True)
    assert v.confidence == "ambiguous" and "matches the work" in v.reason
    # a non-anchor branded jar is still CONFIDENT commodity (unchanged).
    assert commodity_signal("lib/somelib-1.0.jar", vendor_manifest=True).confidence == "confident"


def test_commodity_signal_name_fallback_bare_jar() -> None:
    """A BARE jar (no coordinate, no vendor manifest) falls to the NAME rule: version-named + name !=
    work → CONFIDENT (antlr, too old for Maven); name == work → AMBIGUOUS (researcher)."""
    antlr = commodity_signal("lib/antlr-2.7.7.jar")  # bare, non-anchor
    assert antlr.confidence == "confident" and "bare version-named" in antlr.reason
    art = commodity_signal("Strata-1.2.jar", authored_anchor=True)  # bare, name matches work
    assert art.confidence == "ambiguous" and "plausible authored anchor" in art.reason
    # non-jar confident structural signals unchanged.
    subs = detect_opaque_subtrees(["w/main.js", "w/node_modules/x/i.js"])
    m = "w/node_modules/x/i.js"
    assert commodity_signal(m, under_opaque=is_under_opaque(m, subs)).confidence == "confident"
    assert commodity_signal("w/vendor/x.min.js").confidence == "confident"


def test_coordinate_matches_work() -> None:
    """A jar whose Maven coordinate's artifactId names the work is the artist's OWN published jar."""
    assert coordinate_matches_work("com.artist/strata", "Strata-1.25")
    assert not coordinate_matches_work("com.google.guava/guava", "Strata-1.25")
    assert not coordinate_matches_work(None, "Strata-1.25")
    assert not coordinate_matches_work("com.artist/strata", "")  # no single bundle root


def test_is_authored_anchor_matches_bundle_coordinate() -> None:
    root = sole_bundle_root(
        [
            "Strata-1.25/lib/Strata-1.25.jar",
            "Strata-1.25/lib/antlr-2.7.7.jar",
        ]
    )
    assert root == "Strata-1.25"
    assert is_authored_anchor("Strata-1.25/lib/Strata-1.25.jar", root)
    assert not is_authored_anchor("Strata-1.25/lib/antlr-2.7.7.jar", root)
    assert not is_authored_anchor("app/lib/byte-buddy-1.15.11.jar", "")  # no single bundle root


def test_sole_bundle_root_ignores_non_file_nodes() -> None:
    """jpackage regression: the run-graph mixes real bundle FILE paths (all under one ``<Name>/`` wrapper)
    with SEMANTIC/reference nodes — system-library imports, the archive node, a ``network-endpoint`` URL.
    Those are not bundle directories and must not fracture the top set, else the wrapper is lost and the
    artist's own ``<Name>.jar`` is confidently subtracted instead of surfaced to the researcher."""
    members = [
        "Strata-1.250129.0/bin/Strata.bat",
        "Strata-1.250129.0/lib/Strata-1.250129.0.jar",
        "Strata-1.250129.0/lib/byte-buddy-1.15.11.jar",
        "KERNEL32.dll",  # system import ref (no "/")
        "libc.so.6",  # system import ref (no "/")
        "sb-single.zip",  # the archive node (no "/")
        "https://example.com/api",  # network endpoint (URL)
    ]
    root = sole_bundle_root(members)
    assert root == "Strata-1.250129.0"
    assert is_authored_anchor("Strata-1.250129.0/lib/Strata-1.250129.0.jar", root)


def test_commodity_signal_prevalence_hash_is_authoritative() -> None:
    """A whole-file SHA-256 in the goldens-seeded known-set is commodity regardless of NAME/location —
    the content-prevalence signal (the doctrine's canonical authored-vs-commodity test)."""
    known = frozenset({"a" * 64})
    # an artwork-looking, unversioned name still resolves commodity when its bytes are catalogued
    v = commodity_signal("mywork/renderer.jar", sha256="A" * 64, known_hashes=known)
    assert v is not None and v.signal == "prevalence-hash"
    assert commodity_signal("mywork/renderer.jar", sha256="b" * 64, known_hashes=known) is None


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

    graph = build_run_graph(_kb(entry="app/launcher.jar"), tmp_path, analysis=STATIC_ANALYSIS)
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

    graph = build_run_graph(
        _kb(entry="entry.html"), tmp_path, node_budget=10, analysis=STATIC_ANALYSIS
    )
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
        [
            ScopeVerdict(
                root="site/_archive",
                opaque=True,
                kind="web-archive",
                confidence="high",
                reason="mirror",
            )
        ]
    )
    await _scope_phase(kb, ws, reasoner=reasoner, analysis=STATIC_ANALYSIS)

    rec = [r for r in kb.opaque_subtrees if r.root == "site/_archive"]
    assert rec and rec[0].opaque and rec[0].judged_by == "specialist"
    graph = build_run_graph(kb, ws, analysis=STATIC_ANALYSIS)
    assert not any(n.id.startswith("site/_archive/") for n in graph.nodes)  # collapsed
    assert "site/index.html" in {n.id for n in graph.nodes}  # artwork kept


async def test_scope_phase_no_llm_falls_back_to_deterministic_auto(tmp_path: Path) -> None:
    """Empty specialist verdicts → the deterministic auto flag decides: a web-archive stays KEPT."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _tree_with_archive(tmp_path)
    kb = _kb(entry="site/index.html")
    await _scope_phase(kb, ws, reasoner=_FakeReasoner([]), analysis=STATIC_ANALYSIS)

    rec = [r for r in kb.opaque_subtrees if r.root == "site/_archive"]
    assert rec and rec[0].opaque is False and rec[0].judged_by == "deterministic"


# ── broadened cross-ecosystem signals (2026-07-21 survey) ──────────────────────────────────────


def test_python_venv_fingerprint_is_auto_opaque() -> None:
    subs = detect_opaque_subtrees(
        ["art/main.py", "art/env/pyvenv.cfg", "art/env/lib/python3.11/site-packages/x/__init__.py"]
    )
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
    assert not is_generated_file(
        "sketch.js", b"// my artwork\nfunction setup(){\n  createCanvas(800,600);\n}\n"
    )
    assert not is_generated_file("main.py", b"import os\n\n\ndef run():\n    print('art')\n")


def test_submitted_disc_image_tree_is_never_collapsed_whole() -> None:
    """A disc image submitted as the work: its ``X.iso.unpacked`` tree (and the volume folder inside
    it) IS the work, even when it is dense and holds a vendored runtime somewhere inside — only
    that runtime's own subtree may collapse. The image file beside its extraction does not make the
    extraction look like a partial subtree."""
    members = ["DISC.iso"]
    members += [f"DISC.iso.unpacked/VOL/stacks/s{i:03d}" for i in range(300)]
    members += [
        "DISC.iso.unpacked/VOL/Player.app/Contents/Frameworks/Q.framework/Q",
        "DISC.iso.unpacked/VOL/Player.app/Contents/MacOS/Player",
    ]
    subs = detect_opaque_subtrees(members)
    roots = {s.root for s in subs}
    assert "DISC.iso.unpacked" not in roots and "DISC.iso.unpacked/VOL" not in roots
    assert is_under_opaque("DISC.iso.unpacked/VOL/stacks/s000", subs) is None
    assert any(r.endswith("Q.framework") for r in roots)


# ── the deterministic VETO: a candidate that holds / is referenced as the work never collapses ──


def test_dense_dir_of_authored_movies_is_not_a_candidate() -> None:
    """A dense dir carrying the work's Director movies (the content folder a projector navigates
    into) is the work, never offered for collapse; the same size of plain binaries still is."""
    movies = [f"disc/Content/M_{i:03d}.DIR" for i in range(20)]
    pics = [f"disc/Content/P_{i:03d}.PIC" for i in range(280)]
    subs = detect_opaque_subtrees(["disc/Player", *movies, *pics])
    assert not any(s.root == "disc/Content" for s in subs)
    # AppleDouble sidecars carry the data fork's name — they are not authored documents
    sidecars = [f"disc/Content/._M_{i:03d}.DIR" for i in range(20)]
    subs = detect_opaque_subtrees(["disc/Player", *sidecars, *pics])
    assert any(s.root == "disc/Content" and s.kind == "dense-subtree" for s in subs)


def _say_collapse(root: str) -> _FakeReasoner:
    from autopsy.domain.scoping import ScopeVerdict

    return _FakeReasoner(
        [ScopeVerdict(root=root, opaque=True, kind="dependency", confidence="medium", reason="big")]
    )


def _disc(tmp_path: Path, *, entry_bytes: bytes, movie_magic: bool = False) -> Path:
    """A disc: an entry beside a dense 250-file extension-less content dir (a deterministic
    NON-auto dense-subtree candidate)."""
    vol = tmp_path / "a.zip.unpacked" / "disc"
    content = vol / "Content"
    content.mkdir(parents=True)
    for i in range(250):
        body = b"RIFX\x00\x00\x10\x00MV93imap" if movie_magic and i < 10 else b"\x00data"
        (content / f"SCENE{i:03d}").write_bytes(body)
    (vol / "Player").write_bytes(entry_bytes)
    return tmp_path


async def test_scope_veto_keeps_subtree_referenced_by_entry(tmp_path: Path) -> None:
    """The specialist says collapse; the entry names a member inside → kept, with evidence."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _disc(tmp_path, entry_bytes=b'\x00\x01on startMovie\r  play movie ":Content:SCENE007"\x00')
    kb = _kb(entry="disc/Player")
    await _scope_phase(kb, ws, reasoner=_say_collapse("disc/Content"), analysis=STATIC_ANALYSIS)

    rec = next(r for r in kb.opaque_subtrees if r.root == "disc/Content")
    assert rec.opaque is False and rec.judged_by == "deterministic-veto"
    assert "referenced by name" in rec.reason and "SCENE007" in rec.reason
    assert "specialist judged it opaque" in rec.reason
    assert not any(f.detail.get("opaque_subtree") == "disc/Content" for f in kb.findings)
    graph = build_run_graph(kb, ws, analysis=STATIC_ANALYSIS)
    assert "disc/Content/SCENE007" in {n.id for n in graph.nodes}  # not collapsed


async def test_scope_veto_reference_from_authored_member_outside(tmp_path: Path) -> None:
    """A movie OUTSIDE the candidate (the entry's first movie) references one inside → kept."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _disc(tmp_path, entry_bytes=b"\x00\x00")
    (ws / "a.zip.unpacked" / "disc" / "INTRO.DIR").write_bytes(
        b'RIFX\x00\x00\x10\x00MV93 go to movie "Content/SCENE042"'
    )
    kb = _kb(entry="disc/Player")
    await _scope_phase(kb, ws, reasoner=_say_collapse("disc/Content"), analysis=STATIC_ANALYSIS)
    rec = next(r for r in kb.opaque_subtrees if r.root == "disc/Content")
    assert rec.opaque is False and "SCENE042" in rec.reason


async def test_scope_veto_keeps_subtree_holding_the_authored_content(tmp_path: Path) -> None:
    """Extension-less movies (RIFX/MV93 by content) all inside the candidate → kept."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _disc(tmp_path, entry_bytes=b"\x00\x00", movie_magic=True)
    kb = _kb(entry="disc/Player")
    await _scope_phase(kb, ws, reasoner=_say_collapse("disc/Content"), analysis=STATIC_ANALYSIS)
    rec = next(r for r in kb.opaque_subtrees if r.root == "disc/Content")
    assert rec.opaque is False and "holds 10 of the bundle's 10 authored document(s)" in rec.reason


async def test_scope_veto_keeps_subtree_holding_the_entry(tmp_path: Path) -> None:
    from autopsy.domain.pipeline import _scope_phase

    ws = _disc(tmp_path, entry_bytes=b"\x00\x00")
    kb = _kb(entry="disc/Content/SCENE000")
    await _scope_phase(kb, ws, reasoner=_say_collapse("disc/Content"), analysis=STATIC_ANALYSIS)
    rec = next(r for r in kb.opaque_subtrees if r.root == "disc/Content")
    assert rec.opaque is False and "holds the entry point" in rec.reason


async def test_scope_no_veto_without_facts_and_named_runtime_exempt(tmp_path: Path) -> None:
    """No reference / authorship → the specialist's collapse stands. A NAMED runtime the entry
    references (a projector loading its Xtras) still collapses — that is how a runtime is used."""
    from autopsy.domain.pipeline import _scope_phase

    ws = _disc(tmp_path, entry_bytes=b'\x00 open xtra "NetLingo.x32" \x00')
    xtras = ws / "a.zip.unpacked" / "disc" / "Xtras"
    xtras.mkdir()
    (xtras / "NetLingo.x32").write_bytes(b"MZ")
    kb = _kb(entry="disc/Player")
    await _scope_phase(kb, ws, reasoner=_say_collapse("disc/Content"), analysis=STATIC_ANALYSIS)
    recs = {r.root: r for r in kb.opaque_subtrees}
    assert recs["disc/Content"].opaque and recs["disc/Content"].judged_by == "specialist"
    assert recs["disc/Xtras"].opaque and recs["disc/Xtras"].judged_by == "deterministic"


def test_scope_prompt_carries_the_facts() -> None:
    from autopsy.ai.pydanticai import _render_scope_prompt
    from autopsy.domain.scoping import ScopeCandidate

    c = ScopeCandidate(
        "d/C", "dense-subtree", 250, 300, 0.83, ["x"], facts=("holds the entry point",)
    )
    assert "deterministic fact (vetoes collapse): holds the entry point" in _render_scope_prompt(
        [c], _kb()
    )


def test_reference_matching_is_path_aware() -> None:
    """A path reference must match the member's folder; a bare name only counts when it is unique
    to the subtree (a same-named file outside makes it no proof)."""
    from autopsy.domain.scoping import name_tokens, referenced_members

    members = [
        "w/index.html",
        "w/pages/help.html",
        "w/old_archive/help.html",
        "w/old_archive/p.gif",
    ]
    toks = name_tokens('<a href="pages/help.html">Help</a> <a href="index.html">')
    assert referenced_members("w/old_archive", members, toks) == []
    assert referenced_members("w/pages", members, toks) == ["w/pages/help.html"]
    # Lingo: a Mac path with a leading colon, and a bare movie name without extension
    toks = name_tokens('play movie ":Content:SCENE01.DIR"\n go to movie "INTRO2"')
    mem = ["d/Content/SCENE01.DIR", "d/Content/INTRO2.DIR", "d/Other/SCENE01.DIR"]
    assert referenced_members("d/Content", mem, toks) == mem[:2]


async def test_scope_veto_ignores_generated_libs(tmp_path: Path) -> None:
    """A minified library is not authored content: it cannot make a vendored tree 'the work'."""
    from autopsy.domain.pipeline import _scope_phase

    unpacked = tmp_path / "a.zip.unpacked" / "w"
    vend = unpacked / "vendor"
    vend.mkdir(parents=True)
    (vend / "jquery.min.js").write_text("x")
    for i in range(250):
        (vend / f"f{i}.bin").write_bytes(b"\x00")
    (unpacked / "index.html").write_text("<p>no refs</p>")
    kb = _kb(entry="w/index.html")
    await _scope_phase(kb, tmp_path, reasoner=_say_collapse("w/vendor"), analysis=STATIC_ANALYSIS)
    rec = next(r for r in kb.opaque_subtrees if r.root == "w/vendor")
    assert rec.opaque and rec.judged_by == "specialist"
