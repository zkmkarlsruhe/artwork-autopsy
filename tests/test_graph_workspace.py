"""Run-graph workspace reads and content probes over synthetic members."""

from pathlib import Path

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph import build_run_graph
from autopsy.domain.model import IntakeReport
from autopsy.domain.runtime_graph import NodeRole
from tests.test_macosx_native import _saver
from tests.test_macosx_native import kb as kb
from tests.test_run_graph import _kb


def test_builder_stamps_content_digest_identical_and_different(tmp_path: Path) -> None:
    """Every member node carries a sha256 of its bytes: byte-identical copies share a digest,
    same-name-but-different-bytes files do not (the input to the report graph's dedup)."""
    unpacked = tmp_path / "a.zip.unpacked"
    (unpacked / "dirA").mkdir(parents=True)
    (unpacked / "dirB").mkdir(parents=True)
    (unpacked / "dirC").mkdir(parents=True)
    # dirA/patch.txt and dirB/patch.txt are byte-identical copies; dirC/patch.txt differs.
    (unpacked / "dirA" / "patch.txt").write_text("same bytes")
    (unpacked / "dirB" / "patch.txt").write_text("same bytes")
    (unpacked / "dirC" / "patch.txt").write_text("DIFFERENT bytes")
    graph = build_run_graph(_kb(), tmp_path, analysis=STATIC_ANALYSIS)

    a = graph.get("dirA/patch.txt")
    b = graph.get("dirB/patch.txt")
    c = graph.get("dirC/patch.txt")
    assert a is not None and b is not None and c is not None
    assert a.digest and len(a.digest) == 64  # sha256 hex
    assert a.digest == b.digest  # identical copies -> same digest (fold)
    assert a.digest != c.digest  # different bytes -> different digest (keep as versions)


def test_extensionless_bundle_executable_is_a_binary_node(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    node = graph.get("osx/Demo.saver/Contents/MacOS/Demo")
    assert node is not None and node.role is NodeRole.BINARY and node.important


def test_plist_doctype_is_not_a_network_endpoint(tmp_path: Path, kb: IntakeReport) -> None:
    _saver(tmp_path)
    (tmp_path / "readme.txt").write_text("see http://example.org/demo for the project page")
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    net = {n.id for n in graph.nodes if n.role is NodeRole.NETWORK}
    assert not any("PropertyList" in u or "apple.com" in u for u in net)
    assert any("example.org" in u for u in net)
