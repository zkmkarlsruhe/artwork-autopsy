"""Tests for the net.art HTML/JS probe (embedded-plugin deps + JS lib fingerprint + endpoints)."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.web_probe import web_probe


def test_web_probe_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "web_probe" in names
    spec = REGISTRY.get("web_probe")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".html" in spec.handles_ext


def test_web_probe_detects_java_applet(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<html><body><applet code="Game.class" archive="game.jar"></applet></body></html>')
    findings = web_probe(str(p), empty_kb)
    deps = [f for f in findings if f.kind == "dependency" and f.detail.get("embedded_runtime")]
    assert any(f.detail["embedded_runtime"] == "java" for f in deps)
    java_dep = next(f for f in deps if f.detail["embedded_runtime"] == "java")
    assert java_dep.layer is Layer.GUEST
    assert java_dep.confidence.value == "high"
    assert java_dep.detail["module_id"] == "web_html"


def test_web_probe_detects_flash_embed(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text(
        '<embed src="movie.swf" type="application/x-shockwave-flash" width="400" height="300">'
    )
    findings = web_probe(str(p), empty_kb)
    deps = [f for f in findings if f.kind == "dependency" and f.detail.get("embedded_runtime")]
    assert any(f.detail["embedded_runtime"] == "flash" for f in deps)


def test_web_probe_detects_quicktime_embed(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<embed src="clip.mov" type="video/quicktime" width="320" height="240">')
    findings = web_probe(str(p), empty_kb)
    deps = [f for f in findings if f.kind == "dependency" and f.detail.get("embedded_runtime")]
    assert any(f.detail["embedded_runtime"] == "quicktime" for f in deps)


def test_web_probe_detects_director_and_vrml(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text(
        '<embed src="movie.dcr" type="application/x-director"><a href="world.wrl">VRML world</a>'
    )
    findings = web_probe(str(p), empty_kb)
    runtimes = {
        f.detail["embedded_runtime"]
        for f in findings
        if f.kind == "dependency" and f.detail.get("embedded_runtime")
    }
    assert "director" in runtimes
    assert "vrml" in runtimes


def test_web_probe_fingerprints_jquery(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<html><head><script src="jquery-1.4.2.js"></script></head><body></body></html>')
    findings = web_probe(str(p), empty_kb)
    lib_findings = [f for f in findings if f.kind == "dependency" and "js_libraries" in f.detail]
    assert lib_findings
    libs = lib_findings[0].detail["js_libraries"]
    assert any("jquery" in lib.lower() for lib in libs)
    assert lib_findings[0].confidence.value == "medium"


def test_web_probe_finds_external_dead_link(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<a href="#">home</a>\nsee http://dead.example.com/x for details')
    findings = web_probe(str(p), empty_kb)
    net = [f for f in findings if f.layer is Layer.NETWORK]
    assert any("dead.example.com" in str(f.detail.get("url")) for f in net)
    assert all(f.kind == "dead-link" for f in net)


def test_web_probe_tags_script_src_context(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<script src="http://cdn.example.net/lib.js"></script>')
    findings = web_probe(str(p), empty_kb)
    net = [f for f in findings if f.layer is Layer.NETWORK]
    assert any(f.detail.get("html_context") == "script src" for f in net)


def test_web_probe_detects_modern_web_webpack(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "bundle.js"
    p.write_text("/* webpackBootstrap */\n(function(){})();\n//# sourceMappingURL=bundle.js.map\n")
    findings = web_probe(str(p), empty_kb)
    notes = [f for f in findings if f.kind == "note"]
    assert notes and notes[0].detail["module_id"] == "modern_web"


def test_web_probe_detects_es_module_script(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<script type="module" src="app.js"></script>')
    findings = web_probe(str(p), empty_kb)
    notes = [f for f in findings if f.kind == "note" and f.detail.get("module_id") == "modern_web"]
    assert notes


def test_web_probe_garbage_binary_does_not_raise(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "blob.html"
    p.write_bytes(bytes(range(256)) * 4)
    findings = web_probe(str(p), empty_kb)
    assert isinstance(findings, list)


def test_web_probe_missing_file_returns_empty(empty_kb: IntakeReport) -> None:
    assert web_probe("/nonexistent/path/does-not-exist.html", empty_kb) == []


def test_web_probe_emits_net_probe_finding_for_js_net_ops(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    p = tmp_path / "app.js"
    p.write_text(
        "var x = new XMLHttpRequest();\n"
        "x.open('GET', u);\n"
        "fetch(other);\n"
        "const ws = new WebSocket(sockUrl);\n"
    )
    findings = web_probe(str(p), empty_kb)
    net = [f for f in findings if f.detail.get("via") == "web_probe-net_probe"]
    assert net and net[0].detail["reaches_network"] is True
    assert net[0].detail["net_call_blocks"]
    assert net[0].layer is Layer.NETWORK


def test_web_probe_no_net_probe_finding_for_inert_html(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    p = tmp_path / "index.html"
    p.write_text("<html><body><h1>static text only</h1></body></html>")
    findings = web_probe(str(p), empty_kb)
    assert not [f for f in findings if f.detail.get("via") == "web_probe-net_probe"]


def test_web_probe_via_registry_spec(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "index.html"
    p.write_text('<applet code="Game.class"></applet>')
    spec = REGISTRY.get("web_probe")
    findings = spec(str(p), empty_kb)
    assert any(f.kind == "dependency" for f in findings)


def test_applet_named_as_subject_matter_is_no_java_dependency(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A page that SEARCHES other pages for "<APPLET" tags, or prose describing how the work
    depicts applets, embeds no applet: Java needs positive evidence (an applet naming its code)."""
    p = tmp_path / "about.html"
    p.write_text(
        '<html><script>tags = new Array("<SCRIPT", "<APPLET", "<EMBED ");</script>'
        "<p>A Java <APPLET> shows up as an animal</APPLET>, every <LI> as a bird.</p></html>"
    )
    deps = [f for f in web_probe(str(p), empty_kb) if f.detail.get("embedded_runtime") == "java"]
    assert deps == []
