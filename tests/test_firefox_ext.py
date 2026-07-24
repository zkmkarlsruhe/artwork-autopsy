"""Tests for the static tool ``firefox_ext`` — Firefox/Mozilla extension (.xpi) analyzer."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.firefox_ext import firefox_ext

_INSTALL_RDF = """<?xml version="1.0"?>
<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
     xmlns:em="http://www.mozilla.org/2004/em-rdf#">
  <Description about="urn:mozilla:install-manifest">
    <em:id>legacyext@sample.example</em:id>
    <em:name>Sample Legacy Overlay</em:name>
    <em:version>1.2.3</em:version>
    <em:targetApplication>
      <Description>
        <em:id>{ec8030f7-c20a-464f-9b0e-13a3a9e97384}</em:id>
        <em:minVersion>1.5</em:minVersion>
        <em:maxVersion>3.6</em:maxVersion>
      </Description>
    </em:targetApplication>
  </Description>
</RDF>
"""

_MANIFEST_JSON = """{
  "manifest_version": 2,
  "name": "Sample WebExtension",
  "version": "4.0.0",
  "permissions": ["tabs", "storage", "https://*/*"],
  "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}],
  "browser_specific_settings": {
    "gecko": {"id": "webext@sample.example", "strict_min_version": "57.0"}
  }
}
"""


@pytest.fixture
def empty_kb() -> IntakeReport:
    from autopsy.domain.model import SourceInfo

    return IntakeReport(
        job_id="job-test",
        source=SourceInfo(key="local", filename="ext.xpi"),
    )


def _write_xpi(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def test_xul_overlay_install_rdf(tmp_path: Path, empty_kb: IntakeReport) -> None:
    xpi = _write_xpi(
        tmp_path / "legacy.xpi",
        {
            "install.rdf": _INSTALL_RDF.encode("utf-8"),
            "chrome.manifest": b"content sample chrome/content/\n",
            "chrome/content/overlay.xul": b"<overlay/>",
            "components/sampleService.js": b"// XPCOM component",
        },
    )
    findings = firefox_ext(str(xpi), empty_kb)

    runtime = [f for f in findings if f.kind == "runtime"]
    assert len(runtime) == 1
    assert runtime[0].layer is Layer.GUEST
    assert runtime[0].detail["era"] == "xul-overlay"
    assert runtime[0].detail["extension_id"] == "legacyext@sample.example"
    assert runtime[0].detail["name"] == "Sample Legacy Overlay"
    assert runtime[0].detail["version"] == "1.2.3"
    assert runtime[0].detail["target_firefox"] == "1.5-3.6"
    assert runtime[0].confidence is Confidence.HIGH

    dep = [f for f in findings if f.kind == "dependency"]
    assert len(dep) == 1
    assert dep[0].detail["era"] == "xul-overlay"
    assert dep[0].detail["chrome_manifest"] is True
    assert "components/sampleService.js" in dep[0].detail["components"]
    assert dep[0].detail["npapi_binaries"] == []

    assert not any(f.kind == "note" for f in findings)


def test_webextension_manifest_json(tmp_path: Path, empty_kb: IntakeReport) -> None:
    xpi = _write_xpi(
        tmp_path / "modern.xpi",
        {
            "manifest.json": _MANIFEST_JSON.encode("utf-8"),
            "content.js": b"// content script",
        },
    )
    findings = firefox_ext(str(xpi), empty_kb)

    runtime = [f for f in findings if f.kind == "runtime"]
    assert len(runtime) == 1
    assert runtime[0].detail["era"] == "webextension"
    assert runtime[0].detail["extension_id"] == "webext@sample.example"
    assert runtime[0].detail["name"] == "Sample WebExtension"
    assert runtime[0].detail["version"] == "4.0.0"
    assert runtime[0].detail["manifest_version"] == 2

    dep = [f for f in findings if f.kind == "dependency"]
    assert len(dep) == 1
    assert dep[0].detail["era"] == "webextension"
    permissions = dep[0].detail["permissions"]
    assert "tabs" in permissions and "storage" in permissions and "https://*/*" in permissions
    assert dep[0].detail["npapi_binaries"] == []


def test_hybrid_xpi_flagged(tmp_path: Path, empty_kb: IntakeReport) -> None:
    xpi = _write_xpi(
        tmp_path / "hybrid.xpi",
        {
            "install.rdf": _INSTALL_RDF.encode("utf-8"),
            "manifest.json": _MANIFEST_JSON.encode("utf-8"),
        },
    )
    findings = firefox_ext(str(xpi), empty_kb)

    notes = [f for f in findings if f.kind == "note"]
    assert any("hybrid" in f.summary.lower() for f in notes)
    # WebExtension manifest wins the runtime verdict for a hybrid/transition bundle.
    runtime = [f for f in findings if f.kind == "runtime"]
    assert len(runtime) == 1
    assert runtime[0].detail["era"] == "webextension"


def test_npapi_plugin_flagged(tmp_path: Path, empty_kb: IntakeReport) -> None:
    xpi = _write_xpi(
        tmp_path / "npapi.xpi",
        {
            "install.rdf": _INSTALL_RDF.encode("utf-8"),
            "plugins/foo.dll": b"MZ\x90\x00 fake NPAPI plugin",
        },
    )
    findings = firefox_ext(str(xpi), empty_kb)

    dep = [f for f in findings if f.kind == "dependency"]
    assert len(dep) == 1
    assert dep[0].detail["npapi_binaries"] == ["plugins/foo.dll"]
    assert "NPAPI" in dep[0].summary


def test_garbage_file_degrades_to_note(tmp_path: Path, empty_kb: IntakeReport) -> None:
    garbage = tmp_path / "not-really.xpi"
    garbage.write_bytes(b"this is not a zip file at all")

    findings = firefox_ext(str(garbage), empty_kb)

    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert findings[0].confidence is Confidence.LOW
    assert findings[0].layer is Layer.GUEST


def test_valid_zip_without_manifest_degrades_to_note(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    xpi = _write_xpi(tmp_path / "empty.xpi", {"readme.txt": b"nothing to see here"})

    findings = firefox_ext(str(xpi), empty_kb)

    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert "install.rdf" in findings[0].summary or "manifest.json" in findings[0].summary


def test_firefox_ext_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "firefox_ext" in names
    spec = REGISTRY.get("firefox_ext")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".xpi" in spec.handles_ext


def test_firefox_ext_via_registry_spec(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    xpi = _write_xpi(tmp_path / "modern.xpi", {"manifest.json": _MANIFEST_JSON.encode("utf-8")})
    spec = REGISTRY.get("firefox_ext")
    findings = spec(str(xpi), empty_kb)
    assert any(f.kind == "runtime" for f in findings)
