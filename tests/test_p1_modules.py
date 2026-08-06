"""Tests for the P1 analysis modules: ``modern_web`` + ``pulse3d`` + the catalog-driven
``_enumerate_embeds`` refactor (roadmap: understand-layer analysis-module roadmap).

Covers:
  * modern_web detection — a fake CRX (Cr24 magic) + a ``.crx`` extension + a puppeteer package.json;
  * pulse3d detection — a ``.pwc`` asset + the HARD VM-only routing verdict;
  * the web_html composition hub pulling in modern_web (kiosk HTML) and pulse3d (period embed);
  * the ``_enumerate_embeds`` refactor — token→module map now read from the catalog plugin_embeds
    (adding an embed is a pure catalog edit), with the existing embeds still composing unchanged.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, IntakeReport, SourceInfo
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import dispatch
from autopsy.runtime.models import _enumerate_embeds


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _members(root: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for p in root.rglob("*"):
        if p.is_file():
            out.append((p.relative_to(root).as_posix(), str(p)))
    return out


def _fake_crx(path: Path, *, version: int = 3) -> None:
    """A minimal CRX: ``Cr24`` magic + u32 version + a header stub + a ZIP payload."""
    path.write_bytes(
        b"Cr24" + struct.pack("<I", version) + b"\x00" * 16 + b"PK\x03\x04fake-zip-payload"
    )


# ---------------------------------------------------------------------------
# modern_web — the Chrome/Chromium/Puppeteer-kiosk fleet (11 CYF works)
# ---------------------------------------------------------------------------


def test_modern_web_crx_magic(kb: IntakeReport, tmp_path: Path) -> None:
    """A .crx (Cr24 magic → Chrome extension) is detected as modern_web at HIGH confidence."""
    _fake_crx(tmp_path / "cookie-sound.crx")
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["modern_web"]
    rt = next(f for f in comp.findings if f.kind == "runtime")
    assert rt.confidence is Confidence.HIGH
    assert rt.detail["module_id"] == "modern_web"


def test_modern_web_crx_extension_only(kb: IntakeReport, tmp_path: Path) -> None:
    """A .crx with no readable magic still detects by extension (MEDIUM, the weaker layer)."""
    (tmp_path / "ext.crx").write_bytes(b"not a real crx header, just the extension")
    comp = dispatch(_members(tmp_path), kb)
    assert "modern_web" in comp.module_ids
    rt = next(f for f in comp.findings if f.detail.get("module_id") == "modern_web")
    assert rt.confidence is Confidence.MEDIUM


def test_modern_web_puppeteer_package_json(kb: IntakeReport, tmp_path: Path) -> None:
    """A puppeteer package.json marks the kiosk-automation harness — the module's analysis_plan
    resolves it (content-detected, like java's MANIFEST parse: not a fixed-magic ladder signal)."""
    pkg = {
        "name": "cyf-kiosk",
        "scripts": {"start": "node kiosk.js"},
        "dependencies": {"puppeteer": "^22.0.0"},
    }
    fixture = tmp_path / "package.json"
    fixture.write_text(json.dumps(pkg, indent=2))
    parsed = json.loads(fixture.read_text())
    assert "puppeteer" in parsed["dependencies"], "fixture carries the puppeteer harness dep"

    modules, _ = load_catalog()
    mw = next(m for m in modules if m.id == "modern_web")
    plan = " ".join(
        f"{s.get('tool', '')} {s.get('action', '')} {s.get('extract', '')}"
        for s in mw.analysis_plan
    ).lower()
    assert "package.json" in plan and "puppeteer" in plan
    assert "lockfile" in plan  # dep-closure step
    assert "manifest.json" in plan  # extension-manifest parse


def test_modern_web_re_runner_pins_chromium(kb: IntakeReport) -> None:
    """re_runner pins a Chromium build; fidelity_notes flag the auto-update + MV2→MV3 time-bombs."""
    modules, _ = load_catalog()
    mw = next(m for m in modules if m.id == "modern_web")
    assert (
        mw.base_vm == "modern-browser"
    )  # modern OS + pinned Chromium — NOT the period any-browser
    engine = mw.suggested_engine.lower()
    assert "chromium" in engine or "chrome" in engine
    risks = " ".join(str(r.get("risk", "")) for r in mw.fidelity_notes).lower()
    assert "auto-update" in risks
    assert "mv2" in risks and "mv3" in risks


# ---------------------------------------------------------------------------
# pulse3d — a sample work's hardest dep (detect + HARD VM-only flag)
# ---------------------------------------------------------------------------


def test_pulse3d_pwc_extension(kb: IntakeReport, tmp_path: Path) -> None:
    """A .pwc (Pulse world/content) asset detects as pulse3d (extension; the binary is opaque)."""
    (tmp_path / "garden.pwc").write_bytes(b"opaque proprietary Pulse 3D content, no known magic")
    comp = dispatch(_members(tmp_path), kb)
    assert "pulse3d" in comp.module_ids


def test_pulse3d_is_vm_only_no_modern_runner(kb: IntakeReport) -> None:
    """pulse3d has NO modern re-runner — only the period Pulse Player 5.2 + IE in a Win-XP VM."""
    modules, _ = load_catalog()
    p3d = next(m for m in modules if m.id == "pulse3d")
    assert p3d.re_runner.get("modern") == []
    assert p3d.base_vm == "windows-xp"
    original = " ".join(str(x) for x in p3d.re_runner.get("original", [])).lower()
    assert "pulse player 5.2" in original and "win-xp" in original


def test_pulse3d_falls_back_to_content_scan(tmp_path) -> None:
    """A pulse3d node (no open decompiler) now falls to the GENERIC content scan rather than a bare
    flag note — the 'always inspect unknowns' rule. Content scan still extracts strings/URLs from the
    .pwc even though a full pulse3d decompile is VM-only."""
    import asyncio

    from autopsy.domain.model import Finding, Layer
    from autopsy.readers.ghidra import NullDeepReader
    from autopsy.readers.routing import build_routing_deep_reader

    pwc = tmp_path / "garden.pwc"
    pwc.write_bytes(b"Pulse3D scene\x00http://pulse.example.com/world\x00")
    reader = build_routing_deep_reader(NullDeepReader())
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="required runtime: pulse3d",
            detail={"runtime": "pulse3d", "module_id": "pulse3d", "status": "open"},
            evidence="test",
            source_tool="test",
            target_path=str(pwc),
        )
    )
    out = asyncio.run(reader.deep_read_binary(str(pwc), kb))
    assert any(x.kind == "content-scan" for x in out)
    assert any(
        x.kind == "dead-link" and "pulse.example.com" in str(x.detail.get("url", "")) for x in out
    )


# ---------------------------------------------------------------------------
# The _enumerate_embeds refactor — catalog-driven token→module composition
# ---------------------------------------------------------------------------


def _web(map_module: str, page: bytes) -> tuple[str, ...]:
    modules, _ = load_catalog()
    web = next(m for m in modules if m.id == map_module)
    return _enumerate_embeds(page, web.plugin_embeds)


def test_enumerate_embeds_reads_tokens_from_catalog() -> None:
    """The token→module map is now DATA: every web_html plugin_embeds row yields a (module, tokens)
    pair parsed from the catalog — no hardcoded map in code."""
    modules, _ = load_catalog()
    web = next(m for m in modules if m.id == "web_html")
    by_mod = {e.module_id: e.tokens for e in web.plugin_embeds}
    # every composing embed carries its module id + at least one discriminator token.
    for expected in ("java", "flash", "director", "vrml_x3d", "quicktime", "pulse3d", "modern_web"):
        assert expected in by_mod, f"{expected} embed must be catalog-declared"
        assert by_mod[expected], f"{expected} embed must carry ≥1 token"
    assert "application/x-pulse" in by_mod["pulse3d"]
    assert any("script" in t for t in by_mod["modern_web"])


def test_enumerate_embeds_existing_embeds_unchanged() -> None:
    """The classic embeds still compose exactly as before the refactor (no regression)."""
    page = (
        b"<html><applet code='X.class' archive='x.jar'></applet>"
        b"<embed type='application/x-shockwave-flash'>"
        b"<embed type='application/x-director'>"
        b"<embed type='model/vrml'>"
        b"<object classid='clsid:02BF25D5-8C17'><embed type='video/quicktime'></object></html>"
    )
    assert set(_web("web_html", page)) == {"java", "flash", "director", "vrml_x3d", "quicktime"}


def test_web_html_composes_pulse3d_and_modern_web(kb: IntakeReport, tmp_path: Path) -> None:
    """web_html DELEGATES to the new P1 modules: a Pulse3D embed pulls in pulse3d; an ES-module
    kiosk page pulls in modern_web (composition, no code edit needed for either)."""
    (tmp_path / "sample-work.html").write_text(
        "<!DOCTYPE html><html><frameset><frame src='w.html'></frameset>"
        "<embed type='application/x-pulse' pluginspage='http://www.pulse3d.com/'>"
        "</html>"
    )
    (tmp_path / "kiosk.html").write_text(
        "<!DOCTYPE html><html><head><script type='module' src='app.js'></script>"
        "</head><body>modern web app</body></html>"
    )
    comp = dispatch(_members(tmp_path), kb)
    assert "web_html" in comp.module_ids
    assert "pulse3d" in comp.module_ids
    assert "modern_web" in comp.module_ids
