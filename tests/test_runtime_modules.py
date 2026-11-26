"""Tests for the RuntimeModule framework: catalog loading + dispatch + composition + web module.

Covers (P0 acceptance):
  * the runtime-module catalog + ``_fallback`` load from ``runtime-catalog.yaml`` into RuntimeModules;
  * dispatch over a synthetic tree — declared-runtime routing + multi-module composition;
  * the web_html module on a synthetic HTML+JS+applet tree (the composition hub);
  * the open-world ``_fallback`` (needs-human, never a forced guess);
  * the deterministic MZ-family disambiguation (native_pe vs dotnet vs dos).
"""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, IntakeReport, Layer, SourceInfo
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import dispatch
from autopsy.runtime.models import CatalogModule


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _members(root: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for p in root.rglob("*"):
        if p.is_file():
            out.append((p.relative_to(root).as_posix(), str(p)))
    return out


# ---------------------------------------------------------------------------
# Catalog → module loading
# ---------------------------------------------------------------------------


def test_catalog_loads_26_modules_plus_fallback() -> None:
    modules, fallback = load_catalog()
    assert len(modules) == 26, "the catalog must define exactly the 26 runtime modules"
    ids = {m.id for m in modules}
    for expected in (
        "director",
        "flash",
        "authorware",
        "java",
        "quicktime",
        "dvd_video",
        "vrml_x3d",
        "native_pe",
        "dotnet",
        "classic_mac",
        "macosx_native",
        "hypercard",
        "hyperstudio",
        "web_html",
        "dos",
        "console_rom",
        "script_interpreter",
        "scummvm_engine",
        "modern_web",
        "pulse3d",
        "firefox_extension",
        "safari_extension",
        "unity",
        "max_msp",
        "anyflo",
    ):
        assert expected in ids
    assert fallback.id == "_fallback"
    assert fallback.confidence is Confidence.LOW


def test_catalog_parses_investigation_hints() -> None:
    """The loader must carry ``investigation_hints`` (the analyst's per-runtime leads) — it was
    silently dropped once (models had the field, ``_build_module`` never read the yaml key)."""
    modules, _ = load_catalog()
    with_hints = {m.id for m in modules if m.investigation_hints}
    # Every populated hint family from Phase 3.3 must survive the load.
    assert {
        "director",
        "dotnet",
        "web_html",
        "java",
        "flash",
        "unity",
        "classic_mac",
        "macosx_native",
        "hypercard",
        "native_pe",
        "quicktime",
        "firefox_extension",
    } <= with_hints


def test_hypercard_module_shape() -> None:
    """The hypercard module (Phase 3.2) matches the deep reader's ``module_id`` and mac-era base."""
    modules, _ = load_catalog()
    hc = next(m for m in modules if m.id == "hypercard")
    assert hc.base_vm == "mac-os-9"
    assert any(sig.ascii == "STAK" and sig.offset == 4 for sig in hc.magic_bytes)
    assert hc.env_recipe and hc.re_runner and hc.fidelity_notes


def test_modules_carry_the_five_payload_fields() -> None:
    modules, _ = load_catalog()
    director = next(m for m in modules if m.id == "director")
    assert director.name and director.aliases and director.layer is Layer.GUEST
    assert director.analysis_plan, "analysis_plan is the runtime-specific deep-read"
    assert director.env_recipe, "env_recipe is the ordered conservation runbook"
    assert director.re_runner, "re_runner is the modern engine set"
    assert director.fidelity_notes, "fidelity_notes are identity-defining risks"
    assert director.known_endpoints, "known_endpoints are the dead servers"
    assert director.base_vm == "windows-xp"
    assert "DirPlayer" in director.suggested_engine  # re_runner.modern[0]
    assert any("ProjectorRays" in str(s.get("tool", "")) for s in director.analysis_plan)


def test_module_matches_is_protocol_shaped() -> None:
    modules, _ = load_catalog()
    director = next(m for m in modules if m.id == "director")
    assert isinstance(director, CatalogModule)
    # RIFX container + offset-8 MV93 codec → a HIGH container match.
    head = b"RIFX\x00\x21\x97\x26MV93imap" + b"\x00" * 32
    m = director.matches("/tmp/front.dir", head, None)
    assert m is not None and m.confidence is Confidence.HIGH
    assert m.layer_fired == "container"


# ---------------------------------------------------------------------------
# require_magic — a magic-defined runtime never decides on an ambiguous extension alone
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["RESEARCHER-NOTES.md", "dump.bin"])
def test_console_rom_ignores_ambiguous_extension_alone(name: str) -> None:
    """``.md`` (Sega Mega Drive AND Markdown) / ``.bin`` (raw ROM AND any blob) must NOT decide the
    console-ROM runtime on the extension alone — the module is ``require_magic``. Regression for a
    real bundle whose ``RESEARCHER-NOTES.md`` was reported as 'requires an emulator'."""
    modules, _ = load_catalog()
    console = next(m for m in modules if m.id == "console_rom")
    assert console.require_magic is True
    head = b"# Researcher notes\n\nplain markdown, definitely not a cartridge.\n"
    assert console.matches(f"/tmp/{name}", head, None) is None


def test_console_rom_still_matches_real_ines_magic() -> None:
    """A genuine iNES ROM (``NES\\x1a`` @0) still fires — the magic layer is its real decision."""
    modules, _ = load_catalog()
    console = next(m for m in modules if m.id == "console_rom")
    m = console.matches("/tmp/game.nes", b"NES\x1a\x02\x01" + b"\x00" * 250, None)
    assert m is not None and m.confidence is Confidence.HIGH and m.layer_fired == "magic"


def test_console_rom_still_matches_real_sega_magic() -> None:
    """A real ``.md`` Sega Mega Drive ROM is caught by its ``SEGA`` @0x100 header — the magic
    corroborates the otherwise-ambiguous extension."""
    modules, _ = load_catalog()
    console = next(m for m in modules if m.id == "console_rom")
    head = b"\x00" * 256 + b"SEGA GENESIS    " + b"\x00" * 240
    m = console.matches("/tmp/sonic.md", head, None)
    assert m is not None and m.confidence is Confidence.HIGH and m.layer_fired == "magic"


# ---------------------------------------------------------------------------
# Dispatch — declared runtime
# ---------------------------------------------------------------------------


def test_declared_runtime_routes_directly(kb: IntakeReport) -> None:
    """A declared 'Director' loads the director module with no member matching needed (§2 LAYER 0)."""
    comp = dispatch([], kb, declared="Director")
    assert "director" in comp.module_ids
    assert comp.declared_matched is True
    # the runtime finding is HUMAN-authority (declared), not deterministic
    rt = next(
        f for f in comp.findings if f.kind == "runtime" and f.detail["module_id"] == "director"
    )
    assert rt.detail["declared"] is True
    assert rt.detail["authority"] == "human"


def test_declared_runtime_alias_substring(kb: IntakeReport) -> None:
    """Aliases match case-insensitively on word boundaries ('lingo' → director)."""
    comp = dispatch([], kb, declared="this is a Lingo piece")
    assert "director" in comp.module_ids


def test_declared_routing_word_boundary_no_overmatch(kb: IntakeReport) -> None:
    """A generic alias ('pe') must match on a WORD boundary, not as a substring inside a word."""
    # 'opengl' is a real native_pe alias → routes; 'serpentine' merely CONTAINS 'pe' → must NOT.
    assert "native_pe" in dispatch([], kb, declared="an OpenGL artwork").module_ids
    assert "native_pe" not in dispatch([], kb, declared="a serpentine sculpture").module_ids


def test_declared_module_is_ordered_first(kb: IntakeReport, tmp_path: Path) -> None:
    """The DECLARED module leads the composition (HUMAN prior), auto-detected modules follow."""
    _make_jar(tmp_path / "app.jar")  # auto-detects java
    comp = dispatch(_members(tmp_path), kb, declared="Flash")
    assert comp.module_ids[0] == "flash"  # declared-first, not catalog order
    assert "java" in comp.module_ids


# ---------------------------------------------------------------------------
# Dispatch — multi-module composition (a Java/QuickTime-for-Java (MRJ) work = Java + QuickTime)
# ---------------------------------------------------------------------------


def _make_jar(path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: art.Main\r\n")
        zf.writestr("art/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34")
    path.write_bytes(buf.getvalue())


def _qt_moov(codec: bytes = b"") -> bytes:
    body = b"mvhd" + b"\x00" * 64 + codec
    return struct.pack(">I", len(body) + 8) + b"moov" + body


def test_multi_module_composition_java_quicktime(kb: IntakeReport, tmp_path: Path) -> None:
    """A bundle with a .jar AND a .mov loads BOTH modules and composes their payloads (a Java/QuickTime-for-Java (MRJ) work)."""
    _make_jar(tmp_path / "launcher.jar")
    (tmp_path / "noize").mkdir()
    (tmp_path / "noize" / "bass1.mov").write_bytes(_qt_moov(codec=b"....QDM2...."))
    comp = dispatch(_members(tmp_path), kb)
    assert set(comp.module_ids) == {"java", "quicktime"}

    # analysis_plan = UNION (JADX/CFR for Java AND MP4Box/ffprobe for QuickTime).
    tools = {str(s.get("tool", "")) for s in comp.analysis_plan}
    assert any("CFR" in t for t in tools)
    assert any("MP4Box" in t or "ffprobe" in t for t in tools)

    # env_recipe MERGED in host→guest→network order.
    layers = [str(s.get("layer", "")) for s in comp.env_recipe]
    assert layers == sorted(layers, key=lambda x: {"host": 0, "guest": 1, "network": 2}.get(x, 1))

    # known_endpoints UNION (java.com + apple SW-update), deduped by host.
    hosts = {str(e.get("host", "")) for e in comp.known_endpoints}
    assert any("java" in h or "oracle" in h for h in hosts)

    # one runtime finding per module + a suggestion each.
    runtimes = [f for f in comp.findings if f.kind == "runtime"]
    assert len(runtimes) == 2


def test_base_vm_conflict_takes_most_specific(kb: IntakeReport, tmp_path: Path) -> None:
    """native_pe (XP) + a .NET image (Win7) → the latest-required base VM, flagged as a tension."""
    # a plain PE (native_pe → windows-xp)
    _write_pe(tmp_path / "app.exe", dotnet=False)
    # a .NET PE (dotnet → windows-7)
    _write_pe(tmp_path / "managed.exe", dotnet=True)
    comp = dispatch(_members(tmp_path), kb)
    assert "dotnet" in comp.module_ids and "native_pe" in comp.module_ids
    assert comp.base_vm == "windows-7"  # the most-specific/latest pick
    assert comp.base_vm_conflict is True


# ---------------------------------------------------------------------------
# The web_html module — the composition hub (the P0 headline)
# ---------------------------------------------------------------------------


def _web_tree(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").write_text(
        "<!DOCTYPE html><html><head>"
        "<!--[if IE]><script>var ie=1;</script><![endif]-->"
        "<script src='art.js'></script></head>"
        "<frameset cols='50%,50%'><frame src='l.html'><frame src='r.html'></frameset>"
        "<applet code='Garden.class' archive='garden.jar'></applet>"
        "<embed type='application/x-shockwave-flash' src='intro.swf'>"
        "<object classid='clsid:02BF25D5-8C17-4B23-BC80-D3488ABDDC6B'>"
        "<embed type='video/quicktime' src='loop.mov'></object>"
        "<a href='http://www.example.org/sample/'>enter</a></html>"
    )
    (root / "art.js").write_text("document.all && new ActiveXObject('x'); // MSIE 6.0")
    (root / "l.html").write_text("<html>left</html>")
    (root / "r.html").write_text("<html>right</html>")


def test_web_module_on_html_js_applet_tree(kb: IntakeReport, tmp_path: Path) -> None:
    """The web_html module detects the page AND composes its plugin embeds (a sample work shape)."""
    _web_tree(tmp_path)
    comp = dispatch(_members(tmp_path), kb)
    # web_html fires AND pulls in each enumerated embed's module (delegation / composition).
    assert "web_html" in comp.module_ids
    assert {"java", "flash", "quicktime"} <= set(comp.module_ids)
    # the env_recipe carries the period-browser + wayback proxy moves.
    recipe_text = " ".join(str(s.get("step", "")) for s in comp.env_recipe).lower()
    assert "period browser" in recipe_text
    assert "wayback" in recipe_text or "pywb" in recipe_text
    # fidelity notes flag the IE6 quirks-mode / dead-backend risks.
    risk_text = " ".join(str(r.get("risk", "")) for r in comp.fidelity_notes).lower()
    assert "ie6" in risk_text or "quirks" in risk_text


def test_embed_below_detection_head_still_composes(kb: IntakeReport, tmp_path: Path) -> None:
    """An ``<embed>`` deep in a long page — below the shared 64 KiB detection head — must STILL pull
    its runtime module into the composition, else the merged runbook silently omits 'install the
    plugin'. Regression: enumeration used to read only the head, so a Director/QuickTime embed past
    64 KiB was flagged by ``web_probe`` yet never composed its module (no Shockwave install step)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    filler = "<!-- " + ("pad " * 20000) + " -->"  # > 64 KiB of body BEFORE the embed
    assert len(filler) > 64 * 1024
    (tmp_path / "index.html").write_text(
        "<!DOCTYPE html><html><head><title>deep</title></head><body>"
        + filler
        + "<embed type='application/x-director' src='movie.dcr'>"
        + "</body></html>"
    )
    comp = dispatch(_members(tmp_path), kb)
    assert "web_html" in comp.module_ids
    # the deep Director embed composes its module — head-only enumeration would MISS it.
    assert "director" in comp.module_ids


def test_js_injected_embed_composes_via_web_probe(kb: IntakeReport, tmp_path: Path) -> None:
    """A plugin embed a ``.js`` file writes at runtime (``document.write`` of an ``<embed>``) has no
    ``<embed>`` in any HTML member, so the per-member HTML enumeration can't compose it. web_probe
    reads the .js in full and flags it; dispatch folds that finding in — so the Flash module still
    joins the runbook. Regression: JS-injected embeds used to escape composition entirely."""
    from autopsy.static.tools.web_probe import web_probe

    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "index.html").write_text(
        "<!DOCTYPE html><html><head><script src='art.js'></script></head><body></body></html>"
    )
    # The Flash <embed> exists only as a string a .js writes at runtime — never in the HTML.
    (tmp_path / "art.js").write_text(
        'document.write(\'<embed type="application/x-shockwave-flash" src="intro.swf">\');'
    )
    # web_probe (static phase 1) runs before dispatch and lands its findings in the KB.
    kb.findings.extend(web_probe(str(tmp_path / "art.js"), kb))
    comp = dispatch(_members(tmp_path), kb)
    assert "web_html" in comp.module_ids
    # the JS-injected Flash embed composes its module (no HTML <embed> to match).
    assert "flash" in comp.module_ids


def test_web_probe_fold_reads_only_web_probe_findings(kb: IntakeReport, tmp_path: Path) -> None:
    """The composition fold keys on web_probe's OWN plugin-embed findings (the ``via`` marker), not on
    any ``dependency`` finding that merely carries an ``embedded_runtime`` detail — so another tool's
    finding can't spuriously pull a plugin module into the runbook."""
    from autopsy.domain.model import Finding

    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "index.html").write_text("<!DOCTYPE html><html><body>plain</body></html>")
    kb.findings.append(
        Finding(
            kind="dependency",
            layer=Layer.GUEST,
            summary="unrelated dependency mentioning flash",
            detail={"embedded_runtime": "flash", "via": "some-other-tool"},
            evidence="not a web_probe finding",
            source_tool="other-tool",
            confidence=Confidence.MEDIUM,
            target_path="index.html",
        )
    )
    comp = dispatch(_members(tmp_path), kb)
    assert "web_html" in comp.module_ids  # the plain page still fires web_html
    assert "flash" not in comp.module_ids  # but a non-web_probe finding does NOT compose flash


def test_web_module_modern_and_ie_subcases(kb: IntakeReport) -> None:
    """The web module covers BOTH the IE-period and a modern (Chrome-kiosk) re-runner path."""
    modules, _ = load_catalog()
    web = next(m for m in modules if m.id == "web_html")
    modern = " ".join(str(x) for x in web.re_runner.get("modern", [])).lower()
    original = " ".join(str(x) for x in web.re_runner.get("original", [])).lower()
    assert "oldweb.today" in modern or "webrecorder" in modern  # modern in-browser replay
    assert "ie6" in original or "netscape" in original  # the IE-period VM path


def test_modern_web_detected_from_package_json_puppeteer(kb: IntakeReport, tmp_path: Path) -> None:
    """A pure kiosk bundle (package.json + puppeteer, NO .crx / no ES-module HTML) is detected.

    This is the CYF 11-work fleet shape — previously it escaped composition entirely (modern_web
    only fired on .crx / Cr24 / web_html embeds). The content-marker path now catches it.
    """
    (tmp_path / "package.json").write_text(
        '{\n  "name": "cyf-kiosk",\n  "dependencies": {"puppeteer": "^21.0.0"}\n}\n'
    )
    comp = dispatch(_members(tmp_path), kb)
    assert "modern_web" in comp.module_ids


def test_modern_web_detected_from_manifest_json(kb: IntakeReport, tmp_path: Path) -> None:
    """A chrome-extension ``manifest.json`` (manifest_version) composes modern_web with no .crx."""
    (tmp_path / "manifest.json").write_text('{"manifest_version": 3, "name": "ext"}')
    comp = dispatch(_members(tmp_path), kb)
    assert "modern_web" in comp.module_ids


def test_modern_web_content_marker_skips_binary(kb: IntakeReport, tmp_path: Path) -> None:
    """A compiled/binary member that happens to contain 'puppeteer' bytes must NOT trip modern_web."""
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01puppeteer\x00 not json")
    comp = dispatch(_members(tmp_path), kb)
    assert "modern_web" not in comp.module_ids


# ---------------------------------------------------------------------------
# Open-world fallback
# ---------------------------------------------------------------------------


def test_fallback_on_unknown_member(kb: IntakeReport, tmp_path: Path) -> None:
    """No concrete module fires → _fallback flags needs-human, never a forced guess (§5)."""
    (tmp_path / "mystery.qqq").write_bytes(b"\x00\x01\x02\x03 not a known runtime")
    comp = dispatch(_members(tmp_path), kb)
    assert comp.needs_human is True
    assert comp.module_ids == []
    rt = next(f for f in comp.findings if f.kind == "runtime")
    assert rt.detail["status"] == "needs-human"
    assert rt.confidence is Confidence.LOW
    assert rt.detail["authority"] == "llm-fallback"


# ---------------------------------------------------------------------------
# MZ-family disambiguation (deterministic, the catalog decision tree)
# ---------------------------------------------------------------------------


def _write_pe(path: Path, *, dotnet: bool) -> None:
    """A minimal-but-valid-enough PE: MZ + e_lfanew → PE\\0\\0 + an optional CLR data-dir 14."""
    buf = bytearray(b"\x00" * 1024)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    buf[0x3C:0x40] = struct.pack("<I", e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    # COFF header (20 bytes), then Optional Header.
    oh = coff + 20
    buf[oh : oh + 2] = struct.pack("<H", 0x10B)  # PE32
    if dotnet:
        dd_base = oh + 96
        clr_off = dd_base + 14 * 8
        buf[clr_off : clr_off + 8] = struct.pack("<II", 0x2000, 0x48)  # rva, size
        buf += b"mscoree.dll\x00"
    path.write_bytes(bytes(buf))


def test_mz_family_native_pe(kb: IntakeReport, tmp_path: Path) -> None:
    _write_pe(tmp_path / "app.exe", dotnet=False)
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["native_pe"]


def test_mz_family_dotnet(kb: IntakeReport, tmp_path: Path) -> None:
    _write_pe(tmp_path / "managed.exe", dotnet=True)
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["dotnet"]


def test_mz_family_dos(kb: IntakeReport, tmp_path: Path) -> None:
    """An MZ with no valid PE/NE at e_lfanew → DOS, not native_pe/dotnet."""
    buf = bytearray(b"\x00" * 512)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = struct.pack("<I", 0x100)  # points at zeros → no PE
    (tmp_path / "game.exe").write_bytes(bytes(buf))
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["dos"]


def test_mz_family_requires_mz_magic(kb: IntakeReport, tmp_path: Path) -> None:
    """A non-MZ member must NEVER match the MZ family (native_pe/dotnet/dos).

    Regression: ``native_pe``'s catalog NE/LE/PE signatures carry an ``at: e_lfanew`` qualifier
    that ``MagicSig`` does not model, so ``_magic_layer`` evaluated them at offset 0. An iNES ROM
    begins with ``NES\\x1a`` = ``4E 45 53 1A`` → its first two bytes ``4E 45`` (``"NE"``) collided
    with the 16-bit-NE signature and false-fired ``native_pe`` (wrong Win-XP base VM). The MZ family
    is now gated on a real ``MZ`` header before the generic magic layer runs.
    """
    (tmp_path / "mario.nes").write_bytes(b"NES\x1a" + b"\x00" * 64)  # iNES header
    comp = dispatch(_members(tmp_path), kb)
    assert not ({"native_pe", "dotnet", "dos"} & set(comp.module_ids)), comp.module_ids


def test_console_rom_ines(kb: IntakeReport, tmp_path: Path) -> None:
    """An iNES ROM dispatches to console_rom on the Linux/emulator host — never native_pe."""
    (tmp_path / "mario.nes").write_bytes(b"NES\x1a" + b"\x00" * 64)
    comp = dispatch(_members(tmp_path), kb)
    assert comp.module_ids == ["console_rom"]
    assert comp.base_vm == "linux-debian"


def test_script_interpreter_shebang(kb: IntakeReport, tmp_path: Path) -> None:
    """A shebang'd Perl script → script_interpreter / linux-debian (was _fallback / unknown)."""
    (tmp_path / "forkbomb").write_text("#!/usr/bin/perl\nfork while fork;\n")
    comp = dispatch(_members(tmp_path), kb)
    assert "script_interpreter" in comp.module_ids
    assert comp.base_vm == "linux-debian"


def test_word_markers_count_only_in_the_runtimes_own_files(
    kb: IntakeReport, tmp_path: Path
) -> None:
    """Corpus regression 2026-10-07: browser extensions dispatched a 3-D art language because
    their JavaScript held ``'interaction '`` / ``'vol('``. Word markers count inside the
    runtime's own file types only; a quoted shebang and one stray JSON key are no runtime."""
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "content.js").write_text("// user interaction tracking\nfunction setvol(v){vol(v)}\n")
    (ext / "README.txt").write_text("Run it with:\n  #!/bin/sh ./start\n")
    (ext / "config.json").write_text('{"appversion": "2.1", "name": "x"}')
    ids = set(dispatch(_members(ext), kb).module_ids)
    assert not {"anyflo", "script_interpreter", "max_msp"} & ids, ids
    src = tmp_path / "src"
    src.mkdir()
    (src / "werk.fon").write_text("interaction fonc(F2)\nvol(1)\n")
    assert "anyflo" in dispatch(_members(src), kb).module_ids


def test_a_corrupt_jar_manifest_never_sinks_dispatch(kb: IntakeReport, tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n" * 50)
    raw = bytearray(buf.getvalue())
    at = raw.index(b"META-INF/MANIFEST.MF") + len("META-INF/MANIFEST.MF")
    raw[at : at + 8] = b"\xff" * 8  # the deflate stream: zlib.error on read
    (tmp_path / "broken.jar").write_bytes(bytes(raw))
    (tmp_path / "index.html").write_text("<html><body>hi</body></html>")
    assert "web_html" in dispatch(_members(tmp_path), kb).module_ids


def test_a_jar_of_browser_chrome_is_not_java(kb: IntakeReport, tmp_path: Path) -> None:
    """A legacy browser extension's ``.jar`` is a (signed) zip of chrome files — a manifest, no
    class files, no Main-Class: not Java, at any layer. A real jar still is."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nName: content/x.js\r\n")
        zf.writestr("META-INF/zigbert.rsa", b"sig")
        zf.writestr("content/overlay.xul", "<overlay/>")
        zf.writestr("content/x.js", "var a = 1;")
    chrome = tmp_path / "chrome"
    chrome.mkdir()
    (chrome / "hammer.jar").write_bytes(buf.getvalue())
    assert "java" not in dispatch(_members(chrome), kb).module_ids
    real = tmp_path / "real"
    real.mkdir()
    _make_jar(real / "app.jar")
    assert "java" in dispatch(_members(real), kb).module_ids


def test_script_interpreter_by_extension(kb: IntakeReport, tmp_path: Path) -> None:
    """A bare interpreter-extension source (no shebang) still fires via the extension layer."""
    (tmp_path / "gen.py").write_text("import sys\nprint('art')\n")
    comp = dispatch(_members(tmp_path), kb)
    assert "script_interpreter" in comp.module_ids


# ---------------------------------------------------------------------------
# Pipeline integration — the dispatch phase wires findings into the KB
# ---------------------------------------------------------------------------


def test_dispatch_phase_folds_findings_into_kb(kb: IntakeReport, tmp_path: Path) -> None:
    """``_dispatch_phase`` (the pipeline seam) runs the catalog dispatcher and accretes Findings."""
    from autopsy.domain.model import Job
    from autopsy.domain.pipeline import _dispatch_phase

    # a workspace with a single *.unpacked tree holding a .jar + a .mov (MRJ-work shape)
    ws = tmp_path
    unpacked = ws / "a.zip.unpacked"
    (unpacked / "noize").mkdir(parents=True)
    _make_jar(unpacked / "launcher.jar")
    (unpacked / "noize" / "bass1.mov").write_bytes(_qt_moov(codec=b"....QDM2...."))

    def _dispatcher(members: list[tuple[str, str]], kb_: IntakeReport, *, declared: str | None):
        return dispatch(members, kb_, declared=declared).findings

    job = Job(job_id="j", source=kb.source, workspace=str(ws))
    members = ["launcher.jar", "noize/bass1.mov"]
    added = _dispatch_phase(kb, job, ws, members, dispatcher=_dispatcher)
    assert added > 0
    runtimes = {str(f.detail["module_id"]) for f in kb.findings if f.kind == "runtime"}
    assert runtimes == {"java", "quicktime"}
    # a no-op when no dispatcher is injected (never crashes)
    kb2 = IntakeReport(job_id="j", source=kb.source)
    assert _dispatch_phase(kb2, job, ws, members, dispatcher=None) == 0


def test_dispatch_phase_honours_declared_runtime(kb: IntakeReport, tmp_path: Path) -> None:
    """``JobContext.runtime`` routes the dispatch (declared → module directly)."""
    from autopsy.domain.model import Job, JobContext
    from autopsy.domain.pipeline import _dispatch_phase

    ws = tmp_path
    (ws / "a.zip.unpacked").mkdir(parents=True)
    (ws / "a.zip.unpacked" / "readme.txt").write_text("just notes")

    def _dispatcher(members: list[tuple[str, str]], kb_: IntakeReport, *, declared: str | None):
        return dispatch(members, kb_, declared=declared).findings

    job = Job(
        job_id="j", source=kb.source, workspace=str(ws), context=JobContext(runtime="Director")
    )
    _dispatch_phase(kb, job, ws, ["readme.txt"], dispatcher=_dispatcher)
    module_ids = {str(f.detail["module_id"]) for f in kb.findings if f.kind == "runtime"}
    assert "director" in module_ids
