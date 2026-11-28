"""Fixture-based test for the reference static tool ``unpack`` + the plugin registry pattern."""

from __future__ import annotations

import shutil as _shutil
import subprocess as _subprocess
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.unpack import _is_macosx_cruft, unpack


def _appledouble(rsrc_len: int) -> bytes:
    """A minimal AppleDouble header declaring a resource-fork entry of ``rsrc_len`` bytes."""
    import struct

    hdr = b"\x00\x05\x16\x07" + b"\x00\x05\x00\x00" + b"\x00" * 16 + struct.pack(">H", 1)
    entry = struct.pack(">III", 2, 62, rsrc_len)  # entry id 2 = resource fork
    return hdr + entry + b"\x00" * rsrc_len


def test_is_macosx_cruft(tmp_path: Path) -> None:
    """The classic-Mac-evidence discriminator: __MACOSX/ + empty-rsrc ._ = cruft; real rsrc / image = not."""
    empty = tmp_path / "._empty"
    empty.write_bytes(_appledouble(0))
    real = tmp_path / "._real"
    real.write_bytes(_appledouble(128))
    img = tmp_path / "disk.dmg"
    img.write_bytes(b"\x00" * 16)

    assert _is_macosx_cruft(empty, "__MACOSX/widget/._empty") is True  # __MACOSX path → cruft
    assert _is_macosx_cruft(empty, "._empty") is True  # empty resource fork → cruft
    assert _is_macosx_cruft(real, "._real") is False  # real resource fork → genuine carrier
    assert _is_macosx_cruft(img, "disk.dmg") is False  # disk image → never cruft


def test_unpack_self_registered() -> None:
    """The tool self-registers JUST BY EXISTING (auto-import in static/tools/__init__)."""
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "unpack" in names
    spec = REGISTRY.get("unpack")
    assert 1 in spec.phases and 3 in spec.phases


def test_unpack_extracts_and_builds_tree(sample_archive: Path, empty_kb: IntakeReport) -> None:
    findings = unpack(str(sample_archive), empty_kb)

    tree = [f for f in findings if f.kind == "tree"]
    assert len(tree) == 1
    assert tree[0].layer is Layer.GUEST
    assert tree[0].detail["members"] == 3
    assert "sha256" in tree[0].detail

    dest = Path(tree[0].detail["dest"])  # type: ignore[arg-type]
    assert (dest / "PLAY.exe").is_file()
    assert (dest / "assets" / "main.dir").is_file()


def test_unpack_flags_resource_fork_carrier(sample_archive: Path, empty_kb: IntakeReport) -> None:
    """AppleDouble ``._*`` sidecars are flagged as fork carriers, NOT silently flattened (DESIGN §9.1)."""
    findings = unpack(str(sample_archive), empty_kb)
    carriers = [f for f in findings if f.kind == "fork-carrier"]
    assert any("._PLAY.exe" in f.summary for f in carriers)
    assert all(f.layer is Layer.HOST for f in carriers)


def test_unpack_via_registry_spec(sample_archive: Path, empty_kb: IntakeReport) -> None:
    """A registered ToolSpec is callable through the Tool port (charter rule #2)."""
    spec = REGISTRY.get("unpack")
    findings = spec(str(sample_archive), empty_kb)
    assert any(f.kind == "tree" for f in findings)


def test_generic_bin_is_not_a_mac_archive(tmp_path: Path) -> None:
    """A plain ``.bin`` asset must NOT be misrouted as a StuffIt/MacBinary carrier (codex P1)."""
    from autopsy.static.tools.unpack import _is_mac_archive

    elf = tmp_path / "firmware.bin"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 300)
    assert _is_mac_archive(elf) is False
    blob = tmp_path / "data.bin"
    blob.write_bytes(b"just some random payload bytes " * 8)
    assert _is_mac_archive(blob) is False
    # a real StuffIt magic still IS detected
    sit = tmp_path / "art.sit"
    sit.write_bytes(b"SIT!" + b"\x00" * 200)
    assert _is_mac_archive(sit) is True


def test_mac_archive_without_unar_degrades_to_note(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A StuffIt archive with ``unar`` absent flags a note — never raises (codex P2 / never-crash)."""
    import shutil

    from autopsy.static.tools import unpack as unpack_mod

    sit = tmp_path / "mac-work.sit"
    sit.write_bytes(b"SIT!" + b"\x00" * 400)
    # Force the unar-missing branch deterministically regardless of the host.
    orig_which = shutil.which
    unpack_mod.shutil.which = lambda name: None if name == "unar" else orig_which(name)
    try:
        findings = unpack_mod.unpack(str(sit), empty_kb)
    finally:
        unpack_mod.shutil.which = orig_which
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert findings[0].detail["runtime"] == "classic_mac"
    assert "unar" in findings[0].detail["tool"]


# ---------------------------------------------------------------------------
# EXTRACTION BRIDGE #1 — installer executables (magic-driven detection)
# ---------------------------------------------------------------------------


def _pe(body: bytes = b"") -> bytes:
    """A minimal PE-ish prefix ('MZ' stub) so the sample looks like a real executable."""
    return b"MZ\x90\x00" + b"\x00" * 60 + body


def test_installer_kind_detects_by_magic(tmp_path: Path) -> None:
    """Installers are identified by MAGIC/signature, NOT filename (a bare setup.exe / setup)."""
    from autopsy.static.tools.unpack import _installer_kind

    # NSIS — the DEADBEEF + "NullsoftInst" marker sits inside the PE (7z: offset=4).
    nsis = tmp_path / "setup.exe"
    nsis.write_bytes(_pe(b"\xef\xbe\xad\xdeNullsoftInst" + b"\x00" * 100))
    assert _installer_kind(nsis) == "nsis"

    # Inno Setup — the appended "Inno Setup Setup Data" data-marker.
    inno = tmp_path / "install"  # NO extension — pure magic
    inno.write_bytes(_pe(b"Inno Setup Setup Data (6.2.0)"))
    assert _installer_kind(inno) == "inno"

    # InstallShield (string) and its CAB (offset-0 magic), Wise, Mac VISE.
    ishield = tmp_path / "Setup.exe"
    ishield.write_bytes(_pe(b"...InstallShield Wizard..."))
    assert _installer_kind(ishield) == "installshield"
    cab = tmp_path / "data1.cab"
    cab.write_bytes(b"MSCF\x00\x00\x00\x00" + b"\x00" * 40)
    assert _installer_kind(cab) == "mscab"
    iscab = tmp_path / "data1.hdr"
    iscab.write_bytes(b"ISc(\x00\x00\x00\x00" + b"\x00" * 40)
    assert _installer_kind(iscab) == "installshield"
    wise = tmp_path / "wsetup.exe"
    wise.write_bytes(_pe(b"WiseMain\x00 blah"))
    assert _installer_kind(wise) == "wise"
    vise = tmp_path / "Installer"  # Mac VISE self-extractor, no extension
    vise.write_bytes(b"\x00" * 20 + b"Installer VISE 3.6" + b"\x00" * 20)
    assert _installer_kind(vise) == "vise"


def test_plain_executable_is_not_an_installer(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A normal game/art .exe has NO installer signature → unpack leaves it for the deep-readers."""
    from autopsy.static.tools.unpack import _installer_kind, unpack

    play = tmp_path / "PLAY.EXE"
    play.write_bytes(_pe(b"just a normal projector, no installer strings here"))
    assert _installer_kind(play) is None
    # unpack returns NOTHING and creates NO .unpacked dir (it is not a wrapper we expand).
    assert unpack(str(play), empty_kb) == []
    assert not (tmp_path / "PLAY.EXE.unpacked").exists()


def test_installer_without_tool_degrades_to_note(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """An NSIS installer with NO capable extractor CLI flags a note — never raises (never-crash)."""
    from autopsy.static.tools import unpack as unpack_mod

    nsis = tmp_path / "setup.exe"
    nsis.write_bytes(_pe(b"\xef\xbe\xad\xdeNullsoftInst" + b"\x00" * 100))
    orig = _shutil.which
    unpack_mod.shutil.which = lambda name: None  # no extractor present at all
    try:
        findings = unpack_mod.unpack(str(nsis), empty_kb)
    finally:
        unpack_mod.shutil.which = orig
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert findings[0].detail["container"] == "installer:nsis"
    assert "7z" in findings[0].detail["tool"]


# ---------------------------------------------------------------------------
# EXTRACTION BRIDGE #2 — disk images (magic-driven detection)
# ---------------------------------------------------------------------------


def _iso_bytes(payload: bytes = b"") -> bytes:
    """Bytes with the ISO-9660 primary-volume-descriptor id 'CD001' at 0x8001."""
    buf = bytearray(0x8000)
    buf += b"\x01CD001\x01\x00"  # descriptor type 1, id, version
    buf += payload
    return bytes(buf)


def test_disk_image_kind_detects_by_magic(tmp_path: Path) -> None:
    """ISO (CD001@0x8001), DMG (koly trailer), HFS+ (H+@1024) are identified by MAGIC, not ext."""
    from autopsy.static.tools.unpack import _disk_image_kind

    iso = tmp_path / "artwork.bin"  # deliberately wrong ext — magic must still win
    iso.write_bytes(_iso_bytes())
    assert _disk_image_kind(iso) == "iso"

    dmg = tmp_path / "artwork.dmg"
    dmg.write_bytes(b"\x00" * 4096 + b"koly" + b"\x00" * 508)  # koly trailer at the end
    assert _disk_image_kind(dmg) == "dmg"

    hfsplus = tmp_path / "vol.img"
    body = bytearray(2048)
    body[1024:1026] = b"H+"
    hfsplus.write_bytes(bytes(body))
    assert _disk_image_kind(hfsplus) == "hfsplus"

    # ext fallback: an unknown-fs .toast still routes to a 7z/unar sniff attempt.
    toast = tmp_path / "burn.toast"
    toast.write_bytes(b"\x00" * 5000)
    assert _disk_image_kind(toast) == "iso"

    # a plain data blob with a non-image ext is NOT a disk image.
    blob = tmp_path / "data.bin"
    blob.write_bytes(b"\x00" * 5000)
    assert _disk_image_kind(blob) is None


def test_disk_image_without_tool_degrades_to_note(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A bare .iso with NO capable extractor CLI yields a note, not an exception (never-crash)."""
    from autopsy.static.tools import unpack as unpack_mod

    iso = tmp_path / "artwork.iso"
    iso.write_bytes(_iso_bytes())
    orig = _shutil.which
    unpack_mod.shutil.which = lambda name: None
    try:
        findings = unpack_mod.unpack(str(iso), empty_kb)
    finally:
        unpack_mod.shutil.which = orig
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert findings[0].detail["container"] == "disk-image:iso"


def test_container_extractor_failure_degrades_to_note(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A present CLI that FAILS on a (corrupt) image degrades to a flagged note, never a crash."""
    from autopsy.static.tools import unpack as unpack_mod

    iso = tmp_path / "corrupt.iso"
    iso.write_bytes(_iso_bytes(b"truncated garbage"))
    orig_which = unpack_mod.shutil.which
    orig_run = unpack_mod.subprocess.run
    unpack_mod.shutil.which = lambda name: "/usr/bin/7z" if name == "7z" else None

    def _boom(*_a, **_k):
        raise _subprocess.CalledProcessError(2, "7z", stderr=b"corrupt")

    unpack_mod.subprocess.run = _boom
    try:
        findings = unpack_mod.unpack(str(iso), empty_kb)
    finally:
        unpack_mod.shutil.which = orig_which
        unpack_mod.subprocess.run = orig_run
    assert len(findings) == 1
    assert findings[0].kind == "re-deep-read"
    assert "extractor failed" in findings[0].summary


@pytest.mark.skipif(
    _shutil.which("genisoimage") is None or _shutil.which("7z") is None,
    reason="needs genisoimage (build the fixture) + 7z (extract it)",
)
def test_unpack_extracts_real_iso(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """END-TO-END: a real ISO-9660 image is expanded so its members become normal files."""
    payload = tmp_path / "payload"
    (payload / "sub").mkdir(parents=True)
    (payload / "ART.EXE").write_bytes(b"MZ fake projector")
    (payload / "sub" / "main.dir").write_bytes(b"XFIR movie")
    iso = tmp_path / "artwork.iso"
    _subprocess.run(
        ["genisoimage", "-quiet", "-r", "-J", "-V", "ARTCD", "-o", str(iso), str(payload)],
        check=True,
        capture_output=True,
    )

    findings = unpack(str(iso), empty_kb)
    tree = [f for f in findings if f.kind == "tree"]
    assert len(tree) == 1
    assert tree[0].detail["container"] == "disk-image:iso"
    assert tree[0].detail["members"] >= 2
    dest = Path(tree[0].detail["dest"])  # type: ignore[arg-type]
    names = {p.name.lower() for p in dest.rglob("*") if p.is_file()}
    assert "art.exe" in names and "main.dir" in names


@pytest.mark.skipif(
    _shutil.which("genisoimage") is None or _shutil.which("7z") is None,
    reason="needs genisoimage + 7z",
)
def test_recursively_unpack_reaches_iso_inside_zip(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A disk image buried in a .zip is expanded by the recursion so its payload becomes reachable."""
    import zipfile as _zip

    from autopsy.domain.pipeline import _recursively_unpack, _unpacked_members

    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "install_mrj-work.jar").write_bytes(b"PK\x03\x04 fake jar")
    iso = tmp_path / "disc.iso"
    _subprocess.run(
        ["genisoimage", "-quiet", "-r", "-o", str(iso), str(payload)],
        check=True,
        capture_output=True,
    )
    ws = tmp_path / "ws"
    top = ws / "bundle.zip.unpacked"
    top.mkdir(parents=True)
    with _zip.ZipFile(top / "inner.zip", "w") as z:
        z.write(iso, "disc.iso")

    n = _recursively_unpack(empty_kb, ws, analysis=STATIC_ANALYSIS)
    members = _unpacked_members(ws)
    assert n >= 2, f"expected inner.zip + disc.iso expanded, got {n}"
    assert any(m.endswith("install_mrj-work.jar") for m in members), members


def test_recursively_unpack_flags_budget_exhaustion(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """REGRESSION (bug 8): when the round budget is hit with real containers still unexpanded,
    the tree is INCOMPLETE — deeper nesting was never examined. That must be flagged in the phase
    trace, not returned silently as if the unpack reached fixpoint."""
    import zipfile as _zip

    from autopsy.domain.model import IntakeReport, SourceInfo
    from autopsy.domain.pipeline import _recursively_unpack

    ws = tmp_path
    top = ws / "bundle.zip.unpacked"
    top.mkdir()
    deep = ws / "deep.zip"
    with _zip.ZipFile(deep, "w") as z:
        z.writestr("buried.txt", "payload beyond the round budget")
    with _zip.ZipFile(top / "inner.zip", "w") as z:
        z.write(deep, "deep.zip")
    deep.unlink()

    # One round only: inner.zip expands and exposes deep.zip, which the budget can no longer reach.
    n = _recursively_unpack(empty_kb, ws, max_rounds=1, analysis=STATIC_ANALYSIS)
    assert n >= 1
    assert any("EXHAUSTED" in t and "INCOMPLETE" in t for t in empty_kb.phase_trace), (
        empty_kb.phase_trace
    )

    # With enough rounds the same tree reaches fixpoint — NO budget flag on a fresh KB.
    kb2 = IntakeReport(job_id="job-test-2", source=SourceInfo(key="local", filename="artwork.zip"))
    _recursively_unpack(kb2, ws, max_rounds=4, analysis=STATIC_ANALYSIS)
    assert not any("EXHAUSTED" in t for t in kb2.phase_trace), kb2.phase_trace


def test_recursively_unpack_reaches_doubly_nested(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A .zip inside a .zip inside the bundle is expanded to fixpoint, so buried content (a Chrome
    extension manifest, a Director projector) becomes a reachable member (run-graph-spec Stage 1)."""
    import zipfile as _zip

    from autopsy.domain.pipeline import _recursively_unpack, _unpacked_members

    ws = tmp_path
    top = ws / "bundle.zip.unpacked"
    top.mkdir()
    deep = ws / "deep.zip"
    with _zip.ZipFile(deep, "w") as z:
        z.writestr("Chrome/manifest.json", '{"manifest_version": 2, "name": "x"}')
    with _zip.ZipFile(top / "inner.zip", "w") as z:
        z.write(deep, "deep.zip")
    deep.unlink()

    n = _recursively_unpack(empty_kb, ws, analysis=STATIC_ANALYSIS)
    members = _unpacked_members(ws)
    assert n >= 2, f"expected inner.zip + deep.zip unpacked, got {n}"
    assert any(m.endswith("manifest.json") for m in members), members


# ---------------------------------------------------------------------------
# Decompression-bomb backstop (bug 2): every extraction path refuses a bomb with
# a flagged note (never a crash) and leaves NO partial .unpacked tree behind.
# ---------------------------------------------------------------------------


def _bomb_note(out: list) -> object | None:
    return next((f for f in out if f.detail.get("bomb_guard")), None)


def test_zip_total_size_bomb_is_refused(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A zip whose declared uncompressed size blows the total cap is refused BEFORE extractall."""
    import zipfile as _zip

    import autopsy.static.tools.unpack as U

    monkeypatch.setattr(U, "_MAX_UNPACK_TOTAL_BYTES", 100)
    z = tmp_path / "big.zip"
    with _zip.ZipFile(z, "w") as zf:
        zf.writestr("payload.bin", b"x" * 500)  # declared file_size 500 > 100

    out = unpack(str(z), empty_kb)
    note = _bomb_note(out)
    assert note is not None and note.detail["status"] == "flagged"
    assert not (z.parent / f"{z.name}.unpacked").exists(), "partial tree must be discarded"


def test_zip_entry_count_bomb_is_refused(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An inode/entry bomb (too many members) is refused."""
    import zipfile as _zip

    import autopsy.static.tools.unpack as U

    monkeypatch.setattr(U, "_MAX_UNPACK_ENTRIES", 3)
    z = tmp_path / "many.zip"
    with _zip.ZipFile(z, "w") as zf:
        for i in range(10):
            zf.writestr(f"f{i}.txt", b"a")

    out = unpack(str(z), empty_kb)
    assert _bomb_note(out) is not None
    assert not (z.parent / f"{z.name}.unpacked").exists()


def test_zip_ratio_bomb_is_refused(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tiny compressed size expanding to a huge output (extreme ratio) is refused."""
    import zipfile as _zip

    import autopsy.static.tools.unpack as U

    monkeypatch.setattr(U, "_UNPACK_RATIO_FLOOR_BYTES", 10)
    monkeypatch.setattr(U, "_MAX_UNPACK_RATIO", 2)
    z = tmp_path / "ratio.zip"
    with _zip.ZipFile(z, "w", _zip.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * 4096)  # compresses tiny → high ratio

    out = unpack(str(z), empty_kb)
    assert _bomb_note(out) is not None
    assert not (z.parent / f"{z.name}.unpacked").exists()


def test_single_member_gz_bomb_is_bounded(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single-member .gz has no trustworthy declared size, so the copy is bounded and aborts."""
    import gzip as _gz

    import autopsy.static.tools.unpack as U

    monkeypatch.setattr(U, "_MAX_UNPACK_TOTAL_BYTES", 500)
    monkeypatch.setattr(U, "_UNPACK_RATIO_FLOOR_BYTES", 100)
    monkeypatch.setattr(U, "_MAX_UNPACK_RATIO", 2)
    g = tmp_path / "blob.gz"
    # Non-zero compressible payload (all-zero bytes would look like an empty tar to is_tarfile).
    g.write_bytes(_gz.compress(b"A" * 8192))  # decompresses well past the bounded ceiling

    out = unpack(str(g), empty_kb)
    assert _bomb_note(out) is not None
    assert not (g.parent / f"{g.name}.unpacked").exists()


def test_normal_zip_still_extracts_under_caps(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A benign archive is unaffected by the guard — it extracts and reports its tree as before."""
    import zipfile as _zip

    z = tmp_path / "ok.zip"
    with _zip.ZipFile(z, "w") as zf:
        zf.writestr("PLAY.exe", b"MZ\x90\x00 fake")
        zf.writestr("readme.txt", b"hello")

    out = unpack(str(z), empty_kb)
    assert _bomb_note(out) is None
    tree = next(f for f in out if f.kind == "tree")
    assert tree.detail["members"] == 2
    assert (z.parent / f"{z.name}.unpacked").is_dir()


def test_verify_tree_rejects_oversize_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The external-extractor backstop: an already-extracted tree over the caps is refused so a
    7z/unar bomb's expanded output never reaches the pipeline."""
    import pytest as _pytest

    import autopsy.static.tools.unpack as U

    root = tmp_path / "staged"
    root.mkdir()
    (root / "a.bin").write_bytes(b"x" * 4096)
    monkeypatch.setattr(U, "_MAX_UNPACK_TOTAL_BYTES", 100)
    with _pytest.raises(U._DecompressionBomb):
        U._verify_tree(root)
    # under the cap it passes
    monkeypatch.setattr(U, "_MAX_UNPACK_TOTAL_BYTES", 1_000_000)
    U._verify_tree(root)


# ---------------------------------------------------------------------------
# The JOB-wide unpack allowance: the bomb caps above are PER ARCHIVE and re-arm on
# every call, so a bundle holding many nested archives could expand to breadth x
# rounds times them with nothing bounding the job. ``kb.budgets`` carries ONE
# cumulative allowance every extraction draws down; spent = stop + flag.
# ---------------------------------------------------------------------------


def _budget_note(out: list) -> object | None:
    return next((f for f in out if f.detail.get("unpack_budget_exhausted")), None)


def test_job_unpack_budget_is_shared_across_archives(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A second archive that fits the per-archive caps but not the REMAINING job allowance is left
    unexpanded and flagged — the allowance is one per job, not one per unpack() call."""
    import zipfile as _zip

    first, second = tmp_path / "one.zip", tmp_path / "two.zip"
    for z in (first, second):
        with _zip.ZipFile(z, "w") as zf:
            zf.writestr("payload.bin", b"x" * 600)
    empty_kb.budgets.unpack_bytes = 1000  # room for ONE 600-byte payload, not two

    out = unpack(str(first), empty_kb)
    assert any(f.kind == "tree" for f in out), out
    assert empty_kb.budgets.unpack_bytes_used == 600
    assert empty_kb.budgets.unpack_exhausted is False

    out = unpack(str(second), empty_kb)
    note = _budget_note(out)
    assert note is not None and note.detail["status"] == "flagged"
    assert not any(f.kind == "tree" for f in out), "an unexpanded archive must not report a tree"
    assert empty_kb.budgets.unpack_exhausted is True
    assert not (second.parent / f"{second.name}.unpacked").exists(), "partial tree discarded"


def test_normal_job_stays_under_the_shared_budget(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Normal work is unaffected: two small archives extract under the default allowance, and the
    pipeline's RE-ENTRANT second pass over the same archive is not charged twice."""
    import zipfile as _zip

    first, second = tmp_path / "one.zip", tmp_path / "two.zip"
    for z in (first, second):
        with _zip.ZipFile(z, "w") as zf:
            zf.writestr("payload.bin", b"x" * 600)

    for z in (first, second):
        out = unpack(str(z), empty_kb)
        assert _budget_note(out) is None and _bomb_note(out) is None, out
        assert (z.parent / f"{z.name}.unpacked").is_dir()
    assert empty_kb.budgets.unpack_exhausted is False
    assert empty_kb.budgets.unpack_bytes_used == 1200
    assert empty_kb.budgets.unpack_entries_used == 2

    unpack(str(first), empty_kb)  # re-entrant pass: same tree, no new bytes
    assert empty_kb.budgets.unpack_bytes_used == 1200


def test_recursively_unpack_stops_when_job_budget_is_spent(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """The recursion STOPS on an exhausted allowance and says so in the phase trace — it does not
    keep unpacking, and it does not return as if the tree had reached fixpoint."""
    import zipfile as _zip

    from autopsy.domain.pipeline import _recursively_unpack

    top = tmp_path / "bundle.zip.unpacked"
    top.mkdir()
    for name in ("a.zip", "b.zip"):
        with _zip.ZipFile(top / name, "w") as zf:
            zf.writestr("payload.bin", b"x" * 600)
    empty_kb.budgets.unpack_bytes = 1000  # room for ONE of the two

    n = _recursively_unpack(empty_kb, tmp_path, analysis=STATIC_ANALYSIS)
    assert n == 1, f"only the first nested archive fits the allowance, got {n}"
    assert empty_kb.budgets.unpack_exhausted is True
    assert any(
        "job unpack budget EXHAUSTED" in t and "INCOMPLETE" in t for t in empty_kb.phase_trace
    ), empty_kb.phase_trace


def test_mac_route_verifies_before_promoting(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``unar`` is an external CLI that cannot be bounded mid-run: like every other container
    extractor it must stage + _verify_tree + only THEN promote. It used to write straight into the
    .unpacked dir with no verification, so a Mac-archive bomb reached the pipeline unchecked."""
    import autopsy.static.tools.unpack as U

    sit = tmp_path / "work.sit"
    sit.write_bytes(b"SIT!" + b"\x00" * 128)

    def _fake_unar(archive: Path, dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "huge.bin").write_bytes(b"x" * 4096)

    monkeypatch.setattr(U, "_unar_extract", _fake_unar)
    monkeypatch.setattr(U, "_MAX_UNPACK_TOTAL_BYTES", 100)

    out = unpack(str(sit), empty_kb)
    assert _bomb_note(out) is not None, out
    assert not any(f.kind == "tree" for f in out), "a refused extraction must not report a tree"
    assert not (sit.parent / f"{sit.name}.unpacked").exists(), "the bomb tree is never promoted"


# ---------------------------------------------------------------------------
# .cdr (macOS "CD/DVD master") and raw-sector CD dumps (.bin of a .bin+.cue pair)
# ---------------------------------------------------------------------------


def _raw_cd(cooked: bytes, mode: int = 1) -> bytes:
    """``cooked`` (2048-byte sectors) as a raw 2352-byte-sector dump: sync, header, data, EDC/ECC."""
    sync = b"\x00" + b"\xff" * 10 + b"\x00"
    out = bytearray()
    for i in range(0, len(cooked), 2048):
        data = cooked[i : i + 2048].ljust(2048, b"\x00")
        head = sync + b"\x00\x02\x00" + bytes([mode])
        sub = b"\x00" * 8 if mode == 2 else b""
        out += (head + sub + data).ljust(2352, b"\x00")
    return bytes(out)


def test_cdr_and_raw_cd_bin_are_recognised_by_magic(tmp_path: Path) -> None:
    from autopsy.domain.phases.static import _NESTED_ARCHIVE_EXTS
    from autopsy.static.tools.unpack import _cook_raw_cd, _disk_image_kind

    assert ".cdr" in _NESTED_ARCHIVE_EXTS and ".bin" in _NESTED_ARCHIVE_EXTS
    spec = REGISTRY.get("unpack")
    assert spec is not None and {".cdr", ".bin"} <= set(spec.handles_ext)
    cdr = tmp_path / "master.cdr"
    cdr.write_bytes(_iso_bytes(b"\x00" * 4096))
    assert _disk_image_kind(cdr) == "iso"
    unknown_cdr = tmp_path / "unknown.cdr"
    unknown_cdr.write_bytes(b"\x00" * 5000)
    assert _disk_image_kind(unknown_cdr) == "iso"  # image ext: 7z/unar get to sniff it

    iso = _iso_bytes(b"\x00" * (2048 * 20 - len(_iso_bytes()) % 2048))
    for mode in (1, 2):
        raw = tmp_path / f"track{mode}.bin"
        raw.write_bytes(_raw_cd(iso, mode))
        assert _disk_image_kind(raw) == "rawcd"
        cooked = tmp_path / f"track{mode}.iso"
        _cook_raw_cd(raw, cooked)
        assert cooked.read_bytes()[: len(iso)] == iso
        assert _disk_image_kind(cooked) == "iso"
    # payload bytes that also pass the weak MacBinary test still route as the CD they are
    from autopsy.static.tools.unpack import _classify

    sector0 = bytearray(2048)
    sector0[58], sector0[106] = 0, 0x90  # raw offsets 74 / 122
    mac_like = tmp_path / "maclike.bin"
    mac_like.write_bytes(_raw_cd(bytes(sector0) + iso[2048:]))
    assert _classify(mac_like) == "disk-image:rawcd"
    data = tmp_path / "firmware.bin"  # a .bin that is no disc passes through untouched
    data.write_bytes(b"\x7fELF" + b"\x00" * 5000)
    assert _disk_image_kind(data) is None


@pytest.mark.skipif(
    _shutil.which("genisoimage") is None or _shutil.which("7z") is None,
    reason="needs genisoimage + 7z",
)
def test_recursively_unpack_reaches_cdr_and_raw_bin_inside_zip(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A .cdr at the top of the upload, and a raw-sector .bin nested one level deeper, are both
    expanded by the recursion so their payload becomes reachable."""
    import zipfile as _zip

    from autopsy.domain.pipeline import _recursively_unpack, _unpacked_members

    def _iso(name: str, member: str) -> Path:
        payload = tmp_path / f"payload-{name}"
        payload.mkdir()
        (payload / member).write_bytes(b"MZ fake projector")
        out = tmp_path / f"{name}.iso"
        _subprocess.run(
            ["genisoimage", "-quiet", "-r", "-o", str(out), str(payload)],
            check=True,
            capture_output=True,
        )
        return out

    cdr_iso, bin_iso = _iso("cdr", "CDRWORK.EXE"), _iso("bin", "BINWORK.EXE")
    ws = tmp_path / "ws"
    top = ws / "bundle.zip.unpacked"
    top.mkdir(parents=True)
    (top / "master.cdr").write_bytes(cdr_iso.read_bytes())
    with _zip.ZipFile(top / "inner.zip", "w") as z:
        z.writestr("disc/track01.bin", _raw_cd(bin_iso.read_bytes()))
        z.writestr("disc/track01.cue", 'FILE "track01.bin" BINARY\n  TRACK 01 MODE1/2352\n')

    _recursively_unpack(empty_kb, ws, analysis=STATIC_ANALYSIS)
    members = [m.lower() for m in _unpacked_members(ws)]
    assert any(m.endswith("cdrwork.exe") for m in members), members
    assert any(m.endswith("binwork.exe") for m in members), members
