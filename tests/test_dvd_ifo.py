"""Tests for the ``dvd_ifo`` static tool + the ``dvd_video`` runtime module.

Covers: self-registration, VMG/VTS identity + behavior verdicts (aleatoric / self-loop /
first-play decode) on synthetic IFO bytes, the VOB NAV-pack button scan, the degraded path,
catalog detection (magic + extension), and the deterministic ``VIDEO_TS.IFO`` entry point.
All fixtures are synthetic bytes built with ``struct`` — no fixture files on disk.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.domain.model import Authority, IntakeReport, SourceInfo
from autopsy.runtime.catalog import load_catalog
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.dvd_ifo import dvd_ifo
from autopsy.static.tools.entry_point import entry_point

_SECTOR = 2048


@pytest.fixture
def kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.iso"))


# ---------------------------------------------------------------------------
# Synthetic IFO builders
# ---------------------------------------------------------------------------


def _pgc(
    *,
    programs: int = 1,
    cells: int = 1,
    still: int = 0,
    pre: list[bytes] | None = None,
    post: list[bytes] | None = None,
) -> bytes:
    """One PGC blob: fixed header + a command table appended at offset 0xEC."""
    pre, post = pre or [], post or []
    b = bytearray(0xEC)
    b[2], b[3] = programs, cells
    b[7] = 0xC0  # playback-time frame-rate bits (30fps) — always set on authored discs
    b[0xA2] = still
    if pre or post:
        struct.pack_into(">H", b, 0xE4, 0xEC)  # command table right after the header
        tbl = bytearray(8)
        struct.pack_into(">HHH", tbl, 0, len(pre), len(post), 0)
        for c in pre + post:
            tbl += c
        b += tbl
    return bytes(b)


def _pgcit(pgcs: list[bytes]) -> bytes:
    """A PGCIT: count header + 8-byte search pointers + the PGC blobs."""
    head = bytearray(8 + 8 * len(pgcs))
    struct.pack_into(">H", head, 0, len(pgcs))
    off = len(head)
    for i, p in enumerate(pgcs):
        struct.pack_into(">I", head, 8 + i * 8 + 4, off)
        off += len(p)
    return bytes(head) + b"".join(pgcs)


CMD_RND2 = bytes.fromhex("7800000000020000")  # SetGPRM g0 = random(1..2)
CMD_IF_LINK6 = bytes.fromhex("20a4000000010006")  # if (g0 == 1) LinkPGCN pgc=6
CMD_LINK_SELF = bytes.fromhex("2004000000000001")  # LinkPGCN pgc=1 (self, from pgc#1)
CMD_SET_G1 = bytes.fromhex("7100000100010000")  # SetGPRM g1 = 1
CMD_JUMP_TT1 = bytes.fromhex("3002000000010000")  # JumpTT tt=1


def _vmg_bytes(*, fp_cmds: list[bytes] | None = None) -> bytes:
    """A minimal VMG: magic, 1 title set, TT_SRPT at sector 1, FP_PGC at 0x400."""
    b = bytearray(2 * _SECTOR)
    b[0:12] = b"DVDVIDEO-VMG"
    struct.pack_into(">H", b, 0x3E, 1)  # nr of title sets
    struct.pack_into(">I", b, 0xC4, 1)  # TT_SRPT sector
    fp = _pgc(programs=0, cells=0, pre=fp_cmds or [])
    b[0x400 : 0x400 + len(fp)] = fp
    tt = bytearray(8 + 12)
    struct.pack_into(">H", tt, 0, 1)  # one title
    tt[8 + 1] = 1  # angles
    struct.pack_into(">H", tt, 8 + 2, 21)  # chapters
    tt[8 + 6], tt[8 + 7] = 1, 1  # vts, vts_ttn
    b[_SECTOR : _SECTOR + len(tt)] = tt
    return bytes(b)


def _vts_bytes(pgcs: list[bytes]) -> bytes:
    """A minimal VTS: magic, PAL 4:3 attrs, a VTS_PGCIT at sector 1."""
    pgcit = _pgcit(pgcs)
    b = bytearray(_SECTOR + len(pgcit))
    b[0:12] = b"DVDVIDEO-VTS"
    struct.pack_into(">H", b, 0x200, 0x5300)  # PAL, 4:3
    struct.pack_into(">I", b, 0xCC, 1)  # VTS_PGCIT sector
    b[_SECTOR : _SECTOR + len(pgcit)] = pgcit
    return bytes(b)


def _nav_pack(hli_ss: int) -> bytes:
    """One PCI PES packet (0x000001BF, length 0x03D4) with hli_ss at PCI offset 0x32."""
    pci = bytearray(0x03D4)
    struct.pack_into(">H", pci, 0x32, hli_ss)
    return b"\x00\x00\x01\xbf" + struct.pack(">H", 0x03D4) + bytes(pci)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_dvd_ifo_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401 — triggers the auto-import

    names = {s.name for s in REGISTRY.all()}
    assert "dvd_ifo" in names
    spec = REGISTRY.get("dvd_ifo")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".ifo" in spec.handles_ext and ".vob" in spec.handles_ext


# ---------------------------------------------------------------------------
# IFO parse + behavior verdicts
# ---------------------------------------------------------------------------


def test_vmg_identity_and_first_play(tmp_path: Path, kb: IntakeReport) -> None:
    p = tmp_path / "VIDEO_TS.IFO"
    p.write_bytes(_vmg_bytes(fp_cmds=[CMD_SET_G1, CMD_JUMP_TT1]))
    findings = dvd_ifo(str(p), kb)
    kinds = {f.kind for f in findings}
    assert "content-type" in kinds and "runtime" in kinds
    ident = next(f for f in findings if f.kind == "content-type")
    assert ident.detail["format"] == "dvd-video-vmg"
    assert ident.detail["titles"][0]["chapters"] == 21
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["module_id"] == "dvd_video"
    fp = next(f for f in findings if f.kind == "note")
    assert "SetGPRM g1=1" in fp.summary and "JumpTT tt=1" in fp.summary


def test_vts_aleatoric_and_self_loop(tmp_path: Path, kb: IntakeReport) -> None:
    p = tmp_path / "VTS_01_0.IFO"
    pgc1 = _pgc(post=[CMD_LINK_SELF])  # pgc#1 re-links itself
    pgc2 = _pgc(pre=[CMD_RND2, CMD_IF_LINK6])  # randomizer + conditional branch
    p.write_bytes(_vts_bytes([pgc1, pgc2]))
    findings = dvd_ifo(str(p), kb)
    risks = [f for f in findings if f.kind == "fidelity_risk"]
    behaviors = {f.detail["behavior"] for f in risks}
    assert "aleatoric-navigation" in behaviors, "rnd + conditional must flag aleatoric"
    assert "self-loop" in behaviors, "post LinkPGCN to itself must flag the loop"
    aleatoric = next(f for f in risks if f.detail["behavior"] == "aleatoric-navigation")
    assert any("random(1..2)" in op for op in aleatoric.detail["random_ops"])
    ident = next(f for f in findings if f.kind == "content-type")
    assert ident.detail["format"] == "dvd-video-vts"
    assert "PAL" in ident.detail["video_attr"]


def test_vts_without_vm_program_is_not_aleatoric(tmp_path: Path, kb: IntakeReport) -> None:
    p = tmp_path / "VTS_01_0.IFO"
    p.write_bytes(_vts_bytes([_pgc(), _pgc()]))  # plain linear PGCs, no commands
    findings = dvd_ifo(str(p), kb)
    assert not [f for f in findings if f.kind == "fidelity_risk"]


def test_degrades_on_garbage_never_raises(tmp_path: Path, kb: IntakeReport) -> None:
    p = tmp_path / "junk.ifo"
    p.write_bytes(b"\x00\x01garbage" * 40)
    findings = dvd_ifo(str(p), kb)
    assert len(findings) == 1
    assert findings[0].kind == "note"
    assert findings[0].confidence.value == "low"


def test_via_registry(tmp_path: Path, kb: IntakeReport) -> None:
    p = tmp_path / "VIDEO_TS.IFO"
    p.write_bytes(_vmg_bytes())
    findings = REGISTRY.get("dvd_ifo")(str(p), kb)
    assert any(f.kind == "runtime" for f in findings)


# ---------------------------------------------------------------------------
# VOB NAV scan
# ---------------------------------------------------------------------------


def test_vob_button_scan(tmp_path: Path, kb: IntakeReport) -> None:
    with_buttons = tmp_path / "VTS_01_0.VOB"
    with_buttons.write_bytes(_nav_pack(0) + _nav_pack(1))
    findings = dvd_ifo(str(with_buttons), kb)
    assert findings[0].kind == "fidelity_risk"
    assert findings[0].detail["packs_with_buttons"] == 1

    no_buttons = tmp_path / "VTS_01_1.VOB"
    no_buttons.write_bytes(_nav_pack(0) * 3)
    findings = dvd_ifo(str(no_buttons), kb)
    assert findings[0].kind == "note"
    assert findings[0].detail["behavior"] == "no-buttons"

    not_dvd = tmp_path / "plain.vob"
    not_dvd.write_bytes(b"\x00\x00\x01\xba" + b"\x00" * 64)  # MPEG-PS pack, no NAV
    assert dvd_ifo(str(not_dvd), kb) == []


# ---------------------------------------------------------------------------
# Catalog detection + entry point
# ---------------------------------------------------------------------------


def test_catalog_detects_ifo_magic_and_vob_ext(tmp_path: Path, kb: IntakeReport) -> None:
    modules, _ = load_catalog()
    mod = next(m for m in modules if m.id == "dvd_video")
    ifo = tmp_path / "VIDEO_TS.IFO"
    ifo.write_bytes(_vmg_bytes())
    m = mod.matches(str(ifo), ifo.read_bytes()[: 64 * 1024], kb)
    assert m is not None and m.layer_fired == "magic"

    vob = tmp_path / "VTS_01_1.VOB"
    vob.write_bytes(b"\x00\x00\x01\xba" + b"\x00" * 32)
    m = mod.matches(str(vob), vob.read_bytes(), kb)
    assert m is not None and m.layer_fired == "extension"

    mpg = tmp_path / "clip.mpg"  # plain MPEG-PS must NOT fire the module
    mpg.write_bytes(b"\x00\x00\x01\xba" + b"\x00" * 32)
    assert mod.matches(str(mpg), mpg.read_bytes(), kb) is None


def test_entry_point_resolves_video_ts(tmp_path: Path, kb: IntakeReport) -> None:
    root = tmp_path / "unpacked"
    (root / "VIDEO_TS").mkdir(parents=True)
    (root / "VIDEO_TS" / "VIDEO_TS.IFO").write_bytes(_vmg_bytes())
    findings = entry_point(str(root), kb)
    assert findings, "a VIDEO_TS tree must resolve deterministically"
    ep = findings[0].detail["entry_point"]
    assert ep["kind"] == "dvd-video"
    assert ep["path"].endswith("VIDEO_TS.IFO")
    assert ep["authority"] == Authority.DETERMINISTIC.value


# ---------------------------------------------------------------------------
# The navigation program as source. The catalog states it plainly: on an interactive disc the IFO
# program IS the artwork. The decoder already turned every command into a mnemonic, but only the
# random ops and the first-play chain escaped into findings — the branching that makes the piece
# behave stayed inside the parser, unreadable and unquotable.
# ---------------------------------------------------------------------------


def test_ifo_writes_the_navigation_program_as_source(tmp_path: Path, kb: IntakeReport) -> None:
    work = tmp_path / "disc.iso.unpacked" / "VIDEO_TS"
    work.mkdir(parents=True)
    f = work / "VTS_01_0.IFO"
    f.write_bytes(_vts_bytes([_pgc(pre=[CMD_RND2, CMD_IF_LINK6], post=[CMD_LINK_SELF]), _pgc()]))

    out = dvd_ifo(str(f), kb)
    dec = next(x for x in out if x.kind == "decompile")
    text = Path(dec.detail["path"]).read_text()

    assert "random(1..2)" in text, text
    assert "; R" in text and "; C" in text, "random / conditional must be marked in the listing"
    assert "[pgc#1]" in text and "[pgc#2]" in text
    assert dec.detail["runtime"] == "dvd" and dec.detail["tool"] == "dvd_ifo-vm-listing"
    # the typed channel the causal pass consumes; a finding alone would be invisible to it
    assert [r.tool for r in kb.decompile_results] == ["dvd_ifo-vm-listing"]


def test_listing_extension_is_scanned_by_the_causal_pass() -> None:
    """Writing the listing is useless if the suffix filter drops it again."""
    from autopsy.domain.phases.causal import _CAUSAL_EXTS

    assert ".txt" in _CAUSAL_EXTS


def test_ifo_without_commands_writes_nothing(tmp_path: Path, kb: IntakeReport) -> None:
    """A disc with no VM program has no program to recover — no empty file, no phantom finding."""
    work = tmp_path / "disc.iso.unpacked" / "VIDEO_TS"
    work.mkdir(parents=True)
    f = work / "VTS_01_0.IFO"
    f.write_bytes(_vts_bytes([_pgc()]))

    out = dvd_ifo(str(f), kb)
    assert not [x for x in out if x.kind == "decompile"]
    assert kb.decompile_results == []
