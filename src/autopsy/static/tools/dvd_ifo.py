"""Static tool: ``dvd_ifo`` — DVD-Video IFO navigation parse + behavior verdict (DESIGN §4).

A DVD-Video disc is not "a video": the IFO files carry a PROGRAM for the DVD virtual
machine — program chains (PGCs) with pre/post commands over 16 general registers (GPRMs),
including conditional jumps and RANDOM register sets. Interactive/aleatoric art discs live
entirely in that program: a linear rip of the VOBs executes ONE traversal and discards the
work's behavior. This tool is a bounded, pure-python IFO walker (``struct`` only, never an
execution) that answers the conservation questions bytes alone can settle:

  * IDENTITY  — VMG (Video Manager) vs VTS (Title Set); title/chapter/PGC inventory,
    menu language units, PAL/NTSC + aspect.
  * BEHAVIOR  — decode every PGC pre/post/cell command far enough to derive:
      - ALEATORIC: Set-rnd ops (GPRM = random(1..N)) + conditional branches ⇒ playback
        order is randomized BY DESIGN (identity-defining; verdict feeds fidelity_risk);
      - SELF-LOOP: a PGC whose post command re-links itself ⇒ intended infinite loop;
      - INFINITE STILL: still_time 0xFF ⇒ a hold-forever frame (menu/installation idiom).
  * BUTTONS   — on a ``.vob``, a bounded NAV-pack scan counts PCI highlight structures:
    zero buttons + VM randomness means the "interface" is the remote's chapter keys.

Never raises into the pipeline: a truncated/garbage IFO degrades to a single ``note``
Finding (mirrors ``quicktime``'s guarded style; parse-never-execute discipline). Every read
is bounded — IFOs are capped at 4 MiB (real ones are far smaller), table walks are capped,
and the VOB scan reads a capped window and reports its coverage honestly.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_log = logging.getLogger(__name__)

_SRC = "dvd_ifo (python IFO walker)"

#: Hard cap on the IFO read — the spec keeps IFOs tiny; anything past this is not navigation.
_MAX_IFO_BYTES = 4 * 1024 * 1024
#: Table-walk caps (a corrupt count field can't blow up the walk).
_MAX_PGCS = 512
_MAX_CMDS_PER_PGC = 512
_MAX_TITLES = 128
_MAX_LANG_UNITS = 64
#: VOB NAV scan window — menu VOBs are small; title VOBs get a bounded prefix + honest coverage.
_MAX_VOB_SCAN = 48 * 1024 * 1024

_SECTOR = 2048
_PCI_LEN = 0x03D4  # PES payload length that identifies a NAV PCI packet

_VMG_MAGIC = b"DVDVIDEO-VMG"
_VTS_MAGIC = b"DVDVIDEO-VTS"


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from(">H", b, o)[0] if o + 2 <= len(b) else 0


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from(">I", b, o)[0] if o + 4 <= len(b) else 0


def _bcd_time(b: bytes, o: int) -> str:
    if o + 4 > len(b):
        return "?"
    return f"{b[o]:02x}:{b[o + 1]:02x}:{b[o + 2]:02x}"


# ---------------------------------------------------------------------------
# VM command decode (the 8-byte navigation commands)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Cmd:
    raw: str
    op: str
    target_pgc: int | None = None  # LinkPGCN target (for the self-loop check)
    is_random: bool = False
    is_conditional: bool = False


_JUMP_NAMES = {1: "Exit", 2: "JumpTT", 3: "JumpVTS_TT", 5: "JumpVTS_PTT", 6: "JumpSS", 8: "CallSS"}
_LINK_NAMES = {1: "Link(subop)", 4: "LinkPGCN", 5: "LinkPTTN", 6: "LinkPGN", 7: "LinkCN"}


def _decode_cmd(c: bytes) -> _Cmd:
    """Decode one 8-byte VM command far enough for the behavior verdicts.

    Encoding facts used (libdvdnav ``decoder.c``): byte0 bits 7-5 = command type; for the
    link/jump family (type 1) byte0 bit4 splits jump-vs-link, byte1's low nibble is the
    sub-command and bits 6-4 the comparison operator (non-zero ⇒ CONDITIONAL; link-group
    conditions may compare reg-vs-immediate, jump-group conditions are reg-vs-reg ONLY —
    hence the authoring idiom of preloading GPRMs with constants); for the Set family
    (type 3) opcode nibble (bits 59-56) 1 = mov, 8 = rnd — ``GPRM(byte3 low nibble) =
    random(1..N)``, N in bytes 4-5, uniform inclusive. Anything else decodes to its type —
    the verdicts only need random/conditional/link-target precision.
    """
    hx = c.hex()
    b0, b1 = c[0], c[1]
    typ = b0 >> 5
    conditional = ((b1 >> 4) & 0x7) != 0

    if typ == 3:  # GPRM Set ops — target register is bits 35-32 (byte 3 low nibble)
        setop = b0 & 0x0F
        if setop == 0x1 and b0 & 0x10:  # 0x71: Set g = immediate
            return _Cmd(hx, f"SetGPRM g{c[3] & 0x0F}={_u16(c, 4)}")
        if setop == 0x8 and b0 & 0x10:  # 0x78: Set g = rnd(1..N), uniform inclusive
            return _Cmd(hx, f"SetGPRM g{c[3] & 0x0F}=random(1..{_u16(c, 4)})", is_random=True)
        return _Cmd(hx, f"SetGPRM-family {b0:#04x}")

    if typ == 1:  # link/jump
        sub = b1 & 0x0F
        prefix = "if(cmp) " if conditional else ""
        if b0 & 0x10:  # jump family (0x30..)
            name = _JUMP_NAMES.get(sub, f"Jump?{sub:#x}")
            note = ""
            if name in ("JumpTT", "JumpVTS_TT"):
                note = f" tt={c[5] & 0x7F}"
            elif name == "JumpVTS_PTT":
                # PTTN lives in bits 41-32 (bytes 2-3); bytes 6-7 hold the compare registers.
                note = f" tt={c[5] & 0x7F} ptt={_u16(c, 2) & 0x3FF}"
            return _Cmd(hx, f"{prefix}{name}{note}", is_conditional=conditional)
        name = _LINK_NAMES.get(sub, f"Link?{sub:#x}")
        tgt = _u16(c, 6) if name == "LinkPGCN" else None
        return _Cmd(
            hx,
            f"{prefix}{name}" + (f" pgc={tgt}" if tgt is not None else ""),
            target_pgc=tgt,
            is_conditional=conditional,
        )

    if typ == 0 and not any(c):
        return _Cmd(hx, "NOP")
    return _Cmd(hx, f"(type={typ})")


# ---------------------------------------------------------------------------
# PGC + tables
# ---------------------------------------------------------------------------


@dataclass
class _Pgc:
    label: str
    programs: int = 0
    cells: int = 0
    playback: str = "?"
    still_time: int = 0
    pre: list[_Cmd] = field(default_factory=list)
    post: list[_Cmd] = field(default_factory=list)
    cell_cmds: list[_Cmd] = field(default_factory=list)

    @property
    def commands(self) -> list[_Cmd]:
        return self.pre + self.post + self.cell_cmds


@dataclass
class _IfoReport:
    kind: str = "unknown"  # "vmg" | "vts"
    provider: str = ""
    nr_title_sets: int = 0
    titles: list[dict[str, int]] = field(default_factory=list)
    chapters: int = 0
    video_attr: str = ""
    menu_languages: list[str] = field(default_factory=list)
    title_pgcs: list[_Pgc] = field(default_factory=list)
    menu_pgcs: list[_Pgc] = field(default_factory=list)
    first_play: _Pgc | None = None
    errors: list[str] = field(default_factory=list)

    def _all_pgcs(self) -> list[_Pgc]:
        out = list(self.title_pgcs) + list(self.menu_pgcs)
        if self.first_play:
            out.append(self.first_play)
        return out

    @property
    def random_ops(self) -> list[tuple[str, _Cmd]]:
        return [(p.label, c) for p in self._all_pgcs() for c in p.commands if c.is_random]

    @property
    def conditional_ops(self) -> list[tuple[str, _Cmd]]:
        return [(p.label, c) for p in self._all_pgcs() for c in p.commands if c.is_conditional]

    @property
    def is_aleatoric(self) -> bool:
        """Random register set + conditional branching ⇒ randomized navigation by design."""
        return bool(self.random_ops) and bool(self.conditional_ops)

    @property
    def self_loops(self) -> list[str]:
        return [
            p.label
            for i, p in enumerate(self.title_pgcs, start=1)
            if any(c.target_pgc == i for c in p.post)
        ]

    @property
    def infinite_stills(self) -> list[str]:
        return [p.label for p in self._all_pgcs() if p.still_time == 0xFF]


def _parse_cmd_table(b: bytes, off: int, pgc: _Pgc) -> None:
    if off <= 0 or off + 8 > len(b):
        return
    n_pre, n_post, n_cell = _u16(b, off), _u16(b, off + 2), _u16(b, off + 4)
    if n_pre + n_post + n_cell > _MAX_CMDS_PER_PGC:
        return
    p = off + 8
    for bucket, n in ((pgc.pre, n_pre), (pgc.post, n_post), (pgc.cell_cmds, n_cell)):
        for _ in range(n):
            if p + 8 > len(b):
                return
            bucket.append(_decode_cmd(b[p : p + 8]))
            p += 8


def _parse_pgc(b: bytes, base: int, label: str) -> _Pgc:
    pgc = _Pgc(label)
    if base + 0xEC > len(b):
        return pgc
    pgc.programs, pgc.cells = b[base + 2], b[base + 3]
    pgc.playback = _bcd_time(b, base + 4)
    pgc.still_time = b[base + 0xA2]
    cmd_off = _u16(b, base + 0xE4)
    if cmd_off:
        _parse_cmd_table(b, base + cmd_off, pgc)
    return pgc


def _parse_pgcit(b: bytes, sector: int, out: list[_Pgc], prefix: str) -> None:
    if sector <= 0:
        return
    base = sector * _SECTOR
    for i in range(min(_u16(b, base), _MAX_PGCS)):
        off = _u32(b, base + 8 + i * 8 + 4)
        if 0 < base + off < len(b):
            out.append(_parse_pgc(b, base + off, f"{prefix}{i + 1}"))


def _parse_menu_ut(b: bytes, sector: int, rep: _IfoReport) -> None:
    """VMGM/VTSM_PGCI_UT — the per-language menu PGC tables."""
    if sector <= 0:
        return
    base = sector * _SECTOR
    for i in range(min(_u16(b, base), _MAX_LANG_UNITS)):
        o = base + 8 + i * 8
        lang = b[o : o + 2].decode("latin1", "replace")
        rep.menu_languages.append(lang)
        start = _u32(b, o + 4)
        if not 0 < base + start < len(b):
            continue
        for j in range(min(_u16(b, base + start), _MAX_PGCS)):
            off = _u32(b, base + start + 8 + j * 8 + 4)
            if 0 < base + start + off < len(b):
                rep.menu_pgcs.append(_parse_pgc(b, base + start + off, f"menu[{lang}]#{j + 1}"))


def _parse_ifo(path: Path) -> _IfoReport:
    rep = _IfoReport()
    with path.open("rb") as fh:
        b = fh.read(_MAX_IFO_BYTES)
    magic = b[:12]
    if magic == _VMG_MAGIC:
        rep.kind = "vmg"
        rep.nr_title_sets = _u16(b, 0x3E)
        rep.provider = b[0x40:0x60].decode("latin1", "replace").strip("\x00 ")
        tt = _u32(b, 0xC4) * _SECTOR
        if 0 < tt < len(b):
            for i in range(min(_u16(b, tt), _MAX_TITLES)):
                o = tt + 8 + i * 12
                if o + 12 > len(b):
                    break
                rep.titles.append(
                    {
                        "title": i + 1,
                        "angles": b[o + 1],
                        "chapters": _u16(b, o + 2),
                        "vts": b[o + 6],
                    }
                )
        # First-Play PGC lives at the fixed VMGI offset 0x400. A command-only FP (the common
        # authoring shape: set registers, JumpTT) has an all-zero header — the command-table
        # offset at +0xE4 is the reliable presence signal alongside a non-zero header.
        if len(b) > 0x400 + 0xEC and (any(b[0x400 : 0x400 + 8]) or _u16(b, 0x400 + 0xE4)):
            rep.first_play = _parse_pgc(b, 0x400, "first-play")
        _parse_menu_ut(b, _u32(b, 0xC8), rep)
    elif magic == _VTS_MAGIC:
        rep.kind = "vts"
        va = _u16(b, 0x200)
        rep.video_attr = (
            f"{'PAL' if (va >> 12) & 3 else 'NTSC'}, {'16:9' if (va >> 10) & 3 else '4:3'}"
        )
        base = _u32(b, 0xC8) * _SECTOR  # VTS_PTT_SRPT — the chapter table
        if 0 < base < len(b):
            n_tt = _u16(b, base)
            end = _u32(b, base + 4)
            for t in range(min(n_tt, _MAX_TITLES)):
                start = _u32(b, base + 8 + t * 4)
                nxt = _u32(b, base + 8 + (t + 1) * 4) if t + 1 < n_tt else end + 1
                rep.chapters += max((nxt - start) // 4, 0)
        _parse_pgcit(b, _u32(b, 0xCC), rep.title_pgcs, "pgc#")
        _parse_menu_ut(b, _u32(b, 0xD0), rep)
    else:
        rep.errors.append("no DVDVIDEO-VMG/VTS magic")
    return rep


# ---------------------------------------------------------------------------
# VOB NAV-pack button scan (bounded)
# ---------------------------------------------------------------------------


def _scan_vob_buttons(path: Path) -> tuple[int, int, bool]:
    """Count NAV PCI packets and how many carry highlight (button) info.

    Returns ``(nav_packs, packs_with_buttons, complete)`` where ``complete`` says whether the
    whole file fit in the scan window (a partial scan can prove PRESENCE, never absence).
    """
    size = path.stat().st_size
    with path.open("rb") as fh:
        data = fh.read(_MAX_VOB_SCAN)
    navs = with_buttons = 0
    off = 0
    while True:
        i = data.find(b"\x00\x00\x01\xbf", off)
        if i < 0 or i + 6 > len(data):
            break
        if _u16(data, i + 4) == _PCI_LEN and i + 6 + 0x34 <= len(data):
            navs += 1
            # hli_ss lives at PCI offset 0x32 (past pci_gi); low 2 bits non-zero ⇒ highlight
            # (button) info is in effect for this VOBU.
            if _u16(data, i + 6 + 0x32) & 0x3:
                with_buttons += 1
        off = i + 4
    return navs, with_buttons, size <= len(data)


# ---------------------------------------------------------------------------
# Finding emission
# ---------------------------------------------------------------------------


def _degraded(target: str, name: str, reason: object) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: dvd_ifo walk could not parse ({reason})",
        detail={"from": name, "reason": str(reason)},
        evidence="dvd_ifo (degraded)",
        source_tool=_SRC,
        confidence=Confidence.LOW,
        target_path=target,
    )


def _identity_finding(target: str, name: str, rep: _IfoReport) -> Finding:
    if rep.kind == "vmg":
        chapters = sum(t.get("chapters", 0) for t in rep.titles)
        summary = (
            f"{name}: DVD-Video Video Manager (VMG) — {len(rep.titles)} title(s), "
            f"{chapters} chapter(s), {rep.nr_title_sets} title set(s)"
        )
    else:
        summary = (
            f"{name}: DVD-Video Title Set (VTS) — {rep.video_attr}, {rep.chapters} chapter(s), "
            f"{len(rep.title_pgcs)} title PGC(s), {len(rep.menu_pgcs)} menu PGC(s)"
            + (f", menu language(s) {rep.menu_languages}" if rep.menu_languages else "")
        )
    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=summary,
        detail={
            "from": name,
            "format": f"dvd-video-{rep.kind}",
            "titles": rep.titles,
            "chapters": rep.chapters or sum(t.get("chapters", 0) for t in rep.titles),
            "title_pgcs": len(rep.title_pgcs),
            "menu_pgcs": len(rep.menu_pgcs),
            "menu_languages": rep.menu_languages,
            "video_attr": rep.video_attr,
            "provider": rep.provider,
        },
        evidence=f"{'DVDVIDEO-VMG' if rep.kind == 'vmg' else 'DVDVIDEO-VTS'} magic + table walk",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _runtime_finding(target: str, name: str, rep: _IfoReport) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=(
            f"{name}: requires a DVD-Video NAVIGATION engine (libdvdnav-class VM) — "
            "menus, VM commands and branching do not execute in a plain file player"
        ),
        detail={"module_id": "dvd_video", "from": name, "engine": "VLC (libdvdnav)"},
        evidence=f"DVDVIDEO-{rep.kind.upper()} navigation structures present",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _behavior_findings(target: str, name: str, rep: _IfoReport) -> list[Finding]:
    out: list[Finding] = []
    if rep.is_aleatoric:
        ops = [f"{label}: {c.op}" for label, c in rep.random_ops]
        out.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: ALEATORIC navigation — {len(rep.random_ops)} random register "
                    f"set(s) + {len(rep.conditional_ops)} conditional branch(es); playback "
                    "order is randomized BY DESIGN (a linear rip destroys the work)"
                ),
                detail={
                    "from": name,
                    "behavior": "aleatoric-navigation",
                    "random_ops": ops,
                    "conditional_branches": len(rep.conditional_ops),
                },
                evidence="; ".join(ops[:8]),
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if rep.self_loops:
        out.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: intended infinite loop — PGC post command re-links itself "
                    f"({', '.join(rep.self_loops)}); the work never 'ends'"
                ),
                detail={"from": name, "behavior": "self-loop", "pgcs": rep.self_loops},
                evidence="post LinkPGCN → own PGC number",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if rep.infinite_stills:
        out.append(
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: infinite still frame(s) ({', '.join(rep.infinite_stills)}) — "
                    "still_time 0xFF holds until user input"
                ),
                detail={"from": name, "behavior": "infinite-still", "pgcs": rep.infinite_stills},
                evidence="PGC still_time == 0xFF",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if rep.first_play:
        cmds = [c.op for c in rep.first_play.commands]
        out.append(
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{name}: first-play program — {'; '.join(cmds) or 'empty'}",
                detail={"from": name, "first_play": cmds},
                evidence="FP_PGC at VMGI 0x400",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


def _program_listing(name: str, rep: _IfoReport) -> str:
    """The disc's navigation PROGRAM as readable text — one line per decoded VM command.

    The catalog says it plainly: on an interactive DVD the IFO program IS the artwork, and a linear
    rip of the VOBs executes one traversal and throws the work away. The decoder already turns every
    command into a mnemonic; until now only the random ops and the first-play chain escaped into
    findings, and the rest — the branching that makes the piece behave the way it does — stayed
    inside the parser. Writing it out puts it in the source inventory, where it can be read, quoted
    and diffed against another copy of the disc.

    Not a decompilation into DVD-authoring source: it is the program as the virtual machine sees it,
    in the order it is stored, with the register semantics left to the reader.
    """
    lines = [
        f"; DVD-Video navigation program recovered from {name}",
        "; one line per VM command, in storage order. Registers: GPRM 0-15, SPRM 0-23.",
        "; 'rnd' = Set GPRM to random(1..N) — an aleatoric work branches on these.",
        "",
    ]
    for pgc in rep._all_pgcs():
        lines.append(f"[{pgc.label}]")
        lines.append(
            f"; programs={pgc.programs} cells={pgc.cells} playback={pgc.playback} "
            f"still={pgc.still_time}"
        )
        for section, cmds in (("pre", pgc.pre), ("post", pgc.post), ("cell", pgc.cell_cmds)):
            for i, c in enumerate(cmds):
                flags = "".join(f for f, on in (("R", c.is_random), ("C", c.is_conditional)) if on)
                mark = f"  ; {flags}" if flags else ""
                lines.append(f"  {section}[{i}] {c.op}{mark}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _write_program_source(target: str, name: str, rep: _IfoReport) -> tuple[str, str] | None:
    """Persist the listing beside the other recovered sources. ``(outdir, path)`` or ``None``."""
    from autopsy.readers._analysis_root import analysis_root

    try:
        outdir = analysis_root(target, "dvd")
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / (name + ".dvdvm.txt")
        out.write_text(_program_listing(name, rep), encoding="utf-8")
    except OSError as exc:
        _log.warning("dvd_ifo: could not persist the program listing for %s (%s)", target, exc)
        return None
    return str(outdir), str(out)


def _analyze_ifo(target: str, context: IntakeReport) -> list[Finding]:
    name = Path(target).name
    rep = _parse_ifo(Path(target))
    if rep.errors:
        return [_degraded(target, name, "; ".join(rep.errors))]
    findings = [
        _identity_finding(target, name, rep),
        _runtime_finding(target, name, rep),
        *_behavior_findings(target, name, rep),
    ]
    total = sum(len(pgc.commands) for pgc in rep._all_pgcs())
    written = _write_program_source(target, name, rep) if total else None
    if written:
        outdir, path = written
        findings.append(
            Finding(
                kind="decompile",
                layer=Layer.GUEST,
                summary=f"{name}: recovered the navigation program as text "
                f"({total} VM command(s) across {len(rep._all_pgcs())} program chain(s))",
                detail={
                    "from": name,
                    "outdir": outdir,
                    "path": path,
                    "runtime": "dvd",
                    "tool": "dvd_ifo-vm-listing",
                    "module_id": "dvd_video",
                    "note": "the IFO program is the artwork on an interactive disc; a linear rip "
                    "executes one traversal and discards it",
                },
                evidence=f"decoded VM commands from {len(rep._all_pgcs())} PGC(s)",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
        from autopsy.domain.phases.causal import record_decompile_results

        record_decompile_results(context, findings[-1:])
    return findings


def _analyze_vob(target: str) -> list[Finding]:
    name = Path(target).name
    navs, with_buttons, complete = _scan_vob_buttons(Path(target))
    if navs == 0:
        return []  # not DVD-Video-multiplexed (or nothing scannable) — media_info covers streams
    coverage = "full scan" if complete else f"first {_MAX_VOB_SCAN >> 20} MiB only"
    if with_buttons:
        return [
            Finding(
                kind="fidelity_risk",
                layer=Layer.GUEST,
                summary=(
                    f"{name}: on-screen DVD buttons — {with_buttons}/{navs} NAV pack(s) carry "
                    "highlight info; menus/subpicture overlays need a navigation engine"
                ),
                detail={
                    "from": name,
                    "behavior": "buttons",
                    "nav_packs": navs,
                    "packs_with_buttons": with_buttons,
                    "coverage": coverage,
                },
                evidence=f"PCI hli_ss non-zero in {with_buttons} NAV pack(s) ({coverage})",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        ]
    return [
        Finding(
            kind="note",
            layer=Layer.GUEST,
            summary=(
                f"{name}: {navs} NAV pack(s), none with button highlights ({coverage}) — "
                "any interactivity is remote-key driven (chapters/menu), not on-screen buttons"
            ),
            detail={
                "from": name,
                "behavior": "no-buttons",
                "nav_packs": navs,
                "coverage": coverage,
            },
            evidence=f"PCI hli_ss == 0 across scanned NAV packs ({coverage})",
            source_tool=_SRC,
            confidence=Confidence.HIGH if complete else Confidence.MEDIUM,
            target_path=target,
        )
    ]


@register_tool(
    name="dvd_ifo",
    phases=(1, 3),
    handles_ext=(".ifo", ".bup", ".vob"),
    description="DVD-Video IFO navigation walk + VM command decode -> behavior verdict.",
)
def dvd_ifo(target: str, context: IntakeReport) -> list[Finding]:
    """Parse DVD-Video navigation (IFO/BUP) or scan a VOB's NAV packs for buttons.

    ``.bup`` files are byte-identical backups of their ``.ifo`` — parsed the same way (a
    diverging BUP would itself be a conservation finding, left to the graph to surface via
    hashes). Never raises: a corrupt/adversarial file degrades to a single ``note`` Finding.
    """
    p = Path(target)
    if not p.is_file():
        return []
    try:
        if p.suffix.lower() == ".vob":
            return _analyze_vob(target)
        return _analyze_ifo(target, context)
    except Exception as exc:  # a corrupt file must never fatal the static pass
        return [_degraded(target, p.name, exc)]
