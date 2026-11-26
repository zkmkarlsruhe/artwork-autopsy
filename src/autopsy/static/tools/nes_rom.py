"""Static tool: ``nes_rom`` — PARSE-ONLY read of an NES / Famicom ROM image (iNES / NES 2.0).

An `.nes` file is a whole artwork in one member — a console ROM that an emulator hosts. Before this
tool, the pipeline saw only "Console/handheld ROM image (emulator-hosted)" (the runtime) and an
"unresolved bundle" (no launchable entry), so the understand doc had NOTHING work-specific to say.

This tool reads the 16-byte header (and a capped body scan) and emits work-SPECIFIC ``behavior``
findings that ``domain.behavior._lift_code_semantics`` turns into real behavior-map nodes — the
mapper/board it bank-switches on, whether it persists state to battery SRAM, whether tile graphics
are fixed CHR-ROM or generated into CHR-RAM, expansion audio, and the region/timing the header
DECLARES (so the PAL/NTSC risk is evidence-backed, not blanket boilerplate). Plus the embedded
title/credit strings — the actual name of the work.

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): we read the header struct + scan for printable ASCII. We
never run the ROM or an emulator.

iNES header (https://www.nesdev.org/wiki/INES, /NES_2.0):
  0..3  "NES\x1a"      magic
  4     PRG-ROM size   in 16 KiB units
  5     CHR-ROM size   in 8 KiB units (0 => the board uses CHR-RAM, tiles generated at runtime)
  6     flags6         mapper low nibble | four-screen | trainer | battery | mirroring
  7     flags7         mapper high nibble | NES-2.0 id (bits 2-3 == 0b10) | console type
  8     flags8         NES-2.0: mapper highest nibble + submapper (iNES: PRG-RAM size)
  9     flags9         iNES: TV system bit0 (0=NTSC 1=PAL); NES-2.0 splits timing here differently
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_MAGIC = b"NES\x1a"

#: mapper number -> (board name, one-line runtime behaviour, expansion_audio, scanline_irq).
#: Only the well-known boards; an unknown mapper still reports its number + PRG/CHR/battery facts.
_MAPPERS: dict[int, tuple[str, str, bool, bool]] = {
    0: ("NROM", "no bank switching — fixed 16/32 KiB PRG + one 8 KiB CHR bank", False, False),
    1: (
        "MMC1 (SxROM)",
        "serial-loaded MMC1: switches PRG + CHR banks and the mirroring mode at runtime",
        False,
        False,
    ),
    2: ("UxROM", "switches the low 16 KiB PRG bank; tiles live in CHR-RAM", False, False),
    3: ("CNROM", "switches the 8 KiB CHR bank (fixed PRG)", False, False),
    4: (
        "MMC3 (TxROM)",
        "MMC3: fine PRG/CHR bank-switching plus a scanline counter that fires a mid-frame IRQ (status bars / split screens)",
        False,
        True,
    ),
    5: (
        "MMC5 (ExROM)",
        "MMC5: advanced banking, per-tile attributes, vertical split screen AND extra PCM+pulse audio channels",
        True,
        True,
    ),
    7: (
        "AxROM",
        "switches the whole 32 KiB PRG bank and flips single-screen mirroring (used for full-screen scrolling)",
        False,
        False,
    ),
    9: (
        "MMC2 (PxROM)",
        "MMC2: latch-triggered CHR bank swaps mid-scanline (the Punch-Out!! big-sprite trick)",
        False,
        True,
    ),
    10: ("MMC4 (FxROM)", "MMC4: latched CHR banking, battery-backed", False, True),
    11: ("Color Dreams", "unlicensed Color Dreams PRG/CHR banking", False, False),
    19: ("Namco 163", "Namco 163: banking plus up to 8 extra wavetable audio channels", True, True),
    24: (
        "Konami VRC6",
        "VRC6: banking plus 2 extra pulse + 1 sawtooth expansion audio channel",
        True,
        True,
    ),
    26: (
        "Konami VRC6",
        "VRC6: banking plus 2 extra pulse + 1 sawtooth expansion audio channel",
        True,
        True,
    ),
    66: ("GxROM", "coarse 32 KiB PRG + 8 KiB CHR bank switching", False, False),
    69: (
        "Sunsoft FME-7",
        "FME-7: banking, a timer IRQ, and the Sunsoft 5B expansion audio",
        True,
        True,
    ),
    85: (
        "Konami VRC7",
        "VRC7: banking plus a 6-channel FM (YM2413-derived) expansion synth",
        True,
        True,
    ),
}


def _printable_runs(body: bytes, *, min_len: int = 4, cap: int = 24) -> list[str]:
    """Distinct printable-ASCII runs (title screens / credits carry the work's real name)."""
    seen: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, body):
        s = m.group().decode("ascii", "replace").strip()
        # Drop runs that are almost all punctuation/padding (0x20/0x2e fill is common in CHR gaps).
        letters = sum(c.isalnum() for c in s)
        if letters >= min_len and s not in seen:
            seen.append(s)
        if len(seen) >= cap:
            break
    return seen


@register_tool(
    name="nes_rom",
    phases=(1,),
    handles_ext=(".nes",),
    description="Parse an NES/Famicom iNES/NES-2.0 ROM header into work-specific behaviour findings.",
)
def nes_rom(target: str, context: IntakeReport) -> list[Finding]:
    member = target  # the member path, not its basename (same-named members stay apart)
    try:
        raw = Path(target).read_bytes()
    except OSError:
        return []
    if len(raw) < 16 or raw[:4] != _MAGIC:
        return []  # not an iNES image — say nothing rather than guess

    prg16, chr8, f6, f7, f8, f9 = raw[4], raw[5], raw[6], raw[7], raw[8], raw[9]
    is_nes2 = (f7 & 0x0C) == 0x08
    mapper = (f6 >> 4) | (f7 & 0xF0)
    if is_nes2:
        mapper |= (f8 & 0x0F) << 8
    board, mech, exp_audio_by_mapper, has_irq = _MAPPERS.get(
        mapper,
        (
            f"mapper {mapper}",
            "an uncommon/unknown mapper — bank-switching behaviour not catalogued",
            False,
            False,
        ),
    )
    battery = bool(f6 & 0x02)
    four_screen = bool(f6 & 0x08)
    mirroring = "four-screen" if four_screen else ("vertical" if (f6 & 0x01) else "horizontal")
    chr_ram = chr8 == 0
    prg_kib = prg16 * 16
    chr_kib = chr8 * 8
    # Region: NES 2.0 encodes it in f9 bits0-1 (0=NTSC,1=PAL,2=both,3=Dendy); iNES uses f9 bit0.
    if is_nes2:
        region = {0: "NTSC", 1: "PAL", 2: "NTSC+PAL (multi-region)", 3: "Dendy"}[f9 & 0x03]
    else:
        region = "PAL" if (f9 & 0x01) else "NTSC"

    ev = f"iNES header @0: magic NES1A, PRG={prg16}x16K, CHR={chr8}x8K, flags6={f6:#04x}, flags7={f7:#04x}"
    findings: list[Finding] = []

    # 1) Format anchor — the ROM IS the work; give the map a component to hang behaviours on.
    findings.append(
        Finding(
            kind="format",
            layer=Layer.GUEST,
            target_path=member,
            confidence=Confidence.HIGH,
            source_tool="nes_rom (iNES header)",
            evidence=ev,
            summary=(
                f"NES/Famicom ROM ({'NES 2.0' if is_nes2 else 'iNES'}): {board}, "
                f"PRG-ROM {prg_kib} KiB, {'CHR-RAM (no ROM tiles)' if chr_ram else f'CHR-ROM {chr_kib} KiB'}, "
                f"{mirroring} mirroring{', battery SRAM' if battery else ''}; {region} timing."
            ),
            detail={
                "mapper": mapper,
                "board": board,
                "prg_kib": prg_kib,
                "chr_kib": chr_kib,
                "battery": battery,
                "mirroring": mirroring,
                "region": region,
                "nes2": is_nes2,
            },
        )
    )

    # 2) Mechanics — SPECIFIC behaviours (become behavior-map nodes via _lift_code_semantics).
    def _behavior(kind_label: str, summary: str) -> Finding:
        return Finding(
            kind="behavior",
            layer=Layer.GUEST,
            target_path=member,
            confidence=Confidence.HIGH,
            source_tool="nes_rom (iNES header)",
            evidence=ev,
            summary=summary,
            detail={"behavior_kind": kind_label},
        )

    findings.append(_behavior("bank-switching", f"{board}: {mech}."))
    if has_irq:
        findings.append(
            _behavior(
                "timed-interrupt",
                f"{board} raises a timed/scanline IRQ mid-frame — split-screen or raster effects that a "
                "cycle-inaccurate emulator core will render wrong.",
            )
        )
    if battery:
        findings.append(
            _behavior(
                "persistent-state",
                "Persists state to battery-backed SRAM (save games / high scores) — the work expects "
                "non-volatile cartridge memory; a fresh emulator save file is a blank instance.",
            )
        )
    findings.append(
        _behavior(
            "tile-graphics",
            "Ships no CHR-ROM; the program generates/streams pattern tables into CHR-RAM at runtime."
            if chr_ram
            else f"Fixed {chr_kib} KiB CHR-ROM tile graphics addressed by the pattern tables.",
        )
    )
    if exp_audio_by_mapper:
        findings.append(
            _behavior(
                "expansion-audio",
                f"{board} drives cartridge EXPANSION AUDIO on top of the 2A03 APU — an emulator core "
                "without that chip plays the work with missing instrument channels.",
            )
        )

    # 3) Region/timing as an EVIDENCE-BACKED fidelity risk (grounded in the header, not blanket).
    findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.HOST,
            target_path=member,
            confidence=Confidence.HIGH,
            source_tool="nes_rom (iNES header)",
            evidence=ev,
            summary=(
                f"Header declares {region} timing; running the ROM at the other refresh rate silently "
                "shifts playback speed and audio pitch (a significant property of the work)."
            ),
            detail={"region": region},
        )
    )

    # 4) The embedded title/credit strings — the work's actual name, straight from the bytes.
    strings = _printable_runs(raw)
    if strings:
        findings.append(
            Finding(
                kind="note",
                layer=Layer.GUEST,
                target_path=member,
                confidence=Confidence.MEDIUM,
                source_tool="nes_rom (string scan)",
                evidence=f"{len(strings)} printable run(s) in the ROM",
                summary="Embedded text (title/credits/menu strings): " + " · ".join(strings[:12]),
                detail={"strings": strings},
            )
        )

    return findings
