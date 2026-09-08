"""The ``AmigaDeepReader`` — m68k HUNK executables get a DECOMPILE path, not just findings.

autopsy has two classes of work. A work WITH recoverable source (Director, Flash, .NET, Java) is
decompiled into ``analysis/<runtime>/<artifact>/``, announced on the typed ``kb.decompile_results``
channel, and the causal phase then reads that tree as a SOURCE INVENTORY — invocation causality, the
artist's hand, quotable evidence. A work WITHOUT source only ever produces Findings: structured
fragments a human still has to assemble. AmigaDOS binaries sat in the second class, so the report's
artist-hand chapter said "source not decompiled" for an entire 1990s medium, and what a program
actually DOES — a MIDI module opening ``serial.device`` to drive a second machine — surfaced only
when somebody ran ``strings`` by hand.

The conservation question this module answers is therefore: *what does this Amiga program do, in
readable form?* Two obstacles, both solved deterministically here:

  * **Ghidra cannot open a HUNK file.** No loader in the base distribution claims the format
    (Amiga support is a third-party extension), so pyghidra-mcp skips the import outright. The fix
    is to hand Ghidra a container it DOES read: a minimal big-endian ``EM_68K`` ELF wrapping the
    program image. The ELF loader infers the m68k language from ``e_machine``, which is the only
    channel available — the MCP ``import_binary`` tool takes no processor argument.
  * **The bytes on disk are not the bytes that run.** AmigaDOS scatters hunks across memory and
    patches every cross-hunk pointer at LOAD time (RELOC32). Disassembling the raw file reads those
    pointers as placeholder garbage. ``static.tools.amiga.hunk_relocated_image`` applies the fixups
    for one contiguous layout first, so the image handed over has correct internal addresses.

Ghidra's pseudo-C is then persisted as ``analysis/amiga/<artifact>/src/<name>.c`` — ``.c`` because
the codesem engine already carries a tree-sitter C grammar, so the recovered code enters the SAME
causal pass as a Lingo or ActionScript decompilate rather than sitting in a grammar gap.

Bounded and degrading, like every side-car reader: no side-car configured, a refusal, an unreadable
container or an oversized image all end in ONE flagged note and the run continues exactly as before.
The decompile itself is capped in functions, wall-clock and output size — a runaway Ghidra decompile
once burned a core for 29 days.

Nothing here judges the work. It extracts generic signals (segment layout, recovered functions,
strings) for any m68k HUNK binary; what the program MEANS is the analyst agent's call.

WHAT THIS CAN AND CANNOT RECOVER. A HUNK executable is COMPILED, stripped m68k code: the author's
names and comments were destroyed by the compiler, and no decompiler brings them back. Expect
``FUN_00021000`` and ``iVar1``, not the artist's vocabulary — unlike a Max patcher or a Director
movie, where the authored text is merely encoded and comes back intact. The load-bearing facts
about an Amiga binary come from the STATIC reader (``static/tools/amiga.py``): the libraries and
devices it opens, its hunk layout, its strings. ``serial.device`` in a MIDI module — the wire
between the Mac and the Amiga in a two-machine installation — is a static finding, not a decompiled
one. Treat this reader as a supplement for reading control flow, never as the primary source.
"""

from __future__ import annotations

import logging
import struct
from pathlib import Path

from autopsy.config import Settings
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers._analysis_root import analysis_root
from autopsy.readers.ghidra import (
    GhidraDeepReader,
    _flag_note,
    refuse_reason,
)
from autopsy.static.tools.amiga import HUNK_LOAD_BASE, hunk_kind, hunk_relocated_image

_log = logging.getLogger(__name__)

_SRC = "amiga-deep-read (ghidra m68k via pyghidra-mcp)"

#: Refuse an image this large rather than hand the JVM a decompile that cannot finish. An Amiga-era
#: program is measured in kilobytes; past this the file is a disk dump or a BSS-heavy outlier, and
#: the side-car (whose decompile children are watchdogged at 2 GB RSS) should not be asked.
_MAX_IMAGE_BYTES = 16 * 1024 * 1024

#: ELF32 big-endian header sizes (``e_ehsize`` / ``e_phentsize``) — fixed by the ELF spec.
_EHSIZE, _PHENTSIZE = 52, 32


def _elf32_be_m68k(image: bytes, base: int) -> bytes:
    """Wrap a flat memory image in a minimal ELF32-BE ``EM_68K`` executable.

    One ``PT_LOAD`` at ``base``, no section headers — everything Ghidra's ELF loader needs to pick
    the m68k language and map the bytes at the address the relocations already assume. Deliberately
    hand-rolled: it is 12 lines of ``struct``, and the alternative is a new dependency that writes
    ELFs for a file this trivial.
    """
    ident = b"\x7fELF" + bytes([1, 2, 1, 0, 0]) + b"\x00" * 7  # 32-bit, MSB, current version
    header = ident + struct.pack(
        ">HHIIIIIHHHHHH",
        2,  # e_type    = ET_EXEC
        4,  # e_machine = EM_68K — the ONLY language hint the side-car can be given
        1,  # e_version
        base,  # e_entry: AmigaDOS enters at the start of the first hunk
        _EHSIZE,  # e_phoff
        0,  # e_shoff: no section headers
        0,  # e_flags
        _EHSIZE,
        _PHENTSIZE,
        1,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    load = struct.pack(
        ">IIIIIIII",
        1,  # p_type = PT_LOAD
        _EHSIZE + _PHENTSIZE,  # p_offset
        base,  # p_vaddr
        base,  # p_paddr
        len(image),  # p_filesz
        len(image),  # p_memsz
        7,  # p_flags = R+W+X (a HUNK image mixes code and data with no page protection)
        4,  # p_align
    )
    return header + load + image


class AmigaDeepReader(GhidraDeepReader):
    """Decompile an AmigaDOS HUNK binary to pseudo-C through the pyghidra-mcp side-car.

    Subclasses :class:`~autopsy.readers.ghidra.GhidraDeepReader` for the MCP transport, the import +
    analysis wait and the string harvest — this reader adds only what is Amiga-specific: the
    relocated-image + ELF hand-off and the function-by-function decompile into a persisted ``.c``
    tree. ``available`` / ``availability`` are inherited (both readers ride the same side-car).
    """

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        findings = await self._read(target)
        # The typed decompile→causal channel: without this the persisted .c tree is invisible to the
        # causal phase even though the finding carries its outdir.
        record_decompile_results(kb, findings)
        return findings

    async def _read(self, target: str) -> list[Finding]:
        """The guarded body of :meth:`deep_read_binary` — every exit is a note, never an exception."""
        kind = hunk_kind(target)
        if not kind:  # the router sends amiga-tagged members here; a non-HUNK one is not ours
            # Silent by design ONLY because another reader owns this file. The deep-read phase's
            # coverage guard records any node a reader accepts and answers nothing for, so this
            # cannot turn into an invisible gap.
            return []
        refused = refuse_reason(target)
        if refused is not None:
            return _flag_note(target, refused)
        if not self._url:
            _log.warning(
                "amiga: no pyghidra-mcp side-car configured — m68k decompile of %s deferred",
                Path(target).name,
            )
            return _flag_note(
                target,
                "m68k decompile deferred — no pyghidra-mcp side-car "
                "(set sidecars.pyghidra_mcp_url)",
            )
        try:
            return await self._decompile_m68k(target, kind)
        except Exception as exc:  # unreachable side-car / corrupt container — DEGRADE, never crash
            _log.warning(
                "amiga m68k deep-read FAILED for %s (%s) — degrading to flagged note",
                Path(target).name,
                exc,
            )
            return _flag_note(target, f"m68k decompile failed: {exc}")

    async def _decompile_m68k(self, target: str, kind: str) -> list[Finding]:
        """HUNK -> relocated image -> ELF -> side-car -> a persisted pseudo-C tree + Findings."""
        root = analysis_root(target, "amiga")
        image, segments = hunk_relocated_image(target)
        if not image:
            return _flag_note(target, "HUNK container carries no loadable segment")
        if len(image) > _MAX_IMAGE_BYTES:
            return _flag_note(
                target,
                f"m68k image {len(image)} B exceeds the {_MAX_IMAGE_BYTES} B decompile bound",
            )
        # The side-car reads binary_path off ITS OWN filesystem — the shared drive volume — so the
        # wrapper has to live under the drive, which is also where the conservation record belongs.
        root.mkdir(parents=True, exist_ok=True)
        elf = root / f"{Path(target).name}.m68k.elf"
        elf.write_bytes(_elf32_be_m68k(image, HUNK_LOAD_BASE))

        name = await self._import_and_wait(str(elf))
        if name is None:
            return _flag_note(target, "side-car did not import + analyse the m68k image in time")
        functions = await self._function_names(name)
        source, decompiled = await self._pseudo_c(name, functions)
        srcdir = root / "src"
        srcdir.mkdir(parents=True, exist_ok=True)
        out = srcdir / f"{Path(target).name}.c"
        out.write_text(source, errors="replace")

        findings = [
            _decompile_finding(target, kind, srcdir, elf, segments, len(functions), decompiled),
            *await self._harvest_strings(target, name),
        ]
        _log.info(
            "amiga m68k deep-read on %s — %d/%d function(s) decompiled, %d B of pseudo-C",
            Path(target).name,
            decompiled,
            len(functions),
            len(source),
        )
        return findings


def _decompile_finding(
    target: str,
    kind: str,
    srcdir: Path,
    elf: Path,
    segments: list[dict[str, object]],
    functions: int,
    decompiled: int,
) -> Finding:
    """The ``decompile`` Finding: the persisted-tree pointer the causal phase keys on, plus the
    layout facts a revival needs (how the program was laid out, how much of it was recovered)."""
    name = Path(target).name
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: Ghidra m68k → {decompiled} function(s) of pseudo-C in {srcdir.name}/",
        detail={
            "from": name,
            "tool": "ghidra (m68k pseudo-C via pyghidra-mcp)",
            "outdir": str(srcdir),
            "module_id": "amiga",
            "arch": "m68k",
            "hunk_kind": kind,
            "functions_found": functions,
            "functions_decompiled": decompiled,
            "partial": decompiled < functions,
            "segments": segments,
            "load_base": hex(HUNK_LOAD_BASE),
            "elf_wrapper": str(elf),
            "status": "ok" if decompiled else "empty",
            "via": "hunk → relocated m68k image → ELF32-BE(EM_68K) → ghidra",
            "note": (
                "Ghidra has no AmigaDOS HUNK loader, so the RELOCATED program image is wrapped in a "
                "minimal m68k ELF before import. Addresses are the wrapper's load base, not the "
                "addresses AmigaDOS would have chosen at run time."
            ),
        },
        evidence=f"pyghidra-mcp decompile of the relocated m68k image, persisted to {srcdir}",
        source_tool=_SRC,
        confidence=Confidence.HIGH if decompiled else Confidence.LOW,
        target_path=target,
    )


def build_amiga_deep_reader(settings: Settings) -> AmigaDeepReader:
    """The Amiga sub-reader for the router — safe to wire unconditionally.

    Unlike :func:`~autopsy.readers.ghidra.build_deep_reader` this does not swap in a null reader when
    the side-car URL is unset: the reader's own no-side-car branch names the m68k decompile that was
    deferred and WHICH setting enables it, which the generic null note cannot.
    """
    return AmigaDeepReader(settings)


__all__ = ["AmigaDeepReader", "build_amiga_deep_reader"]
