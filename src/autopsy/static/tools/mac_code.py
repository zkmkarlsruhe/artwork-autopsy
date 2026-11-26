"""Static tool: ``mac_code`` — read the 68k code inside classic-Mac code resources.

Custom code is where a 1990s Mac artwork keeps its behaviour: a Max external's state machine, a
HyperCard XCMD's device protocol, a driver's command set. ``mac_resource`` says such code exists and
which processor it is for; this tool makes it readable. Per code resource (``CODE``, ``CCOD``,
``mAxL``, ``XCMD``, ``XFCN``, ``DRVR``, ``INIT``, ``cdev``, ``NBAs``):

* disassemble with capstone (m68k), parse-never-execute;
* split into functions at **MacsBug symbol names**, which THINK C and MPW compilers place after each
  function's return (``RTS``/``RTD``/``JMP (A0)``, then a length byte with the high bit set, the name,
  and a word giving the size of the function's literal data);
* name **A-line traps** (one instruction word each: ``A815`` = ``_SCSIDispatch``) from
  ``data/mac_traps.json`` and count them per function;
* attach the **strings** in each function's literal data (THINK C stores a function's string literals
  right after its symbol).

The listing is written next to the other decompiled trees and handed to the causal pass as source, so
the analyst reads functions with names, traps and strings instead of guessing from a resource-type
inventory. capstone is confined to this module (import-ban seam); without it the tool degrades to a
note.

Measured on a 1994 Max installation: four custom externals, 7 to 120 named functions each, the
targeting state machine and the device protocol readable from the listing.
"""

from __future__ import annotations

import functools
import json
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.mac_resource import (
    _APPLEDOUBLE_MAGIC,
    _APPLESINGLE_MAGIC,
    _parse_resource_fork,
    resource_fork,
    resources,
)

_SRC = "mac_code (capstone m68k)"
CODE_TYPES = ("CODE", "CCOD", "mAxL", "XCMD", "XFCN", "DRVR", "INIT", "cdev", "NBAs")
_MAX_CODE = 512 * 1024  # per resource
_RETURNS = (b"\x4e\x75", b"\x4e\x74", b"\x4e\xd0")  # rts, rtd #n, jmp (a0)
_SYM_CHARS = re.compile(rb"^[A-Za-z_%.$][A-Za-z0-9_%.$]*$")
_PRINTABLE = re.compile(rb"[\x20-\x7e]{5,200}")


@functools.cache
def trap_names() -> dict[int, str]:
    path = Path(__file__).resolve().parent / "data" / "mac_traps.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {int(k, 16): v for k, v in raw.items() if not k.startswith("_")}


def trap_key(word: int) -> int:
    """Normalise a trap word: OS traps by their low byte, Toolbox traps by their low 10 bits."""
    if word & 0x0800:
        return 0xA800 | (word & 0x03FF)
    return 0xA000 | (word & 0x00FF)


def trap_name(word: int) -> str:
    return trap_names().get(trap_key(word), f"trap_{word:04X}")


@dataclass
class Function:
    name: str
    start: int
    end: int  # offset just past the return instruction
    data_end: int  # end of the symbol + literal data
    lit_start: int = 0  # start of the literal data (after the symbol and its size word)
    traps: Counter = field(default_factory=Counter)
    strings: list[str] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)


def macsbug_symbols(code: bytes) -> list[tuple[int, int, str, int, int]]:
    """``[(return_offset, return_end, name, data_end, lit_start)]`` for every MacsBug-named function end."""
    out = []
    i = 0
    n = len(code)
    while i + 4 <= n:
        w = code[i : i + 2]
        if w not in _RETURNS:
            i += 2
            continue
        ret_end = i + (4 if w == b"\x4e\x74" else 2)
        if ret_end >= n:
            break
        b = code[ret_end]
        k = ret_end + 1
        if b == 0x80 and k < n:  # long form: 0x80, then the length byte
            ln = code[k]
            k += 1
        elif 0x81 <= b <= 0x9F:
            ln = b & 0x1F
        else:
            i += 2
            continue
        name = code[k : k + ln]
        if ln < 2 or len(name) < ln or not _SYM_CHARS.match(name):
            i += 2
            continue
        k += ln
        k += k & 1  # pad to even
        if k + 2 <= n:
            lit = struct.unpack_from(">H", code, k)[0]
            data_end = min(n, k + 2 + lit) if lit < 0x8000 else k + 2
        else:
            data_end = n
        out.append((i, ret_end, name.decode("ascii"), data_end + (data_end & 1), min(n, k + 2)))
        i = data_end + (data_end & 1)
    return out


def split_functions(code: bytes) -> list[Function]:
    syms = macsbug_symbols(code)
    funcs: list[Function] = []
    start = 0
    for _ret, ret_end, name, data_end, lit_start in syms:
        funcs.append(Function(name, start, ret_end, data_end, lit_start))
        start = data_end
    if start < len(code):
        funcs.append(Function(f"anon_{start:x}", start, len(code), len(code)))
    return funcs


def disassemble(code: bytes, base_label: str) -> list[Function]:
    """Disassemble one code resource into named functions. Raises ImportError without capstone."""
    from capstone import CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_040, Cs

    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_040)
    funcs = split_functions(code[:_MAX_CODE])
    for f in funcs:
        off = f.start
        while off < f.end:
            got = False
            for ins in md.disasm(code[off : f.end], off):
                got = True
                note = ""
                if ins.mnemonic == "dc.w" and ins.size == 2:
                    word = struct.unpack_from(">H", code, ins.address)[0]
                    if 0xA000 <= word <= 0xAFFF:
                        t = trap_name(word)
                        f.traps[t] += 1
                        note = f"  ; {t}"
                f.lines.append(f"{ins.address:06x}: {ins.mnemonic:<8} {ins.op_str}{note}")
                off = ins.address + ins.size
            if not got or off < f.end:  # undecodable word: show it and step over
                if off < f.end:
                    f.lines.append(f"{off:06x}: dc.w     ${code[off : off + 2].hex()}")
                off += 2
        for m in _PRINTABLE.finditer(code[max(f.lit_start, f.end) : f.data_end]):
            f.strings.append(m.group().decode("ascii"))
    return funcs


def listing(label: str, funcs: list[Function]) -> str:
    out = [f"; ==== {label}"]
    for f in funcs:
        traps = ", ".join(f"{t} x{n}" for t, n in f.traps.most_common())
        out.append(
            f"\n; ---- {f.name}  [{f.start:06x}..{f.end:06x}]"
            + (f"  traps: {traps}" if traps else "")
        )
        for s in f.strings:
            out.append(f';      "{s}"')
        out.extend(f.lines)
    return "\n".join(out) + "\n"


#: Resource types that hold data, never a device image (skipped by the firmware probe).
_PLAIN_TYPES = frozenset(
    {
        "PICT",
        "ICON",
        "ICN#",
        "ics#",
        "icl8",
        "icl4",
        "ics8",
        "ics4",
        "snd ",
        "STR ",
        "STR#",
        "TEXT",
        "styl",
        "DLOG",
        "DITL",
        "ALRT",
        "MENU",
        "CURS",
        "vers",
        "PAT ",
        "PAT#",
        "clut",
        "dctb",
        "FREF",
        "BNDL",
        "SIZE",
        "cfrg",
        "MDEF",
        "WDEF",
        "CDEF",
        "LDEF",
        "FOND",
        "NFNT",
        "FONT",
        "PREC",
    }
)


def firmware_image(body: bytes) -> dict | None:
    """A 68k-family boot image inside a non-code resource: a reset vector pair (supervisor stack,
    initial PC) near the start, the PC inside the image, and real 68k code at the PC. Returns the
    image's offset, vectors, a name/version found before the vectors, and the image size."""
    if len(body) < 4096:
        return None
    try:
        from capstone import CS_ARCH_M68K, CS_MODE_BIG_ENDIAN, CS_MODE_M68K_040, Cs
    except ImportError:
        return None
    md = Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN | CS_MODE_M68K_040)
    for off in range(0, 0x42, 2):
        if off + 8 > len(body):
            break
        ssp, pc = struct.unpack_from(">II", body, off)
        if not (ssp and pc) or ssp & 1 or pc & 1 or ssp > 0x01000000:
            continue
        size = len(body) - off
        if not 8 <= pc < size or off + 8 + 4 * 30 > len(body):
            continue
        # a real vector table: most exception vectors 2..31 point to even addresses inside the image
        vectors = struct.unpack_from(">30I", body, off + 8)
        if sum(1 for v in vectors if v and not v & 1 and v < size) < 24:
            continue
        start = off + pc
        ins = list(md.disasm(body[start : start + 256], 0))
        decoded = sum(i.size for i in ins if i.mnemonic != "dc.w")
        if decoded < 200:  # under ~80 % of 256 bytes decode as real instructions
            continue
        texts = [t.decode("ascii").strip() for t in re.findall(rb"[\x20-\x7e]{3,}", body[:off])]
        return {
            "offset": off,
            "ssp": ssp,
            "pc": pc,
            "size": len(body) - off,
            "label": " ".join(" ".join(texts).split()),
        }
    return None


def _firmware_findings(target: str, stem: str, fork: bytes, types: set[str]) -> list[Finding]:
    """One ``embedded-firmware`` finding per resource that carries a device boot image.

    A host program that stores a CPU image in its own resources downloads it into a device at start:
    the device's working software is preserved in the host's files. That is both a hardware fact
    (there is a programmable device) and a preservation fact (its firmware need not be read from a
    chip)."""
    out = []
    for t in sorted(types - set(CODE_TYPES) - _PLAIN_TYPES):
        for rid, body in resources(fork, t):
            img = firmware_image(body)
            if img is None:
                continue
            label = img["label"] or f"{t} {rid}"
            out.append(
                Finding(
                    kind="embedded-firmware",
                    layer=Layer.HOST,
                    summary=f"{stem}: resource '{t}' {rid} holds a 68k-family firmware image "
                    f"'{label}' ({img['size'] // 1024} KB), downloaded into a device by the host",
                    detail={
                        "from": stem,
                        "resource": f"{t} {rid}",
                        "label": img["label"],
                        "image_offset": img["offset"],
                        "reset_ssp": f"0x{img['ssp']:08X}",
                        "reset_pc": f"0x{img['pc']:08X}",
                        "size": img["size"],
                        "preservation": "the device's working firmware is preserved in this file",
                    },
                    evidence=f"reset vectors SSP 0x{img['ssp']:08X} / PC 0x{img['pc']:08X} at "
                    f"+0x{img['offset']:x}; 68k code decodes at the PC",
                    source_tool=_SRC,
                    confidence=Confidence.MEDIUM,
                    target_path=target,
                )
            )
    return out


def _write_listing(target: str, text: str) -> str | None:
    from autopsy.readers._analysis_root import analysis_root

    try:
        outdir = analysis_root(target, "mac68k")
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / (Path(target).name + ".asm")
        out.write_text(text, encoding="utf-8")
    except OSError:
        return None
    return str(out)


@register_tool(
    name="mac_code",
    phases=(1,),
    handles_ext=(".rsrc", ".bin"),
    handles_magic=(_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC),
    description="Classic-Mac 68k code resources: functions by MacsBug name, A-trap names, strings; "
    "listing written as decompiled source.",
)
def mac_code(target: str, context: IntakeReport) -> list[Finding]:
    """One ``code-map`` finding per file with 68k code, plus a ``decompile`` finding for the listing."""
    p = Path(target)
    name = p.name
    stem = name[2:] if name.startswith("._") else name.removesuffix(".rsrc")
    try:
        if not p.is_file():
            return []
        fork = resource_fork(target)
        types = set(_parse_resource_fork(fork))
    except (OSError, ValueError, struct.error):
        return []
    firmware = _firmware_findings(target, stem, fork, types)
    blocks = [(t, rid, body) for t in CODE_TYPES if t in types for rid, body in resources(fork, t)]
    blocks = [
        (t, rid, b) for t, rid, b in blocks if not (t == "CODE" and rid == 0)
    ]  # CODE 0 = jump table
    if not blocks:
        return firmware
    try:
        parts = [(f"{t} {rid}", disassemble(body, f"{t} {rid}")) for t, rid, body in blocks]
    except ImportError:
        return [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{stem}: 68k code present but capstone is not installed — not disassembled",
                detail={"from": stem, "status": "flagged"},
                evidence="mac_code degraded",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]
    funcs = [f for _label, fs in parts for f in fs]
    named = [f.name for f in funcs if not f.name.startswith("anon_")]
    traps: Counter = Counter()
    for f in funcs:
        traps.update(f.traps)
    text = "".join(listing(label, fs) for label, fs in parts)
    path = _write_listing(target, text)
    findings = [
        *firmware,
        Finding(
            kind="code-map",
            layer=Layer.GUEST,
            summary=f"{stem}: {len(funcs)} 68k function(s), {len(named)} named"
            + (f"; traps {', '.join(t for t, _ in traps.most_common(5))}" if traps else ""),
            detail={
                "from": stem,
                "arch": "68k",
                "resources": [label for label, _ in parts],
                "functions": named[:200],
                "function_count": len(funcs),
                "traps": dict(traps.most_common()),
                "strings_by_function": {f.name: f.strings[:12] for f in funcs if f.strings},
                "listing": path,
            },
            evidence=f"capstone m68k over {', '.join(label for label, _ in parts)}; MacsBug symbols",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        ),
    ]
    if path:
        decompile = Finding(
            kind="decompile",
            layer=Layer.GUEST,
            summary=f"{stem}: 68k listing with {len(named)} named function(s)",
            detail={
                "from": stem,
                "outdir": str(Path(path).parent),
                "path": path,
                "runtime": "classic-mac-68k",
                "tool": "mac_code",
                "note": "disassembly split at MacsBug names; trap names and literal strings annotated",
            },
            evidence="capstone m68k listing",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
        findings.append(decompile)
        from autopsy.domain.phases.causal import record_decompile_results

        record_decompile_results(context, [decompile])
    return findings
