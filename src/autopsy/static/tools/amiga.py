"""Static tools: the Amiga file family — ``amiga_iff`` / ``amiga_hunk`` / ``amiga_icon``.

A 1990s Amiga artwork is three formats in a trenchcoat, and none of them announce themselves by
extension (AmigaDOS never needed one). One 1994 installation's video side is 111 IFF ILBM frames, 124 HUNK
executables and 65 Workbench icons — all of which read as anonymous binary blobs without a walker.
Each tool answers what bytes can settle on their own, parse-never-execute, every read bounded:

  * ``amiga_iff``  — EA IFF 85 container. For ILBM the BitMapHeader gives width/height/planes and
    the CAMG viewport word gives the DISPLAY MODE (hires/lace/HAM/EHB). That is a fidelity fact a
    revival must hit: the same frames at the wrong mode are the wrong work. 8SVX gives the sample
    rate. AIFF/AIFC also use ``FORM`` and belong to the media tools, so they are left alone.
  * ``amiga_hunk`` — the AmigaDOS executable format (what PE is to Windows). Hunk inventory with
    code/data/bss sizes, plus the RESIDENT LIBRARY names the loader must satisfy — the dependency
    an emulation has to supply.
  * ``amiga_icon`` — a ``.info`` DiskObject. Carries the DEFAULT TOOL (which program opens this
    document) and the TOOLTYPES (its start-up parameters): the launch wiring of a Workbench setup,
    which exists nowhere else once the machine is gone.

Never raises into the pipeline: a truncated/garbage file degrades to ``[]`` or a single note.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.hardware_bus import bus_finding, bus_strings, catalog

_SRC_IFF = "amiga_iff (python IFF walker)"
_SRC_HUNK = "amiga_hunk (python hunk walker)"
_SRC_ICON = "amiga_icon (python DiskObject reader)"

#: Bound every read — an Amiga-era file is small; anything past this is not one of these formats.
_MAX_BYTES = 64 * 1024 * 1024
#: Chunk/block walk caps so a corrupt length field cannot spin the walk.
_MAX_CHUNKS = 4096
_MAX_HUNKS = 512
_MAX_TOOLTYPES = 256

# ---------------------------------------------------------------------------
# IFF (EA IFF 85)
# ---------------------------------------------------------------------------

#: FORM types this tool owns. AIFF/AIFC are IFF too but belong to the media/QuickTime tools.
_IFF_AMIGA_TYPES = {"ILBM", "PBM ", "8SVX", "ANIM", "SMUS", "ACBM"}

#: CAMG viewport bits that change what the image IS, not merely how it looks.
_CAMG_BITS = ((0x8000, "hires"), (0x0004, "lace"), (0x0800, "HAM"), (0x0080, "EHB"))


def _iff_chunks(data: bytes, start: int, end: int):
    """Yield ``(chunk_id, payload_offset, length)`` — big-endian length, odd lengths padded."""
    off, seen = start, 0
    while off + 8 <= end and seen < _MAX_CHUNKS:
        cid = data[off : off + 4].decode("latin-1", "replace")
        (ln,) = struct.unpack(">I", data[off + 4 : off + 8])
        if ln > end - off - 8:
            ln = end - off - 8  # truncated file: clamp rather than raise
        yield cid, off + 8, ln
        off += 8 + ln + (ln & 1)
        seen += 1


def _camg_modes(camg: int) -> list[str]:
    return [name for bit, name in _CAMG_BITS if camg & bit]


@register_tool(
    name="amiga_iff",
    phases=(1, 3),
    handles_ext=(".iff", ".ilbm", ".lbm", ".8svx", ".anim"),
    handles_magic=(b"FORM",),
    description="Amiga IFF reader: ILBM geometry + display mode, 8SVX sample rate.",
)
def amiga_iff(target: str, context: IntakeReport) -> list[Finding]:
    """Read an IFF FORM -> geometry / display mode / sample rate. Never raises."""
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if len(raw) < 12 or raw[:4] != b"FORM":
        return []
    form_type = raw[8:12].decode("latin-1", "replace")
    if form_type not in _IFF_AMIGA_TYPES:
        return []  # AIFF/AIFC and friends — another tool's business
    (form_len,) = struct.unpack(">I", raw[4:8])
    end = min(len(raw), 8 + form_len)
    name = path.name

    detail: dict[str, object] = {"from": name, "container": "iff", "form_type": form_type.strip()}
    chunk_ids: list[str] = []
    for cid, off, ln in _iff_chunks(raw, 12, end):
        chunk_ids.append(cid)
        if cid == "BMHD" and ln >= 20:
            w, h, _x, _y, planes, masking, comp, _pad, _tc, xa, ya, pw, ph = struct.unpack(
                ">HHhhBBBBHBBhh", raw[off : off + 20]
            )
            detail.update(
                width=w,
                height=h,
                planes=planes,
                colors=1 << planes if planes <= 8 else None,
                compression="byterun1" if comp == 1 else "none",
                masked=bool(masking),
                aspect=f"{xa}:{ya}",
                page=f"{pw}x{ph}",
            )
        elif cid == "CMAP":
            detail["palette_entries"] = ln // 3
        elif cid == "CAMG" and ln >= 4:
            (camg,) = struct.unpack(">I", raw[off : off + 4])
            detail["camg"] = hex(camg)
            detail["display_modes"] = _camg_modes(camg)
        elif cid == "VHDR" and ln >= 20:
            _o, _r, _c, rate, _n, _m, _v = struct.unpack(">IIIHBBI", raw[off : off + 20])
            detail["sample_rate_hz"] = rate
    detail["chunks"] = chunk_ids

    if form_type == "ILBM" and "width" in detail:
        modes = detail.get("display_modes")
        mode_txt = f", {'+'.join(modes)}" if isinstance(modes, list) and modes else ""
        summary = (
            f"{name}: Amiga IFF ILBM bitmap — {detail['width']}x{detail['height']}, "
            f"{detail['planes']} bitplane(s) / {detail.get('colors')} colours{mode_txt}"
        )
    elif form_type == "8SVX":
        summary = f"{name}: Amiga IFF 8SVX sample — {detail.get('sample_rate_hz', '?')} Hz"
    else:
        summary = f"{name}: Amiga IFF {form_type.strip()} ({len(chunk_ids)} chunk(s))"
    return [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=summary,
            detail=detail,
            evidence=f"IFF FORM {form_type.strip()}; chunks {'/'.join(chunk_ids[:6])}",
            source_tool=_SRC_IFF,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


# ---------------------------------------------------------------------------
# HUNK (AmigaDOS executable / object file)
# ---------------------------------------------------------------------------

_HUNK_HEADER = 0x3F3
_HUNK_UNIT = 0x3E7
_HUNK_TYPES = {
    0x3E7: "UNIT",
    0x3E8: "NAME",
    0x3E9: "CODE",
    0x3EA: "DATA",
    0x3EB: "BSS",
    0x3EC: "RELOC32",
    0x3EF: "EXT",
    0x3F0: "SYMBOL",
    0x3F1: "DEBUG",
    0x3F2: "END",
    0x3F5: "OVERLAY",
    0x3F6: "BREAK",
}


def _u32(raw: bytes, off: int) -> int:
    if off + 4 > len(raw):
        raise ValueError("truncated")
    (v,) = struct.unpack(">I", raw[off : off + 4])
    return v


def _hunk_strings(raw: bytes, off: int) -> tuple[list[str], int]:
    """A zero-terminated list of length-prefixed (in LONGWORDS) strings; returns (strings, offset)."""
    out: list[str] = []
    while len(out) < _MAX_HUNKS:
        n = _u32(raw, off)
        off += 4
        if n == 0:
            return out, off
        size = n * 4
        out.append(raw[off : off + size].rstrip(b"\x00").decode("latin-1", "replace"))
        off += size
    return out, off


@register_tool(
    name="amiga_hunk",
    phases=(1, 3),
    handles_ext=(),
    handles_magic=(b"\x00\x00\x03\xf3", b"\x00\x00\x03\xe7"),
    description="AmigaDOS HUNK reader: hunk inventory, sizes, and the libraries/devices it opens.",
)
def amiga_hunk(target: str, context: IntakeReport) -> list[Finding]:
    """Read a HUNK executable/object -> hunk inventory + library/device dependencies."""
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if not hunk_kind_of(raw[:_HEADER_SCAN]):
        return []  # no magic, or 00 00 03 F3 without a HUNK_HEADER behind it (a data collision)
    name = path.name
    try:
        parsed = _read_hunk(target)
    except Exception as exc:  # a corrupt container degrades to a note — never raises into the run
        return [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{name}: AmigaDOS HUNK file, container unreadable ({exc})",
                detail={"from": name, "container": "amiga-hunk", "status": "flagged"},
                evidence="HUNK magic present, amitools could not parse the container",
                source_tool=_SRC_HUNK,
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]
    if parsed is None:
        return []
    reader, blocks = parsed
    is_exe = raw[:4] == b"\x00\x00\x03\xf3"
    kind = "executable" if is_exe else "object/library unit"
    sizes = [
        int(h.get("size", 0))
        for h in reader.hunks
        if str(h.get("type_name", "")) in (*_HUNK_PAYLOAD_TYPES, "HUNK_BSS")
    ]
    payload = b"".join(
        bytes(h.get("data") or b"")
        for h in reader.hunks
        if str(h.get("type_name", "")) in _HUNK_PAYLOAD_TYPES
    )
    opened = _hunk_open_libraries(payload)
    devices = [n for n in opened if n.endswith(".device")]

    findings = [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"{name}: AmigaDOS HUNK {kind} (m68k) — {len(sizes)} hunk(s), "
            f"blocks {'/'.join(dict.fromkeys(blocks))}",
            detail={
                "from": name,
                "container": "amiga-hunk",
                "module_id": "amiga",
                "hunk_kind": kind,
                "arch": "m68k",
                "hunks": len(sizes),
                "blocks": blocks,
                "hunk_sizes_bytes": sizes,
                "opened_libraries": opened,
                "devices": devices,
                "via": "amitools-hunkreader",
            },
            evidence=f"HUNK magic {raw[:4].hex()}; blocks {'/'.join(dict.fromkeys(blocks))}",
            source_tool=_SRC_HUNK,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    if opened:
        # A *.device is the sharper signal: it names the PORT the program speaks through
        # (serial.device = the MIDI/serial wire to another machine, audio.device = sound).
        dev_txt = f" — device(s): {', '.join(devices)}" if devices else ""
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: opens {len(opened)} AmigaOS library/-ies: "
                f"{', '.join(opened[:6])}{dev_txt}",
                detail={
                    "from": name,
                    "module_id": "amiga",
                    "signal": "amiga-libraries",
                    "libraries": opened,
                    "devices": devices,
                    "note": "resolved at run time via OpenLibrary — an emulation must supply all "
                    "of them; a *.device names the hardware port the program speaks through",
                },
                evidence="OpenLibrary name strings in the code/data hunks",
                source_tool=_SRC_HUNK,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    findings.extend(_hardware_findings(target, name, devices, payload))
    return findings


def _hardware_findings(
    target: str, name: str, devices: list[str], payload: bytes = b""
) -> list[Finding]:
    """One ``hardware`` finding per catalogued bus a ``*.device`` opens (serial.device -> serial).

    A catalogued device on that bus is named when its signature is in the program (``MIDI`` in a
    program that opens ``serial.device`` = a MIDI interface on the serial port).
    """
    cat = catalog()
    out = []
    for bus, spec in cat["buses"].items():
        for dev in spec.get("amiga_devices", []):
            if dev not in devices:
                continue
            on_bus = [
                d["id"]
                for d in cat["devices"]
                if d["bus"] == bus and any(s.encode() in payload for s in d.get("strings", []))
            ]
            out.append(
                bus_finding(
                    target,
                    name,
                    bus,
                    "amiga",
                    f"opens {dev}",
                    Confidence.HIGH,
                    devices=on_bus,
                    extra={"device_strings": bus_strings(payload, bus)},
                )
            )
    return out


#: AmigaDOS resolves a shared library at RUN time via OpenLibrary("name.library") — the name is a
#: plain string in the code/data payload, NOT in the header's resident-library list (which names
#: what the LOADER must supply and is empty in practice). ``amitools`` parses the container; the
#: names inside the payload are ours to mine, and they are what a revival must satisfy:
#: ``serial.device`` in a MIDI module is the wire to another machine.
_HUNK_LIB_RE = re.compile(rb"[a-z][a-z0-9_.-]{2,30}\.(?:library|device|resource)")
#: Cap the payload mined for names — recon, not exhaustive extraction.
_MAX_LIB_SCAN = 4 * 1024 * 1024
#: Payload block types worth scanning (BSS has no bytes on disk).
_HUNK_PAYLOAD_TYPES = ("HUNK_CODE", "HUNK_DATA")


#: The AmigaOS system libraries/devices — a documented, finite set (Amiga ROM Kernel Reference
#: Manuals), not a guess about this artwork. Needed because a name sits in the payload right behind
#: machine code: ``serial.device`` is preceded by the bytes ``XON]Nu``, whose trailing ``u`` reads as
#: part of the name and yields the phantom ``userial.device``. Matching a known base name says where
#: the string really starts; anything unknown is only taken when a non-printable byte precedes it.
_AMIGA_SYSTEM_NAMES = frozenset(
    {
        # libraries
        "asl",
        "battclock",
        "battmem",
        "bullet",
        "colorwheel",
        "commodities",
        "console",
        "datatypes",
        "diskfont",
        "dos",
        "exec",
        "expansion",
        "gadtools",
        "graphics",
        "icon",
        "iffparse",
        "intuition",
        "keymap",
        "layers",
        "locale",
        "lowlevel",
        "mathffp",
        "mathieeedoubbas",
        "mathtrans",
        "misc",
        "nonvolatile",
        "potgo",
        "rexxsyslib",
        "utility",
        "version",
        "workbench",
        # devices
        "audio",
        "clipboard",
        "gameport",
        "input",
        "keyboard",
        "mfm",
        "narrator",
        "parallel",
        "printer",
        "ramdrive",
        "scsi",
        "serial",
        "timer",
        "trackdisk",
    }
)


def _hunk_open_libraries(payload: bytes) -> list[str]:
    """The ``*.library`` / ``*.device`` / ``*.resource`` names a hunk payload references.

    Two acceptance rules, because a name in a payload has no length prefix to anchor it:
      * the base name is a documented AmigaOS one -> take it, wherever the match started;
      * otherwise (a third-party library) -> only when a NON-printable byte precedes it, so a run
        of machine code cannot donate its trailing letters to the name.
    """
    seen: dict[str, None] = {}
    for m in _HUNK_LIB_RE.finditer(payload[:_MAX_LIB_SCAN]):
        text = m.group().decode("latin-1")
        base, _, suffix = text.rpartition(".")
        tail = base.split(".")[-1]
        # A documented base name may sit at the END of the match because the bytes in front of the
        # string are machine code whose trailing letters the regex swallowed ("XON]Nu" + "serial"
        # matches as "userial"). Trim to the longest known name the match ends with.
        known = next(
            (n for n in sorted(_AMIGA_SYSTEM_NAMES, key=len, reverse=True) if tail.endswith(n)),
            None,
        )
        if known:
            seen.setdefault(f"{known}.{suffix}", None)
            continue
        start = m.start()
        if start == 0 or not (0x20 <= payload[start - 1] < 0x7F):
            seen.setdefault(text, None)
    return list(seen)


#: Load base for the relocated m68k image (see :func:`hunk_relocated_image`). Any non-zero,
#: page-aligned address does — AmigaDOS itself places hunks wherever memory allows, so the value is
#: arbitrary; it only has to be CONSISTENT so the RELOC32 fixups resolve inside the produced image.
HUNK_LOAD_BASE = 0x00021000


def hunk_kind(target: str | Path) -> str:
    """``'executable'`` / ``'object'`` / ``''`` — which AmigaDOS HUNK container ``target`` carries.

    AmigaDOS files carry no extension, so the leading bytes are the ONLY dispatch signal. Shared by
    the run-graph's role classifier (an extension-less HUNK program seeds as a DATA node and would
    never reach a decompiler), the m68k deep-reader and the runtime dispatcher, so all agree on what
    a HUNK file is.
    """
    try:
        with open(target, "rb") as fh:
            head = fh.read(_HEADER_SCAN)
    except OSError:
        return ""
    return hunk_kind_of(head)


#: How much of a file the HUNK_HEADER check reads: the resident-library list + the hunk size table.
_HEADER_SCAN = 64 * 1024
#: The block types the FIRST hunk after a HUNK_HEADER can open with (memory flags masked off).
#: HUNK_DEBUG: SAS/C executables carry a debug block right after the size table (amitools reads it).
_FIRST_HUNK_TYPES = frozenset({0x3E8, 0x3E9, 0x3EA, 0x3EB, 0x3F1})


def _valid_hunk_header(head: bytes) -> bool:
    """Whether ``head`` is a STRUCTURALLY valid HUNK_HEADER, not just its four magic bytes.

    ``00 00 03 F3`` alone is any big-endian 1011 — a Mac/PC data file can open with it. The loader
    format after it is strict: a zero-terminated resident-library name list, then table size / first
    / last hunk (first <= last < table size), one size longword per hunk (memory flags in the top
    two bits, 11 = an extra attribute longword follows), and the first hunk block (NAME/CODE/DATA/
    BSS, or a SAS/C DEBUG block). Everything must fit inside ``head``.
    """
    try:
        off, names = 4, 0
        while (n := _u32(head, off)) != 0:
            names += 1
            if names > 64 or n > 256:
                return False
            off += 4 + n * 4
        off += 4
        table, first, last = _u32(head, off), _u32(head, off + 4), _u32(head, off + 8)
        if not (0 < table <= _MAX_HUNKS and first <= last < table):
            return False
        off += 12
        for _ in range(last - first + 1):
            size = _u32(head, off)
            off += 8 if size >> 30 == 3 else 4
        return _u32(head, off) & 0x3FFFFFFF in _FIRST_HUNK_TYPES
    except ValueError:  # truncated — the header ran past the bytes we hold
        return False


def hunk_kind_of(head: bytes) -> str:
    """:func:`hunk_kind` over bytes already read (an executable needs a valid HUNK_HEADER)."""
    if head[:4] == b"\x00\x00\x03\xf3":
        return "executable" if _valid_hunk_header(head) else ""
    return "object" if head[:4] == b"\x00\x00\x03\xe7" else ""


def is_amiga_head(head: bytes) -> bool:
    """Whether ``head`` carries REAL Amiga evidence, beyond a bare signature collision.

    The runtime dispatcher's gate for the ``amiga`` module: a structurally valid HUNK container, an
    IFF ``FORM`` whose type is Amiga media (``FORM....AIFF`` is Apple/SGI audio, the common case on a
    Mac disc), a Workbench DiskObject, or a disk image's AmigaDOS boot block (``DOS`` + a 0-7 flag
    byte) / Rigid Disk Block.
    """
    if hunk_kind_of(head):
        return True
    if head[:4] == b"FORM":
        return head[8:12].decode("latin-1") in _IFF_AMIGA_TYPES
    if head[:4] == _ICON_MAGIC + b"\x00\x01":
        return len(head) >= _DISKOBJECT_LEN
    if head[:3] == b"DOS":
        return len(head) > 3 and head[3] <= 7
    return head[:4] == b"RDSK"


def hunk_relocated_image(target: str) -> tuple[bytes, list[dict[str, object]]]:
    """Segments RELOCATED into one contiguous m68k memory image -> ``(image, segment layout)``.

    AmigaDOS scatters hunks across memory and patches cross-hunk pointers at LOAD time (the RELOC32
    blocks), so the bytes on disk are not what the CPU ever executes: every intra-program address is
    still a placeholder. A disassembler fed the raw file therefore reads the program's own pointers
    as garbage. ``amitools`` applies the fixups for a chosen layout; laying the segments back-to-back
    from :data:`HUNK_LOAD_BASE` yields one image whose internal pointers are correct — the shape a
    decompiler can actually reason about.

    ``segment layout`` records type/size/address per segment so a caller can say WHERE something sits.
    Raises on an unreadable container (the caller degrades to a note).
    """
    from amitools.binfmt.hunk.BinFmtHunk import BinFmtHunk  # seam: the amiga adapter
    from amitools.binfmt.Relocate import Relocate

    img = BinFmtHunk().load_image(target)
    rel = Relocate(img)
    addrs = rel.get_seq_addrs(HUNK_LOAD_BASE)
    # relocate(), NOT relocate_one_block(): the latter passes its running byte offset in the argument
    # slot _copy_data reads the ADDRESS LIST from, so every segment is copied to offset 0 and each
    # overwrites the previous one. The per-segment buffers here are contiguous by construction
    # (get_seq_addrs with no padding), so joining them reproduces the intended single block.
    datas = rel.relocate(addrs)
    segments: list[dict[str, object]] = [
        {"type": seg.get_type_name(), "size": seg.size, "vaddr": hex(addr)}
        for seg, addr in zip(img.get_segments(), addrs, strict=False)
    ]
    return b"".join(bytes(d) for d in datas), segments


def _read_hunk(target: str) -> tuple[Any, list[str]] | None:
    """Parse with ``amitools`` (the reference implementation) -> (reader, block type names).

    Rolling our own hunk walk duplicated a maintained, dependency-free library and knew fewer block
    types (it stopped at HUNK_ABSRELOC32). ``amitools`` owns the container; this module owns the
    conservation question asked of it.
    """
    from amitools.binfmt.hunk.HunkReader import (
        HunkReader,  # seam: the amiga adapter
    )

    reader = HunkReader()
    with open(target, "rb") as fh:
        reader.read_file_obj(target, fh)
    hunks = list(getattr(reader, "hunks", []) or [])
    if not hunks:
        return None
    return reader, [str(h.get("type_name", "?")) for h in hunks]


# ---------------------------------------------------------------------------
# .info (Workbench DiskObject)
# ---------------------------------------------------------------------------

_ICON_MAGIC = b"\xe3\x10"
#: DiskObject is 78 bytes: magic(2) version(2) gadget(44) type(1) pad(1) defaultTool(4)
#: toolTypes(4) currentX(4) currentY(4) drawerData(4) toolWindow(4) stackSize(4).
_DISKOBJECT_LEN = 78
_ICON_TYPES = {
    1: "disk",
    2: "drawer",
    3: "tool",
    4: "project",
    5: "trashcan",
    6: "device",
    7: "kickstart",
    8: "appicon",
}


@register_tool(
    name="amiga_icon",
    phases=(1, 3),
    handles_ext=(".info",),
    handles_magic=(_ICON_MAGIC,),
    description="Amiga .info reader: icon type, default tool, tooltypes (Workbench launch wiring).",
)
def amiga_icon(target: str, context: IntakeReport) -> list[Finding]:
    """Read a Workbench DiskObject -> icon type, default tool, tooltypes. Never raises."""
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if len(raw) < _DISKOBJECT_LEN or raw[:2] != _ICON_MAGIC:
        return []
    name = path.name
    (version,) = struct.unpack(">H", raw[2:4])
    icon_type = _ICON_TYPES.get(raw[48], f"type-{raw[48]}")
    (stack,) = struct.unpack(">I", raw[74:78])
    has_default_tool = bool(struct.unpack(">I", raw[50:54])[0])
    has_tooltypes = bool(struct.unpack(">I", raw[54:58])[0])

    # The pointer fields are in-core addresses, meaningless on disk; the real strings sit AFTER the
    # icon bitmaps, so the images must be measured to reach them. Guessing instead (scanning the tail
    # for printable runs) reads planar pixel data as text and invents default tools like "UUUUUP".
    default_tool, tooltypes = _icon_strings(raw, raw[48], has_default_tool, has_tooltypes)

    detail: dict[str, object] = {
        "from": name,
        "container": "amiga-icon",
        "module_id": "amiga",
        "icon_type": icon_type,
        "version": version,
        "stack_size": stack,
        "default_tool": default_tool,
        "tooltypes": tooltypes[:_MAX_TOOLTYPES],
    }
    tool_txt = f", opened by '{default_tool}'" if default_tool else ""
    tt_txt = f", {len(tooltypes)} tooltype(s)" if tooltypes else ""
    findings = [
        Finding(
            kind="content-type",
            layer=Layer.GUEST,
            summary=f"{name}: Amiga Workbench icon ({icon_type}){tool_txt}{tt_txt}",
            detail=detail,
            evidence=f"DiskObject magic 0xe310, version {version}, type {icon_type}",
            source_tool=_SRC_ICON,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    if default_tool:
        # The launch wiring: this document is opened by that program. Emitted as a file-reference so
        # the run-graph links icon -> tool instead of leaving both as orphan members.
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} is opened by '{default_tool}' (Workbench default tool)",
                detail={
                    "from": name,
                    "references": [default_tool],
                    "module_id": "amiga",
                    "via": "diskobject-default-tool",
                },
                evidence="DiskObject DefaultTool string",
                source_tool=_SRC_ICON,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return findings


def _icon_image_len(raw: bytes, off: int) -> int:
    """Bytes consumed by one ``struct Image`` (20-byte header + planar data), 0 if unreadable.

    Image is LeftEdge/TopEdge/Width/Height/Depth (5 WORDs), ImageData ptr, PlanePick, PlaneOnOff,
    NextImage ptr = 20 bytes; the bitmap that follows is word-aligned rows x height x depth.
    """
    if off + 20 > len(raw):
        return 0
    _l, _t, w, h, depth = struct.unpack(">HHHHH", raw[off : off + 10])
    row_bytes = ((w + 15) // 16) * 2
    return 20 + row_bytes * h * depth


def _icon_bstr(raw: bytes, off: int) -> tuple[str | None, int]:
    """A DiskObject string: 4-byte length (INCLUDING the NUL) then the bytes. -> (text, new_off)."""
    if off + 4 > len(raw):
        return None, off
    (ln,) = struct.unpack(">I", raw[off : off + 4])
    off += 4
    if ln == 0 or off + ln > len(raw) or ln > 4096:
        return None, off
    return raw[off : off + ln].rstrip(b"\x00").decode("latin-1", "replace"), off + ln


def _icon_strings(
    raw: bytes, obj_type: int, has_default_tool: bool, has_tooltypes: bool
) -> tuple[str | None, list[str]]:
    """Walk past DrawerData and the icon images to the DefaultTool + ToolTypes strings."""
    off = _DISKOBJECT_LEN
    # A drawer/disk/trashcan icon carries a 56-byte DrawerData block before the images.
    if obj_type in (1, 2, 5):
        off += 56
    for _ in range(2):  # normal image, then the optional selected-state image
        step = _icon_image_len(raw, off)
        if step == 0:
            break
        # NextImage lives in the image HEADER (offset 16), not after the bitmap — reading it from
        # the tail of the pixel data instead treats plane bytes as a pointer and stops the walk early.
        has_next = off + 20 <= len(raw) and struct.unpack(">I", raw[off + 16 : off + 20])[0] != 0
        off += step
        if not has_next:
            break
    default_tool = None
    if has_default_tool:
        default_tool, off = _icon_bstr(raw, off)
    tooltypes: list[str] = []
    if has_tooltypes and off + 4 <= len(raw):
        (count,) = struct.unpack(">I", raw[off : off + 4])
        off += 4
        # stored as (n+1) * 4 — the array is NULL-terminated in core
        n = max(0, count // 4 - 1)
        for _ in range(min(n, _MAX_TOOLTYPES)):
            text, off = _icon_bstr(raw, off)
            if text is None:
                break
            if text:  # a NULL slot in the array reads back as an empty string — not a tooltype
                tooltypes.append(text)
    return default_tool, tooltypes
