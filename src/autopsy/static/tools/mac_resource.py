"""Static tool: ``mac_resource`` — classic Mac resource-fork / MacBinary / AppleDouble parse.

Complements ``unpack`` (which only DETECTS fork carriers and flags them so they are never
silently flattened — DESIGN §9.1) by actually PARSING them: locate the resource fork inside
whichever carrier wraps it (AppleDouble sidecar, AppleSingle, MacBinary I/II, or a bare raw
``.rsrc`` file), walk its resource-type list, and turn the set of resource types present into a
conservation verdict — 68k vs PowerPC, application vs HyperCard stack, type/creator codes.

This is the deterministic half of the ``classic_mac`` runtime-catalog module (DESIGN §4 catalog,
``runtime-catalog.yaml`` id ``classic_mac``): PRONOM is largely blind on classic-Mac formats, so
the byte-level carrier + resource-type parse IS the ground truth here. Pure ``stdlib struct``,
bounded/guarded (a corrupt or hostile artifact is degraded to a ``note`` Finding, never fatal —
same discipline as ``java_fingerprint``). BinHex (``.hqx``) is ASCII-armored and NOT decoded here;
that is the ``.sit``/``.hqx`` unpack gap, handled separately by a ``unar``/BinHex decode step.
"""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

_SRC = "mac_resource (python/struct)"

#: Hard read cap — classic-Mac carriers (resource forks, MacBinary headers) are small; this guards
#: against a maliciously huge file being pulled fully into memory (same discipline as
#: java_fingerprint's zip-bomb guard, applied to the whole-file read here).
_MAX_READ = 16 * 1024 * 1024  # 16 MiB

#: Carrier magic bytes (DESIGN runtime-catalog.yaml id classic_mac).
_APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
_APPLESINGLE_MAGIC = b"\x00\x05\x16\x00"
_BINHEX_MAGIC = b"(This file must be converted with BinHex"

#: Resource types that decide the conservation verdict.
_TYPE_CODE = "CODE"  # 68k application code
_TYPE_CFRG = "cfrg"  # PowerPC code fragment
_TYPE_STAK = "STAK"  # HyperCard stack
_CREATOR_WILD = "WILD"  # HyperCard creator code
#: A Max/MSP EXTERNAL carries its 68k code in ``CCOD``, not ``CODE`` — a plug-in loaded by the Max
#: application rather than launched by the Finder. Without this the authored externals of a Max
#: artwork (the objects the artist wrote) all report arch=unknown, which is exactly the file set
#: whose architecture decides what an emulation has to be.
_TYPE_CCOD = "CCOD"  # Max external code resource (68k)
_TYPE_MAXL = "mAxL"  # Max external marker resource (sits beside CCOD)
#: HyperStudio: stack type/creator (case-sensitive — HyperCard is ``STAK``/``WILD``) and the
#: New Button Action code resource a stack embeds in its resource fork (68k code behind a BRA.S).
_TYPE_STAK_HS = "Stak"
_CREATOR_HSTU = "HSTU"
_TYPE_NBAS = "NBAs"


# ---------------------------------------------------------------------------
# Small shared helpers.
# ---------------------------------------------------------------------------


def _decode_4cc(raw: bytes) -> str:
    """Decode a 4-byte OSType (type/creator code) — classic Mac text is MacRoman."""
    try:
        return raw.decode("mac_roman")
    except (UnicodeDecodeError, LookupError):
        return raw.decode("latin-1", errors="replace")


def _pad128(n: int) -> int:
    """Round ``n`` up to the next 128-byte boundary (MacBinary fork padding)."""
    return ((n + 127) // 128) * 128


# ---------------------------------------------------------------------------
# Raw resource fork — the thing every carrier eventually hands us.
# ---------------------------------------------------------------------------


#: 68k instruction shapes that open a code resource. ``4E 56`` is ``LINK A6,#d`` — the classic
#: 68000 function prologue, first thing in a CCOD body. ``60 xx`` is ``BRA.S`` — a short branch,
#: which is how an ``mAxL`` external jumps over its own ASCII signature to reach its entry code.
_M68K_PROLOGUE = b"\x4e\x56"
_M68K_SHORT_BRANCH = 0x60


def _resource_body(data: bytes, want: str, cap: int = 64, rid: int | None = None) -> bytes:
    """The first ``cap`` bytes of the first resource of type ``want`` (of ID ``rid`` when given) —
    b"" if there is none.

    Reads the resource DATA, not just the type list, because for a Max external the architecture is
    written in the instruction stream and nowhere else: the type name says "this is external code",
    the first opcode says which processor it is for.
    """
    found = resources(data, want, cap, limit=1, rid=rid)
    return found[0][1] if found else b""


def resources(
    data: bytes, want: str, cap: int = _MAX_READ, limit: int = 4096, rid: int | None = None
) -> list[tuple[int, bytes]]:
    """Every resource of type ``want`` in a bare resource fork -> ``[(id, first cap bytes of body)]``.

    Only ID ``rid`` when given — matched on the reference entry before any body is read, so the
    limit and byte budget count matches only. At most ``limit`` resources, and no more body bytes
    in all than the fork itself holds (hostile references all aimed at one large body cannot
    multiply it); a reference or body that falls outside ``data`` (truncated or hostile fork) is
    skipped, never raised."""
    out: list[tuple[int, bytes]] = []
    budget = len(data)
    if len(data) < 16:
        return out
    data_offset, map_offset, _dl, _ml = struct.unpack_from(">4I", data, 0)
    if map_offset + 28 > len(data):
        return out
    type_list_offset, _n = struct.unpack_from(">HH", data, map_offset + 24)
    type_list_start = map_offset + type_list_offset
    if type_list_start + 2 > len(data):
        return out
    (raw_count,) = struct.unpack_from(">H", data, type_list_start)
    num_types = 0 if raw_count == 0xFFFF else min(raw_count + 1, 4096)
    # References visited in all, capped at what the fork can physically hold: a hostile type list
    # repeating one type over the same reference list cannot multiply the walk.
    scan = len(data) // 12
    for i in range(num_types):
        entry = type_list_start + 2 + i * 8
        if entry + 8 > len(data):
            break
        if _decode_4cc(data[entry : entry + 4]) != want:
            continue
        count_minus_1, ref_list_offset = struct.unpack_from(">HH", data, entry + 4)
        for k in range(count_minus_1 + 1):
            scan -= 1
            if len(out) >= limit or scan < 0:
                return out
            # Reference entry: id(2) nameOffset(2) attrs(1) dataOffset(3) handle(4).
            ref = type_list_start + ref_list_offset + 12 * k
            if ref + 12 > len(data):
                break
            (res_id,) = struct.unpack_from(">h", data, ref)
            if rid is not None and res_id != rid:
                continue
            (hi, lo) = struct.unpack_from(">BH", data, ref + 5)
            body = data_offset + (hi << 16 | lo)
            if body + 4 > len(data):
                continue
            (length,) = struct.unpack_from(">I", data, body)
            chunk = data[body + 4 : body + 4 + min(length, cap)]
            budget -= len(chunk)
            if budget < 0:
                return out
            out.append((res_id, chunk))
    return out


#: Sound Manager sound-header encodings (byte 20 of the header a ``snd `` resource's bufferCmd points at).
_SND_ENCODINGS = {0x00: "standard", 0xFF: "extended", 0xFE: "compressed"}


def sound_header(body: bytes) -> dict[str, object] | None:
    """What a ``snd `` resource holds: its sampled-sound header -> encoding, rate, bits, channels,
    frames, duration. ``None`` when it carries no sampled sound (a synth-only or garbled resource).

    Format 1 = u16 format, u16 n data formats (6 bytes each), commands; format 2 = u16 format, u16
    refCount, commands. Each command is [u16 cmd][u16 param1][u32 param2]; a soundCmd/bufferCmd
    (0x50/0x51, high bit = "param2 is an offset into this resource") points at the sound header:
    u32 samplePtr, u32 length (standard) or channels, Fixed sampleRate, u32 loopStart, u32 loopEnd,
    u8 encode, u8 baseFrequency; extended/compressed headers add u32 numFrames @22 and sampleSize
    @48 (extended) / compression 4cc @40 + sampleSize @62 (compressed). Inside Macintosh: Sound,
    chapter 2."""
    try:
        (fmt,) = struct.unpack_from(">H", body, 0)
        if fmt == 1:
            (n_formats,) = struct.unpack_from(">H", body, 2)
            pos = 4 + 6 * n_formats
        elif fmt == 2:
            pos = 4
        else:
            return None
        (n_cmds,) = struct.unpack_from(">H", body, pos)
        hdr = None
        for i in range(min(n_cmds, 64)):
            cmd, _p1, p2 = struct.unpack_from(">HHI", body, pos + 2 + 8 * i)
            if cmd & 0x7FFF in (0x50, 0x51):
                hdr = p2
                break
        if hdr is None:
            return None
        _ptr, length, rate_fixed, _ls, _le, encode = struct.unpack_from(">IIIIIB", body, hdr)
        encoding = _SND_ENCODINGS.get(encode)
        if encoding is None:
            return None
        rate = rate_fixed / 65536
        out: dict[str, object] = {"encoding": encoding, "sample_rate": round(rate, 3)}
        frames = length
        if encode == 0x00:
            out.update(channels=1, bits=8)
        else:
            (frames,) = struct.unpack_from(">I", body, hdr + 22)
            out["channels"] = length
            if encode == 0xFF:
                out["bits"] = struct.unpack_from(">H", body, hdr + 48)[0]
            else:
                out["compression"] = _decode_4cc(body[hdr + 40 : hdr + 44])
                out["bits"] = struct.unpack_from(">H", body, hdr + 62)[0]
        out["frames"] = frames
        if rate and encode != 0xFE:  # a compressed header counts packets, not sample frames
            out["duration_s"] = round(frames / rate, 3)
        return out
    except struct.error:
        return None


def _resource_names(data: bytes, want: str) -> list[str]:
    """The NAMES of every resource of type ``want`` (resource-map name list), unnamed ones skipped.

    A HyperStudio stack names each embedded New Button Action resource after the NBA itself
    ("HideCursor", "Quit") — which NBAs a stack needs is read here, not guessed."""
    try:
        _do, map_offset, _dl, _ml = struct.unpack_from(">4I", data, 0)
        type_list_offset, name_list_offset = struct.unpack_from(">HH", data, map_offset + 24)
        start = map_offset + type_list_offset
        (raw_count,) = struct.unpack_from(">H", data, start)
        names: list[str] = []
        for i in range(0 if raw_count == 0xFFFF else min(raw_count + 1, 4096)):
            entry = start + 2 + i * 8
            if _decode_4cc(data[entry : entry + 4]) != want:
                continue
            count_minus_1, ref_list_offset = struct.unpack_from(">HH", data, entry + 4)
            for j in range(min(count_minus_1 + 1, 1024)):
                (name_off,) = struct.unpack_from(">H", data, start + ref_list_offset + j * 12 + 2)
                if name_off == 0xFFFF:
                    continue
                at = map_offset + name_list_offset + name_off
                name = data[at + 1 : at + 1 + data[at]].decode("mac_roman")
                if name and name not in names:
                    names.append(name)
        return names
    except (struct.error, IndexError):
        return []


def _m68k_code(body: bytes) -> bool:
    """Whether a code-resource body starts with 68k instructions."""
    if len(body) < 6:
        return False
    if body[:2] == _M68K_PROLOGUE or body[4:6] == _M68K_PROLOGUE:
        return True  # LINK A6 at the start, or behind a 4-byte header
    return body[0] == _M68K_SHORT_BRANCH


def _parse_resource_fork(data: bytes) -> list[str]:
    """Walk a raw resource fork's type list -> the resource-type 4CCs present.

    Header = 4 big-endian u32: dataOffset, mapOffset, dataLength, mapLength. At ``mapOffset`` a
    fixed 28-byte block (16-byte reserved header copy + 4-byte next-map handle + 2-byte
    fileRefNum + 2-byte attributes + u16 typeListOffset + u16 nameListOffset) precedes the type
    list itself: u16 (count-1) then, per type, ``[4cc type][u16 count-1][u16 refListOffset]``.
    Bounded/guarded — a truncated or hostile fork raises ``ValueError``/``struct.error``, which
    every caller catches (never fatal to the pass).
    """
    if len(data) < 16:
        raise ValueError("resource fork shorter than the 16-byte header")
    _data_offset, map_offset, _data_length, _map_length = struct.unpack_from(">4I", data, 0)
    if map_offset < 0 or map_offset + 28 > len(data):
        raise ValueError("resource map offset out of bounds")
    type_list_offset, _name_list_offset = struct.unpack_from(">HH", data, map_offset + 24)
    type_list_start = map_offset + type_list_offset
    if type_list_start < 0 or type_list_start + 2 > len(data):
        raise ValueError("type-list offset out of bounds")
    (raw_count,) = struct.unpack_from(">H", data, type_list_start)
    num_types = 0 if raw_count == 0xFFFF else raw_count + 1
    num_types = min(num_types, 4096)  # sanity cap — a real resource fork never has this many types

    types: list[str] = []
    for i in range(num_types):
        entry_off = type_list_start + 2 + i * 8
        if entry_off + 8 > len(data):
            break  # truncated type list — return what we found rather than raising
        types.append(_decode_4cc(data[entry_off : entry_off + 4]))
    return types


# ---------------------------------------------------------------------------
# Carrier: AppleDouble / AppleSingle.
# ---------------------------------------------------------------------------


def appledouble_rsrc_len(head: bytes) -> int | None:
    """Resource-fork length an AppleDouble/AppleSingle header DECLARES (``head`` = the file's first
    bytes; 26 + 12 per entry suffice), ``0`` for a FinderInfo-only sidecar, ``None`` if ``head`` is
    no such header. Only a non-zero fork is classic-Mac evidence: modern macOS writes FinderInfo
    (type/creator) for any file, a resource fork only for classic resources."""
    if head[:4] not in (_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC) or len(head) < 26:
        return None
    (num_entries,) = struct.unpack_from(">H", head, 24)
    try:
        for i in range(num_entries):
            entry_id, _offset, length = struct.unpack_from(">III", head, 26 + i * 12)
            if entry_id == 2:
                return int(length)
    except struct.error:
        return None  # entry table cut short
    return 0


def appledouble_finder_info(data: bytes) -> bytes:
    """The 32-byte FinderInfo entry (id 9) of an AppleDouble/AppleSingle carrier, b"" if absent."""
    if data[:4] not in (_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC) or len(data) < 26:
        return b""
    for i in range(min(struct.unpack_from(">H", data, 24)[0], 64)):
        if 26 + i * 12 + 12 > len(data):
            break
        entry_id, offset, length = struct.unpack_from(">III", data, 26 + i * 12)
        if entry_id == 9:
            return data[offset : offset + min(length, 32)]
    return b""


def finder_type(path: str) -> str | None:
    """The Finder file type of ``path`` from the AppleDouble ``._name`` sidecar beside it — ``None``
    when there is no sidecar or no FinderInfo entry. Reads only the header and the 4 type bytes, so
    it is cheap enough to ask for every member when routing tools."""
    p = Path(path)
    try:
        with p.with_name("._" + p.name).open("rb") as fh:
            head = fh.read(26)
            if head[:4] not in (_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC) or len(head) < 26:
                return None
            (num,) = struct.unpack_from(">H", head, 24)
            table = fh.read(12 * min(num, 64))
            for i in range(len(table) // 12):
                entry_id, offset, length = struct.unpack_from(">III", table, i * 12)
                if entry_id == 9 and length >= 4:
                    fh.seek(offset)
                    return _decode_4cc(fh.read(4))
    except OSError:
        return None
    return None


def _fill_from_apple_double_single(data: bytes, result: dict[str, object]) -> bytes:
    """AppleDouble/AppleSingle header: u32 magic, u32 version, 16-byte filler, u16 entry-count,
    then ``[u32 entryID][u32 offset][u32 length]`` per entry. entryID 2 = resource fork, 9 =
    Finder info (4-byte type + 4-byte creator at its start). Returns the bare resource fork.
    """
    if len(data) < 26:
        result["note"] = "AppleDouble/AppleSingle header truncated (< 26 bytes)"
        return b""
    (num_entries,) = struct.unpack_from(">H", data, 24)
    num_entries = min(num_entries, 64)  # sanity cap
    resource_bytes: bytes | None = None
    declared = 0  # resource-fork length the header CLAIMS (the bytes may be cut short)
    finder_info = False
    for i in range(num_entries):
        off = 26 + i * 12
        if off + 12 > len(data):
            break
        entry_id, entry_offset, entry_length = struct.unpack_from(">III", data, off)
        if entry_id == 9 and entry_offset + 8 <= len(data):  # Finder info
            result["type_code"] = _decode_4cc(data[entry_offset : entry_offset + 4])
            result["creator_code"] = _decode_4cc(data[entry_offset + 4 : entry_offset + 8])
            finder_info = any(data[entry_offset : entry_offset + 8])
        elif entry_id == 2:  # resource fork
            resource_bytes = data[entry_offset : entry_offset + entry_length]
            declared = entry_length
    result["has_resource_fork"] = declared > 0
    if declared and len(resource_bytes or b"") < declared:
        # Truncated carrier, a hostile header, or a fork beyond the read cap: say so — never read a
        # declared-but-missing fork as "no fork".
        result["note"] = (
            f"resource fork declared {declared} byte(s) but only {len(resource_bytes or b'')} "
            f"readable (truncated or over the {_MAX_READ}-byte read cap)"
        )
    elif resource_bytes:
        try:
            result["resource_types"] = _parse_resource_fork(resource_bytes)
        except (ValueError, struct.error) as exc:
            result["note"] = f"resource-fork entry located but unparseable ({exc})"
    elif not finder_info:  # a type/creator-only sidecar (a PICT, a stack document) is complete
        result["note"] = "no resource-fork entry (id=2) in AppleDouble/AppleSingle"
    return resource_bytes or b""


# ---------------------------------------------------------------------------
# Carrier: MacBinary (I/II).
# ---------------------------------------------------------------------------


def _looks_like_macbinary(data: bytes) -> bool:
    """128-byte header heuristic: byte0==0, byte1=filename length (1..63), byte74==0."""
    return len(data) >= 128 and data[0] == 0x00 and 1 <= data[1] <= 63 and data[74] == 0x00


def _fill_from_macbinary(data: bytes, result: dict[str, object]) -> bytes:
    """type @65:69, creator @69:73, data-fork length (u32 BE) @83, resource-fork length @87.
    The resource fork starts after the (128-padded) data fork, itself following the 128-byte
    header. byte[122] >= 0x81 marks MacBinary II (recorded for information, not required).
    """
    result["type_code"] = _decode_4cc(data[65:69])
    result["creator_code"] = _decode_4cc(data[69:73])
    result["macbinary_version"] = "II" if len(data) > 122 and data[122] >= 0x81 else "I"
    (data_len,) = struct.unpack_from(">I", data, 83)
    (res_len,) = struct.unpack_from(">I", data, 87)
    resource_start = 128 + _pad128(data_len)
    resource_bytes = data[resource_start : resource_start + res_len]
    if resource_bytes:
        try:
            result["resource_types"] = _parse_resource_fork(resource_bytes)
        except (ValueError, struct.error) as exc:
            result["note"] = f"resource fork located but unparseable ({exc})"
    else:
        result["note"] = "MacBinary header parsed but no resource-fork bytes present"
    return resource_bytes


# ---------------------------------------------------------------------------
# Carrier dispatch + verdict derivation.
# ---------------------------------------------------------------------------


def _new_result() -> dict[str, object]:
    return {
        "carrier": "unknown",
        "arch": "unknown",
        "kind": "unknown",
        "type_code": None,
        "creator_code": None,
        "resource_types": [],
        "note": None,
    }


def _analyze(data: bytes) -> dict[str, object]:
    """Detect the carrier from magic bytes, parse it, derive arch/kind. Never raises."""
    result = _new_result()
    # The bare resource fork, whichever carrier wraps it — resource BODIES are read from this, never
    # from the carrier (an AppleDouble header is not a resource-fork header).
    fork = b""
    try:
        if data[:4] == _APPLEDOUBLE_MAGIC:
            result["carrier"] = "appledouble"
            fork = _fill_from_apple_double_single(data, result)
        elif data[:4] == _APPLESINGLE_MAGIC:
            result["carrier"] = "applesingle"
            fork = _fill_from_apple_double_single(data, result)
        elif data[: len(_BINHEX_MAGIC)] == _BINHEX_MAGIC:
            result["carrier"] = "binhex"
        elif _looks_like_macbinary(data):
            result["carrier"] = "macbinary"
            fork = _fill_from_macbinary(data, result)
        else:
            # Not a wrapping carrier — try it as a bare/raw resource fork (e.g. a `.rsrc` file).
            try:
                result["resource_types"] = _parse_resource_fork(data)
                result["carrier"] = "rsrc"
                fork = data
            except (ValueError, struct.error) as exc:
                result["note"] = f"no recognized classic-Mac carrier magic ({exc})"
    except (ValueError, struct.error, IndexError) as exc:  # belt-and-braces — never raise out
        result["note"] = f"mac_resource: unexpected parse error ({exc})"
    _derive_verdict(result, fork)
    return result


def carrier_verdict(path: str) -> dict[str, object] | None:
    """Public: parse a Mac carrier file → the verdict dict, or ``None`` if it isn't a classic-Mac
    carrier. Reused by the ``entry_point`` resolver (``_from_mac_app``) so the resource-fork parse
    lives in ONE place. Never raises; returns ``None`` on unreadable/non-carrier input.

    Keys: ``carrier`` (appledouble/applesingle/macbinary/rsrc), ``arch`` (68k/ppc/unknown),
    ``kind`` (application/hypercard/hyperstudio/max-external/text/unknown), ``type_code``,
    ``creator_code``, ``resource_types``.
    """
    p = Path(path)
    try:
        if not p.is_file():
            return None
        data = read_capped(p, _MAX_READ)
    except OSError:
        return None
    if not data:
        return None
    result = _analyze(data)
    if result.get("carrier") in (None, "unknown", "binhex"):
        return None  # binhex is undecoded here (needs unar); not a parsed carrier
    return result


def resource_fork(path: str) -> bytes:
    """The bare resource fork a carrier holds: an AppleDouble/AppleSingle's fork entry, a MacBinary
    file's fork, or a raw ``.rsrc`` companion as is. ``b""`` when unreadable or absent."""
    try:
        data = read_capped(Path(path), _MAX_READ)
    except OSError:
        return b""
    if data[:4] in (_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC):
        return _fill_from_apple_double_single(data, {})
    if _looks_like_macbinary(data):
        return _fill_from_macbinary(data, {})
    return data


def alias_target(sidecar: str) -> dict[str, object] | None:
    """What a Finder alias records about its target (its ``alis`` resource), from the alias's
    resource-fork carrier: ``volume`` name, ``parent_id`` (directory ID), ``name`` and ``file_id``
    (0 when not recorded). Alias record v2 layout: Str27 volume name @10, parent dir ID @46, Str63
    file name @50, file number @114."""
    body = _resource_body(resource_fork(sidecar), "alis", 128)
    if len(body) < 118 or not 0 < body[10] <= 27 or not 0 < body[50] <= 63:
        return None
    return {
        "volume": body[11 : 11 + body[10]].decode("mac_roman"),
        "parent_id": struct.unpack_from(">I", body, 46)[0],
        "name": body[51 : 51 + body[50]].decode("mac_roman"),
        "file_id": struct.unpack_from(">I", body, 114)[0],
    }


def _size_partition(fork: bytes) -> dict[str, object] | None:
    """The memory partition an application asks the Finder for (``SIZE`` resource: u16 flags, u32
    preferred, u32 minimum bytes). The Finder uses ``SIZE`` 0 when present (a user-edited
    partition), else ``SIZE`` -1 — the same order here."""
    for rid in (0, -1):
        body = _resource_body(fork, "SIZE", 16, rid=rid)
        if len(body) >= 10:
            preferred, minimum = struct.unpack_from(">II", body, 2)
            if preferred:
                return {
                    "preferred": preferred // 1024,
                    "minimum": minimum // 1024,
                    "resource": f"SIZE {rid}",
                }
    return None


#: CODE bytes from which a cfrg application is fat (68k + PowerPC). A PowerPC-only application keeps
#: only a stub CODE (the "needs a PowerPC" alert, a few hundred bytes); a fat Director 6.5 projector
#: carries ~900 KB of 68k code.
_FAT_CODE_MIN = 8192


def _code_bytes(fork: bytes) -> int:
    """Total size of the fork's CODE resources, counted up to :data:`_FAT_CODE_MIN`."""
    return sum(len(body) for _rid, body in resources(fork, _TYPE_CODE, cap=_FAT_CODE_MIN))


def _derive_verdict(result: dict[str, object], fork: bytes = b"") -> None:
    types = result.get("resource_types") or []
    assert isinstance(types, list)
    has_cfrg = _TYPE_CFRG in types
    has_code = _TYPE_CODE in types
    has_stak = _TYPE_STAK in types
    has_ccod = _TYPE_CCOD in types
    if _TYPE_NBAS in types:
        result["nba_names"] = _resource_names(fork, _TYPE_NBAS)
    if "SIZE" in types and (memory := _size_partition(fork)):
        result["memory_kb"] = memory

    if has_cfrg:
        result["arch"] = "ppc"
        if has_code and _code_bytes(fork) >= _FAT_CODE_MIN:
            # cfrg (PowerPC code in the data fork) AND real 68k CODE segments: a fat application.
            # A PowerPC Mac runs the PowerPC half natively, so the arch stays ``ppc``.
            result["fat"] = True
    elif has_code or has_ccod:
        result["arch"] = "68k"
    elif _TYPE_MAXL in types and _m68k_code(_resource_body(fork, _TYPE_MAXL)):
        # A Max external whose code lives in `mAxL` alone (no CCOD): the architecture is not in the
        # type name, it is in the first instruction. `60 xx` is BRA.S, the short branch an external
        # uses to jump over its own ASCII signature into its entry code — 68k, read off the opcode
        # rather than inferred from the era. 78 of 80 carriers in one artwork sat at arch=unknown
        # because nobody looked past the type list.
        result["arch"] = "68k"
    elif _TYPE_NBAS in types and _m68k_code(_resource_body(fork, _TYPE_NBAS)):
        # A HyperStudio New Button Action embedded in a stack: 68k code behind a BRA.S, read off
        # the opcode like the Max external above. It decides whether a non-68k player can run it.
        result["arch"] = "68k"

    if has_ccod or _TYPE_MAXL in types:
        # A Max external is a DEPENDENCY of a patch, not something a user launches — naming it as
        # such keeps it out of the entry-point candidates and tells the revival what to install.
        result["kind"] = "max-external"
    elif result.get("type_code") == _TYPE_STAK_HS and result.get("creator_code") == _CREATOR_HSTU:
        result["kind"] = (
            "hyperstudio"  # checked first: HyperStudio's 'Stak' is not HyperCard's 'STAK'
        )
    elif has_stak or result.get("creator_code") == _CREATOR_WILD:
        result["kind"] = "hypercard"
    elif result.get("type_code") == "APPL":
        result["kind"] = "application"
    elif result.get("type_code") == "TEXT":
        result["kind"] = "text"
    elif has_code or has_cfrg:
        result["kind"] = "application"


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="mac_resource",
    phases=(1, 3),
    handles_ext=(".rsrc", ".bin", ".hqx", ".as"),
    # An AppleDouble sidecar is ``._<name>`` — no extension of its own (``._Stack``), so it is
    # reached by its magic; AppleSingle likewise.
    handles_magic=(_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC),
    description="Classic Mac resource-fork / MacBinary / AppleDouble parse: type/creator, "
    "CODE/cfrg (68k vs PPC), vers, STAK.",
)
def mac_resource(target: str, context: IntakeReport) -> list[Finding]:
    """Parse a classic-Mac resource-fork carrier -> a ``runtime`` verdict + a fork-preservation note.

    Handles AppleDouble ``._*`` sidecars, AppleSingle, MacBinary I/II, and bare raw ``.rsrc``
    forks by MAGIC BYTES (not extension) — so a ``._PLAY.exe`` path the pipeline hands us by name
    (``unpack``'s fork-carrier flag) is parsed correctly even though ext-routing wouldn't match it.
    BinHex (``.hqx``) is ASCII-armored and only NOTED, never decoded here (separate unpack gap).
    Never raises: a corrupt/unrecognized artifact degrades to a ``note`` Finding.
    """
    p = Path(target)
    name = p.name
    # A ``._name`` sidecar describes the file ``name`` beside it: its findings belong to THAT member
    # (the data fork the Finder shows and launches — same mapping as entry_point._from_mac_app),
    # with the sidecar recorded in the detail. A sidecar without its data fork keeps its own path.
    data_fork = p.with_name(name[2:]) if name.startswith("._") and len(name) > 2 else None
    if data_fork is not None and data_fork.exists():
        target, name = str(data_fork), data_fork.name
    try:
        if not p.is_file():
            return []
        data = read_capped(p, _MAX_READ)
        if not data:
            return []
        result = _analyze(data)
    except OSError as exc:
        return [
            Finding(
                kind="note",
                layer=Layer.HOST,
                summary=f"{name}: mac_resource could not read the file ({exc})",
                detail={"target": name, "reason": str(exc)},
                evidence="mac_resource (degraded)",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]

    findings: list[Finding] = []
    carrier = result["carrier"]

    if carrier == "binhex":
        findings.append(
            Finding(
                kind="note",
                layer=Layer.HOST,
                summary=f"{name}: BinHex-encoded (.hqx) — needs unar/BinHex decode before "
                "resource-fork parse",
                detail={"target": name, "carrier": "binhex"},
                evidence="ASCII header '(This file must be converted with BinHex'",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
        return findings

    if carrier == "unknown":
        reason = result.get("note") or "no recognized classic-Mac carrier magic"
        findings.append(
            Finding(
                kind="note",
                layer=Layer.HOST,
                summary=f"{name}: not a recognized classic-Mac resource-fork carrier ({reason})",
                detail={"target": name, "reason": reason},
                evidence="mac_resource magic-byte scan",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        )
        return findings

    # The Finder's type/creator is the member's FORMAT: reported as such (identity — it survives the
    # finding cap on a disc of thousands of files) whenever it is set. A sidecar with FinderInfo but
    # NO resource fork is only that label (a PICT, a stack document; a modern Mac writes them for
    # any file), never classic-Mac platform evidence; all-zero FinderInfo says nothing at all.
    if (f"{result['type_code'] or ''}{result['creator_code'] or ''}").strip("\x00"):
        findings.append(
            Finding(
                kind="format",
                layer=Layer.GUEST,
                summary=f"{name}: Mac file type {result['type_code']!r} / creator "
                f"{result['creator_code']!r}",
                detail={
                    "label": f"Mac type {result['type_code']!r} creator {result['creator_code']!r}",
                    "type_code": result["type_code"],
                    "creator_code": result["creator_code"],
                    "carrier_path": p.name,
                },
                evidence=f"{carrier} FinderInfo",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if not result.get("has_resource_fork", True):
        return findings

    resource_types = result["resource_types"]
    if not isinstance(resource_types, list):
        resource_types = []
    confidence = Confidence.HIGH if resource_types or result["type_code"] else Confidence.MEDIUM
    findings.append(
        Finding(
            kind="runtime",
            layer=Layer.HOST,
            summary=f"{name}: classic Mac {carrier} carrier — arch={result['arch']}"
            f"{' (fat: 68k CODE + PowerPC cfrg)' if result.get('fat') else ''}, "
            f"kind={result['kind']}",
            detail={
                "module_id": "classic_mac",
                "carrier": carrier,
                "arch": result["arch"],
                "kind": result["kind"],
                "type_code": result["type_code"],
                "creator_code": result["creator_code"],
                "resource_types": resource_types,
                "carrier_path": p.name,
                **({"nba_names": result["nba_names"]} if result.get("nba_names") else {}),
                **({"memory_kb": result["memory_kb"]} if result.get("memory_kb") else {}),
                **({"fat": True} if result.get("fat") else {}),
            },
            evidence=f"{carrier} header parse; resource types: "
            f"{', '.join(resource_types) if resource_types else 'none found'}",
            source_tool=_SRC,
            confidence=confidence,
            target_path=target,
        )
    )

    findings.append(
        Finding(
            kind="fork-carrier",
            layer=Layer.HOST,
            summary=f"{name}: PRESERVE the resource fork — do not flatten",
            detail={"target": name, "carrier": carrier, "resource_types": resource_types},
            evidence="classic Mac resource fork present (DESIGN §9.1)",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    )

    if "snd " in resource_types:
        findings.append(_sound_finding(p, name, target, data_fork))

    if result.get("note"):
        findings.append(
            Finding(
                kind="note",
                layer=Layer.HOST,
                summary=f"{name}: {result['note']}",
                detail={"target": name, "carrier": carrier},
                evidence="mac_resource (partial parse)",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        )

    return findings


def _sound_finding(carrier: Path, name: str, target: str, data_fork: Path | None) -> Finding:
    """Inventory of the ``snd `` resources in a fork: classic-Mac sound effects and narration live
    there, not in the data fork, so a media tool reading data forks never sees them."""
    sounds = [
        {"id": res_id, **(sound_header(body) or {"encoding": "no sampled sound"})}
        for res_id, body in resources(resource_fork(str(carrier)), "snd ")
    ]
    known = [d for s in sounds if isinstance(d := s.get("duration_s"), float)]
    # A compressed header counts packets, not samples, and a synth-only resource has no length: those
    # leave the total UNKNOWN — the timed ones are reported as a labelled partial subtotal instead.
    untimed = len(sounds) - len(known)
    subtotal = round(sum(known), 3)
    if not untimed:
        length = f"{subtotal} s sampled sound"
    elif known:
        length = f"{subtotal} s for {len(known)}, {untimed} without a derivable duration"
    else:
        length = "duration not derivable"
    data_bytes = data_fork.stat().st_size if data_fork is not None and data_fork.is_file() else None
    only = " — audio exists ONLY in the resource fork" if data_bytes == 0 else ""
    return Finding(
        kind="media",
        layer=Layer.GUEST,
        summary=f"{name}: {len(sounds)} 'snd ' resource(s), {length}{only}",
        detail={
            "track_type": "audio",
            "container": "snd resource",
            "sounds": sounds[:64],
            "count": len(sounds),
            "duration_s": None if untimed else subtotal,
            "timed_subtotal_s": subtotal,
            "without_duration": untimed,
            "data_fork_bytes": data_bytes,
            "carrier_path": carrier.name,
        },
        evidence="'snd ' resources in the resource fork; sound headers parsed (Inside Macintosh: Sound)",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )
