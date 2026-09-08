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


def _read_capped(p: Path, cap: int) -> bytes:
    with p.open("rb") as fh:
        return fh.read(cap)


# ---------------------------------------------------------------------------
# Raw resource fork — the thing every carrier eventually hands us.
# ---------------------------------------------------------------------------


#: 68k instruction shapes that open a code resource. ``4E 56`` is ``LINK A6,#d`` — the classic
#: 68000 function prologue, first thing in a CCOD body. ``60 xx`` is ``BRA.S`` — a short branch,
#: which is how an ``mAxL`` external jumps over its own ASCII signature to reach its entry code.
_M68K_PROLOGUE = b"\x4e\x56"
_M68K_SHORT_BRANCH = 0x60


def _resource_body(data: bytes, want: str, cap: int = 64) -> bytes:
    """The first ``cap`` bytes of the first resource of type ``want`` — b"" if there is none.

    Reads the resource DATA, not just the type list, because for a Max external the architecture is
    written in the instruction stream and nowhere else: the type name says "this is external code",
    the first opcode says which processor it is for.
    """
    if len(data) < 16:
        return b""
    data_offset, map_offset, _dl, _ml = struct.unpack_from(">4I", data, 0)
    if map_offset + 28 > len(data):
        return b""
    type_list_offset, _n = struct.unpack_from(">HH", data, map_offset + 24)
    type_list_start = map_offset + type_list_offset
    if type_list_start + 2 > len(data):
        return b""
    (raw_count,) = struct.unpack_from(">H", data, type_list_start)
    num_types = 0 if raw_count == 0xFFFF else min(raw_count + 1, 4096)
    for i in range(num_types):
        entry = type_list_start + 2 + i * 8
        if entry + 8 > len(data):
            break
        if _decode_4cc(data[entry : entry + 4]) != want:
            continue
        _count_minus_1, ref_list_offset = struct.unpack_from(">HH", data, entry + 4)
        ref = type_list_start + ref_list_offset
        if ref + 12 > len(data):
            return b""
        # Reference entry: id(2) nameOffset(2) attrs(1) dataOffset(3) handle(4).
        (hi, lo) = struct.unpack_from(">BH", data, ref + 5)
        body = data_offset + (hi << 16 | lo)
        if body + 4 > len(data):
            return b""
        (length,) = struct.unpack_from(">I", data, body)
        start = body + 4
        return data[start : start + min(length, cap)]
    return b""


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


def _fill_from_apple_double_single(data: bytes, result: dict[str, object]) -> None:
    """AppleDouble/AppleSingle header: u32 magic, u32 version, 16-byte filler, u16 entry-count,
    then ``[u32 entryID][u32 offset][u32 length]`` per entry. entryID 2 = resource fork, 9 =
    Finder info (4-byte type + 4-byte creator at its start).
    """
    if len(data) < 26:
        result["note"] = "AppleDouble/AppleSingle header truncated (< 26 bytes)"
        return
    (num_entries,) = struct.unpack_from(">H", data, 24)
    num_entries = min(num_entries, 64)  # sanity cap
    resource_bytes: bytes | None = None
    for i in range(num_entries):
        off = 26 + i * 12
        if off + 12 > len(data):
            break
        entry_id, entry_offset, entry_length = struct.unpack_from(">III", data, off)
        if entry_id == 9 and entry_offset + 8 <= len(data):  # Finder info
            result["type_code"] = _decode_4cc(data[entry_offset : entry_offset + 4])
            result["creator_code"] = _decode_4cc(data[entry_offset + 4 : entry_offset + 8])
        elif entry_id == 2:  # resource fork
            resource_bytes = data[entry_offset : entry_offset + entry_length]
    if resource_bytes:
        try:
            result["resource_types"] = _parse_resource_fork(resource_bytes)
        except (ValueError, struct.error) as exc:
            result["note"] = f"resource-fork entry located but unparseable ({exc})"
    else:
        result["note"] = "no resource-fork entry (id=2) in AppleDouble/AppleSingle"


# ---------------------------------------------------------------------------
# Carrier: MacBinary (I/II).
# ---------------------------------------------------------------------------


def _looks_like_macbinary(data: bytes) -> bool:
    """128-byte header heuristic: byte0==0, byte1=filename length (1..63), byte74==0."""
    return len(data) >= 128 and data[0] == 0x00 and 1 <= data[1] <= 63 and data[74] == 0x00


def _fill_from_macbinary(data: bytes, result: dict[str, object]) -> None:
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
    try:
        if data[:4] == _APPLEDOUBLE_MAGIC:
            result["carrier"] = "appledouble"
            _fill_from_apple_double_single(data, result)
        elif data[:4] == _APPLESINGLE_MAGIC:
            result["carrier"] = "applesingle"
            _fill_from_apple_double_single(data, result)
        elif data[: len(_BINHEX_MAGIC)] == _BINHEX_MAGIC:
            result["carrier"] = "binhex"
        elif _looks_like_macbinary(data):
            result["carrier"] = "macbinary"
            _fill_from_macbinary(data, result)
        else:
            # Not a wrapping carrier — try it as a bare/raw resource fork (e.g. a `.rsrc` file).
            try:
                result["resource_types"] = _parse_resource_fork(data)
                result["carrier"] = "rsrc"
            except (ValueError, struct.error) as exc:
                result["note"] = f"no recognized classic-Mac carrier magic ({exc})"
    except (ValueError, struct.error, IndexError) as exc:  # belt-and-braces — never raise out
        result["note"] = f"mac_resource: unexpected parse error ({exc})"
    _derive_verdict(result, data)
    return result


def carrier_verdict(path: str) -> dict[str, object] | None:
    """Public: parse a Mac carrier file → the verdict dict, or ``None`` if it isn't a classic-Mac
    carrier. Reused by the ``entry_point`` resolver (``_from_mac_app``) so the resource-fork parse
    lives in ONE place. Never raises; returns ``None`` on unreadable/non-carrier input.

    Keys: ``carrier`` (appledouble/applesingle/macbinary/rsrc), ``arch`` (68k/ppc/unknown),
    ``kind`` (application/hypercard/text/unknown), ``type_code``, ``creator_code``, ``resource_types``.
    """
    p = Path(path)
    try:
        if not p.is_file():
            return None
        data = _read_capped(p, _MAX_READ)
    except OSError:
        return None
    if not data:
        return None
    result = _analyze(data)
    if result.get("carrier") in (None, "unknown", "binhex"):
        return None  # binhex is undecoded here (needs unar); not a parsed carrier
    return result


def _derive_verdict(result: dict[str, object], fork: bytes = b"") -> None:
    types = result.get("resource_types") or []
    assert isinstance(types, list)
    has_cfrg = _TYPE_CFRG in types
    has_code = _TYPE_CODE in types
    has_stak = _TYPE_STAK in types
    has_ccod = _TYPE_CCOD in types

    if has_cfrg:
        result["arch"] = "ppc"
    elif has_code or has_ccod:
        result["arch"] = "68k"
    elif _TYPE_MAXL in types and _m68k_code(_resource_body(fork, _TYPE_MAXL)):
        # A Max external whose code lives in `mAxL` alone (no CCOD): the architecture is not in the
        # type name, it is in the first instruction. `60 xx` is BRA.S, the short branch an external
        # uses to jump over its own ASCII signature into its entry code — 68k, read off the opcode
        # rather than inferred from the era. 78 of 80 carriers in one artwork sat at arch=unknown
        # because nobody looked past the type list.
        result["arch"] = "68k"

    if has_ccod or _TYPE_MAXL in types:
        # A Max external is a DEPENDENCY of a patch, not something a user launches — naming it as
        # such keeps it out of the entry-point candidates and tells the revival what to install.
        result["kind"] = "max-external"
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
    try:
        if not p.is_file():
            return []
        data = _read_capped(p, _MAX_READ)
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

    resource_types = result["resource_types"]
    if not isinstance(resource_types, list):
        resource_types = []
    confidence = Confidence.HIGH if resource_types or result["type_code"] else Confidence.MEDIUM
    findings.append(
        Finding(
            kind="runtime",
            layer=Layer.HOST,
            summary=f"{name}: classic Mac {carrier} carrier — arch={result['arch']}, "
            f"kind={result['kind']}",
            detail={
                "module_id": "classic_mac",
                "carrier": carrier,
                "arch": result["arch"],
                "kind": result["kind"],
                "type_code": result["type_code"],
                "creator_code": result["creator_code"],
                "resource_types": resource_types,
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
