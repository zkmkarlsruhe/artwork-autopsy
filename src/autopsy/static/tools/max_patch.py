"""Static tool: ``max_patch`` — Cycling '74 Max/MSP/Jitter patch reader (catalog ``max_msp``).

A Max patch is a dataflow graph of *objects* (boxes) wired by *patchlines*. The saved format needs
NO reverse-engineering: a ``.maxpat`` is plain JSON (``patcher.boxes[].box`` + ``patcher.lines[]``),
so this tool parses it directly — the same parse-never-execute discipline as ``web_probe`` over HTML.
It answers the conservation questions bytes settle on their own:

  * CONTAINER / RUNTIME — is this a Max patch, and which Max major does ``appversion`` pin? Max 4/5/6
    patches load in later Max with drift; the major is the runtime anchor.
  * NETWORK — a Max artwork reaches the net through a small, known set of objects (``jit.uldl`` /
    ``maxurl`` HTTP, ``udpsend`` / ``udpreceive`` / OSC UDP, ``serial`` to an Arduino, ``mxj`` / ``shell``
    externals). We flag the CAPABILITY objects and mine every literal URL / ``host port`` out of object
    and message text into the network layer — then the LLM judges what the endpoint MEANS (a live data
    feed vs a config ping). We assert the signal, never the interpretation (DESIGN: extract, don't set-fit).
  * DEPENDENCY — an object class NOT in the stock Max/MSP/Jitter/M4L vocabulary is a candidate
    THIRD-PARTY EXTERNAL (a package the patch won't open without) or a sibling abstraction. The
    vocabulary is the AUTHORITATIVE 1175-object set from Cycling '74's own ``.maxref.xml`` refpages
    (vendored via the MIT py2max MaxRef bundle — see ``data/max_stock_objects.json``), NOT a hardcoded
    guess, so ``omx.comp~`` (a real MSP object) is correctly stock while ``cv.jit.faces`` / ``sadam.*``
    / ``fluid.*`` / ``spat5.*`` are correctly candidates. We surface the candidate set; the LLM judges.

Frozen ``.mxf`` (Max Binary Format) is the only binary case; when its ``.maxpat`` sidecar is present
(the common case — every ``.mxf`` in a Max/MSP installation bundle has one) it is redundant. A lone
``.mxf`` degrades to a bounded strings-based URL scan + a note pointing at the missing sidecar.

Never raises into the pipeline: a truncated/garbage/non-JSON file degrades to a single ``note``
Finding (mirrors ``quicktime``/``web_probe``). Every read is bounded (byte cap + object-walk cap).
"""

from __future__ import annotations

import json
import logging
import re
import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.url_hygiene import clean_url
from autopsy.static.registry import register_tool
from autopsy.static.tools.hardware_bus import bus_finding, catalog
from autopsy.static.tools.max_semantics import (
    build_tree,
    channel_values,
    coll_names,
    midi_out,
    mxt_statements,
    parse_coll,
    summary,
)

_log = logging.getLogger(__name__)

_SRC = "max_patch (python json-walker)"

#: Bound the read so a pathological/huge patch can't blow memory (never raise).
_MAX_BYTES = 16 * 1024 * 1024
#: Hard cap on objects walked across the whole subpatcher tree — a crafted deep/wide patcher tree
#: can't blow up the walk (mirrors ``quicktime``'s atom budget).
_MAX_OBJECTS = 20000
#: Hard cap on subpatcher recursion depth.
_MAX_DEPTH = 64

# ---------------------------------------------------------------------------
# Network / hardware IO capability objects — the small known set a Max artwork reaches out through.
# Each maps an object class to (capability-id, human label, layer). The analyst judges the endpoint;
# we only assert that the CAPABILITY is wired into the patch.
# ---------------------------------------------------------------------------
_CAPABILITY_OBJECTS: dict[str, tuple[str, str, Layer]] = {
    "jit.uldl": ("http", "jit.uldl HTTP/FTP download", Layer.NETWORK),
    "maxurl": ("http", "maxurl HTTP request", Layer.NETWORK),
    "jit.net.send": ("net-stream", "jit.net.send (Jitter matrix over TCP)", Layer.NETWORK),
    "jit.net.recv": ("net-stream", "jit.net.recv (Jitter matrix over TCP)", Layer.NETWORK),
    "udpsend": ("udp", "udpsend (OSC/UDP out)", Layer.NETWORK),
    "udpreceive": ("udp", "udpreceive (OSC/UDP in)", Layer.NETWORK),
    "sadam.udpsender": ("udp", "sadam.udpSender external", Layer.NETWORK),
    "sadam.udpreceiver": ("udp", "sadam.udpReceiver external", Layer.NETWORK),
    "mxj": ("java", "mxj (Java external — arbitrary net/IO)", Layer.NETWORK),
    "mxj~": ("java", "mxj~ (Java signal external)", Layer.NETWORK),
    "shell": ("shell", "shell (spawns external process)", Layer.HOST),
    "aka.shell": ("shell", "aka.shell external (spawns external process)", Layer.HOST),
    "serial": ("serial", "serial (hardware serial — e.g. Arduino/microcontroller)", Layer.HOST),
}

#: ``host port`` argument shapes we can lift a network endpoint from (case-insensitive: covers
#: udpsend <host> <port> and the sadam externals). Bounded, best-effort — the LLM confirms.
_HOSTPORT_RE = re.compile(
    r"\b(?:udpsend|sadam\.udpsender|sadam\.udpreceiver)\s+"
    r"([A-Za-z0-9._\-]+)\s+(\d{2,5})\b",
    re.IGNORECASE,
)
#: ``udpreceive <port>`` (and sadam receiver) take a PORT ONLY — an inbound LISTEN endpoint, which the
#: host+port pattern above would miss. Emitted as ``*:<port>`` so the listen surface isn't lost.
_LISTEN_RE = re.compile(r"\b(?:udpreceive|sadam\.udpreceiver)\s+(\d{2,5})\b", re.IGNORECASE)
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Stock-object recognition — an object class NOT in the stock Max/MSP/Jitter/M4L vocabulary is a
# candidate third-party external (DESIGN: candidate set, LLM judges — unrecognised => "candidate",
# not "is"). The vocabulary is sourced from an AUTHORITATIVE machine-readable database rather than a
# hardcoded guess: ``data/max_stock_objects.json`` carries 1175 object names + module tags derived
# from Cycling '74's own ``.maxref.xml`` refpages (via the MIT-licensed py2max MaxRef bundle). To
# refresh: re-derive from a newer py2max/flutmax objdb — never hand-grow the list.
# ---------------------------------------------------------------------------
#: Dotted stock namespaces — every ``jit.*`` (Jitter), ``mc.*`` (multichannel MSP), ``live.*`` (Live
#: UI), ``zl.*`` (list-ops), ``dict.*`` (dictionary), ``pattr*`` (state), ``rnbo*`` (RNBO, ships with
#: modern Max — newer than the py2max DB) object is stock. A cheap belt-and-suspenders over the DB.
_STOCK_PREFIXES = ("jit.", "mc.", "live.", "zl.", "dict.", "pattr", "rnbo")

#: Operators + short aliases the ``.maxref.xml`` refpage dump structurally OMITS (they share a page
#: with a spelled-out name or have none): arithmetic/logic/bitwise ops and one-letter aliases. Small,
#: stable, and legitimately hand-kept — these are the DB's known blind spot, not a vocabulary guess.
_STOCK_SUPPLEMENT = frozenset(
    {
        "+",
        "-",
        "*",
        "/",
        "!-",
        "!/",
        "%",
        "!=",
        "==",
        ">",
        "<",
        ">=",
        "<=",
        "&&",
        "||",
        "&",
        "|",
        "<<",
        ">>",
        "==~",
        "!=~",
        ">~",
        "<~",
        "*~",
        "+~",
        "-~",
        "/~",
        "min",
        "max",
        "floor",
        "ceil",
        "mod",
        "abs",
        "!",
        "not",
        "i",
        "f",
        "b",
        "t",
        "s",
        "r",
        "v",
        "p",
        "sig",
        "del",
        "gate2",
        "gswitch2",
        "newobj",
        "shell",
    }
)


def _load_stock_objects() -> frozenset[str]:
    """Load the authoritative stock-object name set from the vendored MaxRef DB (lowercased).

    Falls back to the operator/alias supplement alone if the data file is missing/corrupt — a safe
    degrade (every unknown object then reads as a CANDIDATE external, never a false "stock" verdict).
    """
    data_file = Path(__file__).resolve().parent / "data" / "max_stock_objects.json"
    try:
        raw = json.loads(data_file.read_text(encoding="utf-8"))
        names = {str(n).lower() for n in raw.get("objects", {})}
    except (OSError, ValueError):
        names = set()
    return frozenset(names | {s.lower() for s in _STOCK_SUPPLEMENT})


#: The stock vocabulary (DB plus supplement), lowercased, built once at import.
_STOCK_OBJECTS = _load_stock_objects()


class _Budget:
    """Mutable object counter shared across the whole recursive walk (the bound that matters)."""

    __slots__ = ("objects",)

    def __init__(self) -> None:
        self.objects = 0


def _object_class(box: dict) -> str | None:
    """The object CLASS of a box.

    Only a ``newobj`` (and ``jsui``) carries an object class — the first token of its ``text``. A
    ``message`` box's ``text`` is DATA (``download http://…`` / ``200``), NOT a class, so it (and every
    other UI ``maxclass``: comment/number/flonum/slider/button/…) reports its ``maxclass``, which is
    stock by definition. Conflating the two mis-reads message contents as third-party externals.
    Returns ``None`` for a box with nothing identifiable."""
    maxclass = box.get("maxclass")
    text = box.get("text")
    if maxclass in ("newobj", "jsui") and isinstance(text, str) and text.strip():
        return text.split()[0]
    if isinstance(maxclass, str) and maxclass:
        return maxclass
    return None


def _walk(patcher: dict, budget: _Budget, state: dict, depth: int) -> None:
    """Recursively collect object classes, box texts, subpatcher count, and patchline count."""
    if depth > _MAX_DEPTH:
        return
    for entry in patcher.get("boxes", []) or []:
        if budget.objects >= _MAX_OBJECTS:
            return
        budget.objects += 1
        box = entry.get("box") if isinstance(entry, dict) else None
        if not isinstance(box, dict):
            continue
        cls = _object_class(box)
        if cls:
            state["classes"].append(cls)
            # case-insensitive: _CAPABILITY_OBJECTS keys are lowercase, but real classes carry their
            # authored case (e.g. ``sadam.udpSender``) — match on the lowered form.
            if box.get("maxclass") == "newobj" and cls.lower() in _CAPABILITY_OBJECTS:
                state["capability_objs"].append((box.get("id", "?"), cls, box.get("text", "")))
        text = box.get("text")
        if isinstance(text, str) and text:
            state["texts"].append(text)
        # a bpatcher/abstraction referencing an external file by name is a dependency edge
        name = box.get("name")
        if isinstance(name, str) and name and box.get("maxclass") in ("bpatcher", "newobj"):
            state["referenced_files"].append(name)
        sub = box.get("patcher")
        if isinstance(sub, dict):
            state["subpatchers"] += 1
            _walk(sub, budget, state, depth + 1)
    state["patchlines"] += len(patcher.get("lines", []) or [])


# ---------------------------------------------------------------------------
# The 'pmax' binary patcher (Max 2.x / 3.x, Opcode era) — a TOKENISED form of the same language
# the ``.mxt`` text format spells out. Max 4+ cannot open these at all (only Max 3 converts), so a
# 1990s Max artwork is unreadable without this walker. Format, derived from the corpus and verified
# byte-for-byte against the Max tutorial patch whose text form is known:
#
#   02 00 00 00 'pmax'   header
#   a0                   statement terminator (statements are '#N …' / '#P …' lines)
#   id >= 0x71           SYMBOL: consecutive ids from 0x71; FIRST mention carries the
#                        NUL-terminated name (optionally behind a 0x01 flag byte), every later use
#                        is the bare id. Ids past 0x7f escape as 0x31/0x32/0x33 + (id - 0x70) & 0xff.
#   0x50..0x6f           inline small int (value = byte - 0x50)
#   0x11 <b>             int, 1 byte;  0x16 <b> font id, 1 byte
#   0x12 <b b>           int, 2 bytes little-endian, SIGNED (`limit -200 200` is 12 38 ff 11 c8)
#   0x14 <b b b b>       int, 4 bytes little-endian, signed (a box's font/size word, number ranges)
#   0x24 <b b b b>       float, 4-byte little-endian IEEE 754 (`* 63.661976`)
#   0xc0..0xc9           abstraction argument `#0`..`#9`
#
# Ids start ABOVE the inline-int range on purpose — that is what makes the stream unambiguous.
# ---------------------------------------------------------------------------

#: Magic of a binary Max patcher; also the Mac type/creator pair ``maxb``/``max2`` (no extension).
_PMAX_MAGIC = b"\x02\x00\x00\x00pmax"
_PMAX_FIRST_ID = 0x71
_PMAX_END = 0xA0
#: tag -> (payload bytes, signed). 0x12 and 0x14 are signed: a negative limit read unsigned (65336
#: for -200) silently turns a clamp into a different machine.
_PMAX_INT_TAGS = {0x11: (1, False), 0x12: (2, True), 0x14: (4, True), 0x16: (1, False)}
_PMAX_FLOAT = 0x24
_PMAX_ARG_FIRST, _PMAX_ARG_LAST = 0xC0, 0xC9
_PMAX_ESC = (0x31, 0x32, 0x33)
#: Statement heads seen across the corpus; anything else means the walk lost sync.
_PMAX_HEADS = ("#N", "#P", "#K", "#X", "#T", "#B")
#: Box types that are NOT an object class: their trailing tokens are DATA (text), not a class name.
_PMAX_TEXT_BOXES = ("message", "comment", "comlet")
#: Statement types that wire boxes together rather than declare one.
_PMAX_LINKS = ("connect", "fasten", "hidden")
#: Statement types that are patcher STRUCTURE, not a box (``pop`` closes a vpatcher, ``window``/
#: ``flags`` carry editor state) — counting them as objects would invent classes that don't exist.
_PMAX_NOT_BOXES = ("pop", "window", "flags", "nobox", "toolbarvisible")


def _pmax_symbol_id(raw: bytes, i: int) -> tuple[int | None, int]:
    """``(symbol_id, bytes_consumed)`` at offset ``i`` — ``(None, 0)`` when this is not a symbol."""
    b = raw[i]
    if b >= _PMAX_FIRST_ID:
        return b, 1
    if b in _PMAX_ESC and i + 1 < len(raw):
        return 0x70 + (_PMAX_ESC.index(b) << 8) + raw[i + 1], 2
    return None, 0


def _pmax_statements(raw: bytes) -> tuple[list[list], int]:
    """Walk the token stream into statements of symbols/ints. Bounded; never raises.

    Returns ``(statements, resync_count)`` — ``resync_count`` counts bytes the walk could not
    interpret, which is reported as honest coverage instead of being hidden.
    """
    syms: dict[int, str] = {}
    out: list[list] = []
    cur: list = []
    i, n, nid, lost = len(_PMAX_MAGIC), len(raw), _PMAX_FIRST_ID, 0
    while i < n and len(out) < _MAX_OBJECTS:
        b = raw[i]
        if b == _PMAX_END:
            if cur:
                out.append(cur)
            cur = []
            i += 1
            continue
        if b == 0x00:
            i += 1
            continue
        if b in _PMAX_INT_TAGS:
            w, signed = _PMAX_INT_TAGS[b]
            cur.append(int.from_bytes(raw[i + 1 : i + 1 + w], "little", signed=signed))
            i += 1 + w
            continue
        if b == _PMAX_FLOAT and i + 5 <= n:
            cur.append(round(struct.unpack_from("<f", raw, i + 1)[0], 6))
            i += 5
            continue
        if _PMAX_ARG_FIRST <= b <= _PMAX_ARG_LAST:
            cur.append(f"#{b - _PMAX_ARG_FIRST}")
            i += 1
            continue
        if 0x50 <= b <= 0x6F:
            cur.append(b - 0x50)
            i += 1
            continue
        sid, used = _pmax_symbol_id(raw, i)
        if sid == nid:  # first mention: the name follows, NUL-terminated
            k = i + used
            if k < n and raw[k] == 0x01:  # some names carry a 0x01 flag byte first
                k += 1
            j = raw.find(b"\x00", k)
            if j < 0:
                break
            syms[nid] = raw[k:j].decode("mac-roman", "replace")
            cur.append(syms[nid])
            nid += 1
            i = j + 1
        elif sid is not None and sid in syms:  # back-reference to an already-named symbol
            cur.append(syms[sid])
            i += used
        else:
            lost += 1
            i += 1
    if cur:
        out.append(cur)
    return out, lost


def _pmax_to_text(statements: list[list]) -> str:
    """Rebuild the ``max v2;`` TEXT patcher from the decoded token stream.

    This is what lifts a 1990s Max artwork out of the "binary blob" class: the recovered text enters
    the pipeline's SOURCE inventory (``phases/causal.py``), where comments become the artist's hand,
    object wiring becomes causality, and the analyst can READ the work instead of inferring it from
    finding fragments.

    Faithful, but NOT byte-identical to what Max would save. Every statement, symbol and number of
    the stream is reproduced in order — the binary form is the text form tokenised, so nothing is
    summarised away. One deliberate difference: lines end
    with ``\n`` rather than the classic-Mac ``\r`` so every downstream text tool reads it as lines
    instead of one 32 KB row. Treat the output as source to ANALYSE, not as a file to load back into
    Max 3.
    """
    lines = ["max v2;"]
    for st in statements:
        if not st:
            continue
        if st[0] == "v2":  # the version token opens the file, already emitted
            continue
        lines.append(" ".join(str(tok) for tok in st) + ";")
    return "\n".join(lines) + "\n"


def _write_pmax_source(target: str, statements: list[list]) -> tuple[str, str] | None:
    """Persist the reconstructed patcher next to the other decompiled trees. ``(outdir, path)``.

    Never raises: a read-only drive or a path oddity must not cost the findings this tool already
    produced (the decompile is a bonus, not the tool's contract).
    """
    from autopsy.readers._analysis_root import analysis_root

    try:
        outdir = analysis_root(target, "max")
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / (Path(target).name + ".mxt")
        out.write_text(_pmax_to_text(statements), encoding="utf-8")
    except OSError as exc:
        _log.warning("max_patch: could not persist recovered text for %s (%s)", target, exc)
        return None
    return str(outdir), str(out)


def _decompile_finding(target: str, name: str, outdir: str, path: str, statements: int) -> Finding:
    """The typed handback the causal pass consumes (``kind='decompile'`` + ``outdir``)."""
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{name}: recovered the patcher as text ({statements} statement(s)) — "
        f"Max 4+ cannot open the binary form at all",
        detail={
            "from": name,
            "outdir": outdir,
            "path": path,
            "runtime": "max",
            "tool": "max_patch-pmax",
            "module_id": "max_msp",
            "note": "faithful statement-for-statement reconstruction (analyse it; not a "
            "byte-identical Max save file)",
        },
        evidence=f"pmax token stream -> max v2; text ({statements} statements)",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _parse_pmax(raw: bytes) -> dict:
    """Binary patcher -> the SAME ``state`` shape ``_parse_maxpat`` produces.

    Feeding one shape means the capability / endpoint / externals findings below are shared by both
    patch generations — a 1994 binary patch is mined for ``serial``/``udpsend``/URLs exactly like a
    2024 ``.maxpat``.
    """
    statements, lost = _pmax_statements(raw)
    state: dict = {
        "_statements": statements,
        "appversion": {},
        "classes": [],
        "texts": [],
        "capability_objs": [],
        "referenced_files": [],
        "subpatchers": 0,
        "patchlines": 0,
        "pmax": True,
        "statements": len(statements),
        "resync_bytes": lost,
        "complete": any(st[:2] == ["#P", "pop"] for st in statements),
    }
    for st in statements:
        if len(st) < 2 or st[0] not in _PMAX_HEADS:
            continue
        kind = st[1]
        if not isinstance(kind, str):
            continue
        if kind == "vpatcher":
            state["subpatchers"] += 1
            continue
        if kind in _PMAX_LINKS:
            state["patchlines"] += 1
            continue
        args = [t for t in st[2:] if isinstance(t, str)]
        if kind == "newex":
            # '#P newex x y w font CLASS args…' — the first symbol after the geometry is the class.
            if args:
                cls = args[0]
                state["classes"].append(cls)
                text = " ".join(args)
                state["texts"].append(text)
                if cls.lower() in _CAPABILITY_OBJECTS:
                    state["capability_objs"].append(("?", cls, text))
            continue
        if kind in _PMAX_TEXT_BOXES:
            if args:
                state["texts"].append(" ".join(args))
            continue
        if kind in _PMAX_NOT_BOXES:
            continue
        state["classes"].append(kind)  # a UI box (number/toggle/button/…) — stock by definition
    if state["subpatchers"]:
        state["subpatchers"] -= 1  # the outermost vpatcher is the patch itself, not a subpatcher
    return state


#: A text patcher opens with this line (``max v2;``) — the same language ``pmax`` tokenises.
_MXT_MAGIC = b"max v2;"


def _parse_mxt(raw: bytes) -> dict:
    """The ``.mxt``/``.pat`` TEXT patcher -> the same ``state`` shape.

    Statements are ``;``-terminated, CR- or LF-separated (``#N vpatcher x y x y;`` /
    ``#P newex x y w font class args;``). Same vocabulary as the binary form, so the two share every
    downstream finding; only the tokenisation differs. Max wrote this format for cross-platform
    transfer, and it is what an artwork's patch often survives as.
    """
    text = raw.decode("mac-roman", "replace")
    state: dict = {
        "appversion": {},
        "classes": [],
        "texts": [],
        "capability_objs": [],
        "referenced_files": [],
        "subpatchers": 0,
        "patchlines": 0,
        "mxt": True,
        "statements": 0,
        "resync_bytes": 0,
        "complete": True,
    }
    for chunk in text.split(";"):
        toks = chunk.split()
        if len(toks) < 2 or toks[0] not in _PMAX_HEADS:
            continue
        state["statements"] += 1
        kind = toks[1]
        if kind == "vpatcher":
            state["subpatchers"] += 1
            continue
        if kind in _PMAX_LINKS:
            state["patchlines"] += 1
            continue
        # geometry/font tokens are numeric; the first NON-numeric token is the class or the text
        args = [t for t in toks[2:] if not _is_number(t)]
        if kind == "newex":
            if args:
                state["classes"].append(args[0])
                joined = " ".join(args)
                state["texts"].append(joined)
                if args[0].lower() in _CAPABILITY_OBJECTS:
                    state["capability_objs"].append(("?", args[0], joined))
            continue
        if kind in _PMAX_TEXT_BOXES:
            if args:
                state["texts"].append(" ".join(args))
            continue
        if kind in _PMAX_NOT_BOXES:
            continue
        state["classes"].append(kind)
    if state["subpatchers"]:
        state["subpatchers"] -= 1
    return state


def _is_number(tok: str) -> bool:
    try:
        float(tok)
    except ValueError:
        return False
    return True


def _parse_maxpat(raw: bytes) -> dict:
    doc = json.loads(raw.decode("utf-8", "replace"))
    patcher = doc.get("patcher")
    if not isinstance(patcher, dict):
        raise ValueError("no top-level 'patcher' object")
    budget = _Budget()
    state: dict = {
        "appversion": patcher.get("appversion") or {},
        "classes": [],
        "texts": [],
        "capability_objs": [],
        "referenced_files": [],
        "subpatchers": 0,
        "patchlines": 0,
    }
    _walk(patcher, budget, state, depth=0)
    return state


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="max_patch",
    phases=(1, 3),
    handles_ext=(".maxpat", ".mxf", ".mxb", ".maxhelp", ".pat", ".mxt"),
    handles_mime=("application/json",),
    # Classic-Mac patches have NO extension (type/creator ``maxb``/``max2``), so content is the only
    # way they reach this tool: the binary patcher header and the text patcher's first line.
    handles_magic=(b"\x02\x00\x00\x00pmax", b"max v2;"),
    description="Max/MSP patch reader: object graph + net/hardware capability + endpoints + externals.",
)
def max_patch(target: str, context: IntakeReport) -> list[Finding]:
    """Read a Max/MSP patch and surface its runtime, network capability, endpoints, externals.

    Never raises: a non-Max JSON / corrupt / binary file degrades to a ``note`` (``.mxf``) or ``[]``.
    """
    path = Path(target)
    try:
        if not path.is_file():
            return []
        raw = path.read_bytes()[:_MAX_BYTES]
    except OSError:
        return []
    if not raw:
        return []

    suffix = path.suffix.lower()
    # Max 2.x/3.x binary patcher: identified by MAGIC, not by name — these are Mac files with a
    # type/creator pair (``maxb``/``max2``) and usually NO extension at all, so an extension-driven
    # branch would miss every one of them (and did: a 1994 patch scored zero findings).
    if raw.startswith(_PMAX_MAGIC):
        return _analyze_pmax(target, path.name, raw, context)
    # Text patcher (``max v2;``) — same language, plain ASCII. Also extension-less on Mac.
    if raw.startswith(_MXT_MAGIC):
        return _analyze_text_patch(target, path.name, raw)
    # Frozen binary patch (.mxf 'mx@c' collective, .mxb 'pmax' Max 4/5 binary): no JSON to parse.
    # Bounded strings URL scan + point at the .maxpat sidecar.
    if suffix in (".mxf", ".mxb") or (
        raw[:1] not in (b"{", b"\xef") and b'"patcher"' not in raw[:4096]
    ):
        if suffix in (".mxf", ".mxb"):
            return _analyze_frozen(target, path.name, raw)
        return []  # not a Max JSON patch at all (some other .json) — nothing to say

    name = path.name
    try:
        state = _parse_maxpat(raw)
    except Exception as exc:
        return [_note(target, name, f"max patch could not be parsed ({exc})", Confidence.LOW)]

    findings: list[Finding] = [_container_finding(target, name, state)]
    findings.extend(_capability_findings(target, name, state))
    findings.extend(_hardware_findings(target, name, state))
    findings.extend(_endpoint_findings(target, name, state))
    ext = _externals_finding(target, name, state)
    if ext:
        findings.append(ext)
    return findings


def _max_major(appversion: dict) -> str:
    major = appversion.get("major")
    return f"Max {major}" if major else "Max (version unknown)"


def _container_finding(target: str, name: str, state: dict) -> Finding:
    classes = state["classes"]
    distinct = sorted(set(classes))
    av = state["appversion"]
    major = _max_major(av)
    ver = ".".join(str(av[k]) for k in ("major", "minor", "revision") if k in av) or "?"
    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=f"{name}: Cycling '74 Max patch — saved by {major} (appversion {ver}), "
        f"{len(classes)} objects / {state['subpatchers']} subpatcher(s)",
        detail={
            "from": name,
            "container": "max-patch",
            "module_id": "max_msp",
            "max_version": ver,
            "max_major": av.get("major"),
            "object_count": len(classes),
            "distinct_classes": distinct,
            "subpatcher_count": state["subpatchers"],
            "patchline_count": state["patchlines"],
            "via": "max_patch-json-walk",
        },
        evidence=f"patcher.appversion={ver}; {len(distinct)} distinct object classes",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _capability_findings(target: str, name: str, state: dict) -> list[Finding]:
    """One finding per distinct net/hardware CAPABILITY wired into the patch (endpoint = LLM's job)."""
    seen: dict[str, tuple[str, Layer, list[str]]] = {}
    for _id, cls, _text in state["capability_objs"]:
        cap, label, layer = _CAPABILITY_OBJECTS[cls.lower()]
        if cap not in seen:
            seen[cap] = (label, layer, [])
        if cls not in seen[cap][2]:
            seen[cap][2].append(cls)
    out: list[Finding] = []
    for cap, (label, layer, objs) in sorted(seen.items()):
        reaches_net = layer is Layer.NETWORK
        out.append(
            Finding(
                kind="dependency",
                layer=layer,
                summary=f"{name}: patch reaches {'the network' if reaches_net else 'host IO'} "
                f"via {label} — endpoint(s) need LLM interpretation",
                detail={
                    "from": name,
                    "module_id": "max_msp",
                    "signal": "capability",
                    "capability": cap,
                    "objects": objs,
                    "reaches_network": reaches_net,
                    "needs_llm_opinion": True,
                    "via": "max_patch-capability",
                },
                evidence=f"object class(es) {objs} present in patch",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


def _hardware_findings(target: str, name: str, state: dict) -> list[Finding]:
    """One ``hardware`` finding per catalogued device or bus the patch's objects drive.

    ``notein``/``noteout`` mean a MIDI interface on the serial port; an artist's own object named in
    the catalog (``pantilt``, ``VNSII``) names its device directly.
    """
    classes = {str(c).lower() for c in state["classes"]}
    cat = catalog()
    out: list[Finding] = []
    named: set[str] = set()
    for d in cat["devices"]:
        hits = sorted(o for o in d.get("max_objects", []) if o.lower() in classes)
        if hits:
            named.add(d["bus"])
            out.append(
                bus_finding(
                    target,
                    name,
                    d["bus"],
                    "max",
                    f"Max object(s) {', '.join(hits)} in patch",
                    Confidence.HIGH,
                    devices=[d["id"]],
                )
            )
    for bus, spec in cat["buses"].items():
        hits = sorted(o for o in spec.get("max_objects", []) if o.lower() in classes)
        if hits and bus not in named:
            out.append(
                bus_finding(
                    target,
                    name,
                    bus,
                    "max",
                    f"Max object(s) {', '.join(hits)} in patch",
                    Confidence.HIGH,
                )
            )
    return out


def _endpoint_findings(target: str, name: str, state: dict) -> list[Finding]:
    """Every literal URL and ``host port`` mined from object + message text → network layer."""
    endpoints: dict[str, str] = {}  # endpoint -> how it was found
    for text in state["texts"]:
        for raw in _URL_RE.findall(text):
            cleaned = clean_url(raw)
            if cleaned and cleaned not in endpoints:
                endpoints[cleaned] = "url literal in object/message text"
        for host, port in _HOSTPORT_RE.findall(text):
            ep = f"{host}:{port}"
            if ep not in endpoints:
                endpoints[ep] = "host+port argument (udp/osc)"
        for port in _LISTEN_RE.findall(text):
            ep = f"*:{port}"
            if ep not in endpoints:
                endpoints[ep] = "udp listen port (inbound)"
    out: list[Finding] = []
    for ep, how in sorted(endpoints.items()):
        out.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"{name}: network endpoint ({how}): {ep}",
                detail={
                    "url": ep,
                    "status": "likely-dead",
                    "handling": "check archive / proxy / serve-from-archive (wbc/pywb); "
                    "an http:// endpoint may now 301→https and break a redirect-blind fetcher",
                    "found_via": how,
                    "module_id": "max_msp",
                    "via": "max_patch",
                },
                evidence=f"{how} in {name}",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


def _externals_finding(target: str, name: str, state: dict) -> Finding | None:
    """Object classes not recognised as stock Max/MSP/Jitter → candidate third-party externals."""
    candidates: list[str] = []
    for cls in sorted(set(state["classes"])):
        low = cls.lower()
        if low in _STOCK_OBJECTS or low in _CAPABILITY_OBJECTS:
            continue
        if any(low.startswith(p) for p in _STOCK_PREFIXES):
            continue
        candidates.append(cls)
    # bpatcher/abstraction file references are dependencies too.
    refs = sorted(set(state["referenced_files"]))
    if not candidates and not refs:
        return None
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: {len(candidates)} candidate third-party external(s) / "
        f"{len(refs)} referenced abstraction(s) — verify Max package requirements",
        detail={
            "from": name,
            "module_id": "max_msp",
            "signal": "candidate-externals",
            "candidate_externals": candidates,
            "referenced_abstractions": refs,
            "note": "unrecognised object classes are CANDIDATE third-party externals (the stock "
            "vocabulary here is not exhaustive) — the LLM judges which are real packages",
            "needs_llm_opinion": True,
            "via": "max_patch-externals",
        },
        evidence=f"{len(candidates)} class(es) not in the recognised stock/Jitter set",
        source_tool=_SRC,
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _analyze_pmax(target: str, name: str, raw: bytes, context: IntakeReport) -> list[Finding]:
    """A Max 2.x/3.x binary patch -> the same findings a ``.maxpat`` yields, plus a coverage note.

    Max 4+ refuses these files outright, so without this walk a 1990s Max artwork reads as an opaque
    blob. The walk is a token pass, never an execution.
    """
    try:
        state = _parse_pmax(raw)
    except Exception as exc:  # a corrupt stream degrades to a note — never raises into the pipeline
        return [
            _note(target, name, f"binary max patch could not be walked ({exc})", Confidence.LOW)
        ]
    if not state["classes"] and not state["texts"]:
        return [_note(target, name, "binary max patch carries no readable objects", Confidence.LOW)]
    findings: list[Finding] = [_pmax_container_finding(target, name, state)]
    findings.extend(_capability_findings(target, name, state))
    findings.extend(_hardware_findings(target, name, state))
    findings.extend(_endpoint_findings(target, name, state))
    ext = _externals_finding(target, name, state)
    if ext:
        findings.append(ext)
    # Write the recovered text form so the patch enters the SOURCE inventory, not just the findings
    # list. Without this the analyst never reads the work — it only ever sees fragments about it.
    struct_f = _structure_finding(target, name, state.get("_statements") or [])
    if struct_f:
        findings.append(struct_f)
    findings.extend(_flow_findings(target, name, state.get("_statements") or []))
    written = _write_pmax_source(target, state.get("_statements") or [])
    if written:
        outdir, path = written
        findings.append(_decompile_finding(target, name, outdir, path, state.get("statements", 0)))
        from autopsy.domain.phases.causal import record_decompile_results

        record_decompile_results(context, findings[-1:])
    return findings


def _analyze_text_patch(target: str, name: str, raw: bytes) -> list[Finding]:
    """A ``max v2;`` text patch -> the same findings as its binary twin."""
    try:
        state = _parse_mxt(raw)
    except Exception as exc:
        return [_note(target, name, f"text max patch could not be parsed ({exc})", Confidence.LOW)]
    if not state["classes"] and not state["texts"]:
        return [_note(target, name, "text max patch carries no readable objects", Confidence.LOW)]
    findings: list[Finding] = [_pmax_container_finding(target, name, state)]
    findings.extend(_capability_findings(target, name, state))
    findings.extend(_hardware_findings(target, name, state))
    findings.extend(_endpoint_findings(target, name, state))
    ext = _externals_finding(target, name, state)
    if ext:
        findings.append(ext)
    stmts = mxt_statements(raw.decode("mac-roman", "replace"))
    struct_f = _structure_finding(target, name, stmts)
    if struct_f:
        findings.append(struct_f)
    findings.extend(_flow_findings(target, name, stmts))
    return findings


def _sibling_colls(target: str, root) -> dict[str, dict[str, list[str]]]:
    """``coll NAME`` without embedded data reads the file NAME beside the patch: parse those files."""
    out = {}
    for n in coll_names(root):
        f = Path(target).with_name(n)
        try:
            if f.is_file() and f.stat().st_size < 1_000_000:
                out[n] = parse_coll(f.read_bytes().decode("mac-roman", "replace"))
        except OSError:
            continue
    return out


def _midi_emit_finding(target: str, name: str, root, colls: dict) -> Finding | None:
    outs = midi_out(root, colls)
    if not outs:
        return None
    for o in outs:
        o["channels"] = channel_values(o["channel_from"]) or (
            [o["default_channel"]] if o["default_channel"] else []
        )
        # the channels the work's own settings set (a value read from a coll file), vs constants
        o["configured_channels"] = channel_values([c for c in o["channel_from"] if "value" in c])
    chans = sorted({c for o in outs for c in o["channels"]})
    return Finding(
        kind="midi-emit",
        layer=Layer.GUEST,
        summary=f"{name}: sends MIDI from {len(outs)} output object(s) on channel(s) "
        f"{', '.join(map(str, chans)) or 'set at run time'}",
        detail={"from": name, "module_id": "max_msp", "channels": chans, "outputs": outs},
        evidence="noteout/ctlout/pgmout channel inlets traced through the patcher tree"
        + (f"; settings read from {', '.join(colls)}" if colls else ""),
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _structure_finding(target: str, name: str, statements: list[list]) -> Finding | None:
    """Patcher tree, menus, tables, presets and the labelled parameter table (``max_semantics``)."""
    try:
        s = summary(build_tree(statements))
    except Exception as exc:  # a malformed stream must not cost the other findings
        _log.warning("max_patch: structure of %s not built (%s)", target, exc)
        return None
    if len(s["patchers"]) <= 1 and not (s["menus"] or s["tables"] or s["parameters"]):
        return None
    named = [p for p in s["parameters"] if p["label"]]
    return Finding(
        kind="patch-structure",
        layer=Layer.GUEST,
        summary=f"{name}: {len(s['patchers'])} patcher(s), {len(named)} labelled parameter(s), "
        f"{len(s['menus'])} menu(s), {len(s['tables'])} table(s)",
        detail={"from": name, "module_id": "max_msp", **s},
        evidence="patcher tree rebuilt from the decoded statements; parameter names = adjacent comments",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _flow_findings(target: str, name: str, statements: list[list]) -> list[Finding]:
    """Data-flow findings: MIDI outputs with their channels, settings resolved from sibling colls."""
    try:
        root = build_tree(statements)
        colls = _sibling_colls(target, root)
        f = _midi_emit_finding(target, name, root, colls)
    except Exception as exc:  # never cost the other findings
        _log.warning("max_patch: data flow of %s not traced (%s)", target, exc)
        return []
    return [f] if f else []


def _flavour(state: dict) -> str:
    """How to name this patch generation in a summary."""
    return (
        "BINARY patch ('pmax', Max 2.x/3.x era)" if state.get("pmax") else "TEXT patch ('max v2;')"
    )


def _flavour_version(state: dict) -> str:
    if state.get("pmax"):
        return "2.x/3.x (binary patcher — Max 4+ cannot open it)"
    return "2.x+ (text patcher — 'max v2;')"


def _pmax_container_finding(target: str, name: str, state: dict) -> Finding:
    """The binary-patcher counterpart of ``_container_finding`` (no ``appversion`` exists here).

    Reports how much of the stream was understood: a patch whose walk never reached ``#P pop`` is
    reported as PARTIAL rather than silently passed off as a full inventory.
    """
    classes = state["classes"]
    distinct = sorted(set(classes))
    complete = state["complete"]
    coverage = "full" if complete else f"partial ({state['resync_bytes']} byte(s) not interpreted)"
    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=f"{name}: Cycling '74 Max {_flavour(state)} — "
        f"{len(classes)} objects / {state['subpatchers']} subpatcher(s), walk {coverage}",
        detail={
            "from": name,
            "container": "max-patch-binary" if state.get("pmax") else "max-patch-text",
            "module_id": "max_msp",
            "max_version": _flavour_version(state),
            "object_count": len(classes),
            "distinct_classes": distinct,
            "subpatcher_count": state["subpatchers"],
            "patchline_count": state["patchlines"],
            "statements": state["statements"],
            "walk_coverage": coverage,
            "via": "max_patch-pmax-walk" if state.get("pmax") else "max_patch-mxt-parse",
        },
        evidence=f"{state['statements']} statements, {len(distinct)} distinct object classes",
        source_tool=_SRC,
        confidence=Confidence.HIGH if complete else Confidence.MEDIUM,
        target_path=target,
    )


def _analyze_frozen(target: str, name: str, raw: bytes) -> list[Finding]:
    """Frozen ``.mxf``/``.mxb`` — bounded strings URL scan + a note pointing at the ``.maxpat`` sidecar.

    ``demxf`` (github.com/akx/demxf, MIT) can unfreeze these back to ``.maxpat`` — a deep-reader follow-up
    when only a frozen copy survives; for now we degrade to the sidecar pointer + a strings endpoint scan.
    """
    text = raw.decode("latin-1", "replace")
    findings: list[Finding] = [
        _note(
            target,
            name,
            "frozen Max binary patch (.mxf/.mxb) — no JSON graph. Prefer the .maxpat sidecar "
            "(a saved bundle usually ships one); a lone frozen patch can be opened in Max and "
            "re-saved as .maxpat, or unfrozen with demxf, to recover the object graph",
            Confidence.MEDIUM,
            module_id="max_msp",
        )
    ]
    seen: set[str] = set()
    for raw_url in _URL_RE.findall(text):
        cleaned = clean_url(raw_url)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            findings.append(
                Finding(
                    kind="dead-link",
                    layer=Layer.NETWORK,
                    summary=f"{name}: network endpoint (strings scan of .mxf): {cleaned}",
                    detail={
                        "url": cleaned,
                        "status": "likely-dead",
                        "handling": "check archive / proxy (wbc/pywb)",
                        "found_via": "mxf-strings-scan",
                        "module_id": "max_msp",
                        "via": "max_patch",
                    },
                    evidence=f"URL literal in .mxf strings ({name})",
                    source_tool=_SRC,
                    confidence=Confidence.MEDIUM,
                    target_path=target,
                )
            )
    return findings


def _note(
    target: str, name: str, msg: str, confidence: Confidence, module_id: str | None = None
) -> Finding:
    detail: dict[str, object] = {"from": name, "reason": msg}
    if module_id:
        detail["module_id"] = module_id
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: {msg}",
        detail=detail,
        evidence="max_patch",
        source_tool=_SRC,
        confidence=confidence,
        target_path=target,
    )


__all__ = ["max_patch"]
