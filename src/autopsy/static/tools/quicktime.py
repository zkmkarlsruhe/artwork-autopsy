"""Static tool: ``quicktime`` — QuickTime ``.mov`` atom walk + codec-runtime verdict (DESIGN §4).

QuickTime (and its descendant, MP4/ISO-BMFF) is an ATOM/box container: ``[size u32 BE][type 4cc]``
followed by a payload that is either raw bytes or more atoms. This tool is a bounded, pure-python
atom walker (``struct`` only, never a full-file load, never an execution) that answers the two
conservation questions bytes alone can settle:

  * CONTAINER — is this classic QuickTime (``ftyp`` major brand ``qt  ``, or no ``ftyp`` at all with
    a bare ``moov``/``mdat`` — the pre-QTFF-spec era) or an ISO-BMFF sibling (``isom``/``mp41``/…)?
  * RUNTIME — walking ``moov -> trak -> mdia -> minf -> stbl -> stsd`` reads every sample
    description's codec 4cc. A handful of legacy Apple/Sorenson/QDesign codecs (``SVQ1``/``SVQ3``/
    ``QDM2``/``QDMC``/``rpza``/``smc ``) have no good FOSS decode path and PIN a period QuickTime 7
    runtime; a handful of others (``cvid``/``rle ``/``jpeg``/``mjpa``/``mjpb``) transcode cleanly
    with ffmpeg/VLC, so access-copy conversion suffices instead of a VM.

Never raises into the pipeline: a truncated/garbage/unrecognized file degrades to a single ``note``
Finding rather than propagating an exception (mirrors ``unpack``'s guarded style and
``java_fingerprint``'s parse-never-execute discipline). Every read is bounded — a hard cap on the
number of atoms walked (zip-bomb-shaped nesting can't blow up the walk) and on stsd sample-entry
count, and the file is never loaded whole (seek-by-size streaming, like ``unpack``/``java_fingerprint``).
"""

from __future__ import annotations

import io
import shutil
import struct
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.mac_resource import resource_fork, resources

_SRC = "quicktime (python atom-walker)"

#: Hard cap on total atoms walked across the whole recursive tree — the zip-bomb-shaped-nesting
#: DoS guard (an atom tree crafted to be enormously deep/wide can't blow up the walk).
_MAX_ATOMS = 4096
#: Hard cap on recursion depth — containers can only legitimately nest a handful of levels deep
#: (moov/trak/mdia/minf/stbl/udta/edts/meta); this also keeps us well under Python's recursion limit.
_MAX_DEPTH = 64
#: Sample-description entries per stsd we're willing to read — real files have a handful.
_MAX_STSD_ENTRIES = 64

_HEADER_SIZE = 8  # u32 size + 4cc type
_EXT_HEADER_SIZE = 16  # + u64 extended size (size field == 1)

#: Atom types that are themselves containers of more atoms — the only ones we ever recurse into.
_CONTAINER_TYPES = frozenset({"moov", "trak", "mdia", "minf", "stbl", "udta", "edts", "meta"})

#: QTVR panorama/object-movie atoms — QuickTime-only, no FOSS viewer (DESIGN: display-fidelity note).
_QTVR_ATOMS = frozenset({"pano", "qtvr"})

#: Legacy codec 4ccs with no good FOSS decode path — pin a period QuickTime 7 runtime.
_QT_ONLY_CODECS = frozenset({"SVQ1", "SVQ3", "QDM2", "QDMC", "rpza", "smc "})
#: Codec 4ccs that ffmpeg/VLC transcode cleanly — access-copy conversion suffices, no VM needed.
#: The modern half matters as much as the legacy half: a work that ships H.264/AAC was reported as
#: "unrecognized codec — human triage needed" at LOW confidence, because the table only listed the
#: 1990s codecs the tool was written to worry about. A false alarm on the most common codecs there
#: are costs a conservator's attention on every modern member of a bundle.
_FFMPEG_CODECS = frozenset(
    {
        # 1990s QuickTime codecs a modern ffmpeg still decodes
        "cvid",
        "rle ",
        "jpeg",
        "mjpa",
        "mjpb",
        "raw ",
        "8bps",
        "cinepak",
        # MPEG-4 / ISO-BMFF era video
        "avc1",
        "avc3",
        "hvc1",
        "hev1",
        "mp4v",
        "s263",
        "h263",
        # audio
        "mp4a",
        "samr",
        ".mp3",
        "ac-3",
        "alac",
        "sowt",
        "twos",
        "in24",
        "lpcm",
        "ulaw",
        "alaw",
    }
)

#: ISO-BMFF/MP4-family major brands (NOT the QuickTime runtime).
_MP4_BRANDS = frozenset(
    {"isom", "iso2", "iso4", "iso5", "iso6", "mp41", "mp42", "M4V ", "M4A ", "3gp4", "3gp5", "avc1"}
)
#: The classic-QuickTime major brand.
_QT_BRAND = "qt  "

#: Top-level atom types a classic QuickTime data fork starts with — matched at byte 4 so a movie the
#: Finder knew by its type code (``MooV``) and that carries no ``.mov`` suffix still reaches the tools.
QT_ATOM_MAGIC = tuple((4, t) for t in (b"moov", b"mdat", b"wide", b"pnot"))
#: Largest data fork copied to build a probe-able movie from a resource-fork ``moov`` (a u32 atom size
#: must still describe the patched ``mdat``).
_MAX_MERGE_BYTES = 1 << 30


class _Budget:
    """Mutable atom counter shared across the whole recursive walk (the bound that matters)."""

    __slots__ = ("atoms",)

    def __init__(self) -> None:
        self.atoms = 0


# ---------------------------------------------------------------------------
# The atom walker — bounded, streaming (seek-by-size, never a whole-file load).
# ---------------------------------------------------------------------------


def _iter_atoms(fh, start: int, end: int, budget: _Budget):
    """Yield ``(type, header_start, payload_start, payload_end)`` for atoms in ``[start, end)``.

    ``size == 1`` -> next 8 bytes are the real (64-bit) size; ``size == 0`` -> extends to ``end``.
    Every step makes strictly forward progress (``atom_end > offset`` is enforced), so a corrupt or
    adversarial size field can't spin the loop — it just ends the walk at this level.
    """
    offset = start
    while offset + _HEADER_SIZE <= end:
        if budget.atoms >= _MAX_ATOMS:
            return
        budget.atoms += 1
        fh.seek(offset)
        header = fh.read(_HEADER_SIZE)
        if len(header) < _HEADER_SIZE:
            return
        size, raw_type = struct.unpack(">I4s", header)
        atype = raw_type.decode("latin-1", "replace")
        payload_start = offset + _HEADER_SIZE
        if size == 1:
            ext = fh.read(8)
            if len(ext) < 8:
                return
            (size,) = struct.unpack(">Q", ext)
            payload_start = offset + _EXT_HEADER_SIZE
        elif size == 0:
            size = end - offset
        if size < payload_start - offset:
            return  # declared size smaller than its own header — corrupt, stop this level
        atom_end = min(offset + size, end)
        if atom_end <= offset:
            return  # no forward progress possible — corrupt, stop this level
        yield atype, offset, payload_start, atom_end
        offset = atom_end


def _parse_stsd(fh, payload_start: int, payload_end: int) -> list[str]:
    """Read the codec 4cc of each sample-description entry in an ``stsd`` box.

    Layout: 1 byte version + 3 bytes flags + u32 entry_count, then per entry a plain
    ``[size u32][format 4cc]`` header (we only need the format; codec-specific payload is skipped
    via the entry's own size). Bounded to ``_MAX_STSD_ENTRIES`` and to ``payload_end``.
    """
    codecs: list[str] = []
    fh.seek(payload_start)
    header = fh.read(8)
    if len(header) < 8:
        return codecs
    entry_count = struct.unpack(">I", header[4:8])[0]
    offset = payload_start + 8
    for _ in range(min(entry_count, _MAX_STSD_ENTRIES)):
        if offset + 8 > payload_end:
            break
        fh.seek(offset)
        entry_header = fh.read(8)
        if len(entry_header) < 8:
            break
        entry_size, entry_format = struct.unpack(">I4s", entry_header)
        if entry_size < 8:
            break
        codecs.append(entry_format.decode("latin-1", "replace"))
        offset += entry_size
    return codecs


def _walk(fh, start: int, end: int, budget: _Budget, state: dict, depth: int) -> None:
    """Recursively walk atoms, collecting top-level types, stsd codecs, ftyp brand, QTVR atoms."""
    if depth > _MAX_DEPTH:
        return
    for atype, _hstart, payload_start, payload_end in _iter_atoms(fh, start, end, budget):
        if depth == 0:
            state["top_types"].append(atype)
        if atype in _QTVR_ATOMS:
            state["special"].add(atype)
        if atype == "ftyp" and state["ftyp_brand"] is None:
            fh.seek(payload_start)
            brand = fh.read(4)
            if len(brand) == 4:
                state["ftyp_brand"] = brand.decode("latin-1", "replace")
        if atype == "stsd":
            state["codecs"].extend(_parse_stsd(fh, payload_start, payload_end))
            continue  # stsd's payload is sample entries, not nested atoms — don't recurse into it
        if atype in _CONTAINER_TYPES and payload_end > payload_start:
            _walk(fh, payload_start, payload_end, budget, state, depth + 1)


def _walk_file(target: str) -> dict:
    path = Path(target)
    size = path.stat().st_size
    budget = _Budget()
    state: dict = {"top_types": [], "codecs": [], "special": set(), "ftyp_brand": None}
    with path.open("rb") as fh:
        _walk(fh, 0, size, budget, state, depth=0)
    return state


def _is_sidecar(p: Path) -> bool:
    """An AppleDouble ``._name`` sidecar inherits its movie's suffix but holds the resource fork and
    FinderInfo, not atoms — ``mac_resource``'s member; read through ``fork_moov``, never walked."""
    if not p.name.startswith("._"):
        return False
    try:
        with p.open("rb") as fh:
            return fh.read(4) == b"\x00\x05\x16\x07"
    except OSError:
        return False  # unreadable: the tool's own guarded read degrades it as before


def fork_moov(target: str) -> bytes:
    """The ``moov`` atom a classic-Mac movie keeps as a ``moov`` RESOURCE (in its AppleDouble ``._name``
    sidecar) while the data fork holds only ``mdat`` — b"" when the data fork has its own ``moov``,
    is no QuickTime atom stream, or no such resource exists. QuickTime wrote movies this way ("not
    self-contained for other platforms"); the chunk offsets in that ``moov`` point into the data fork.
    """
    p = Path(target)
    side = p.with_name("._" + p.name)
    if not side.is_file():
        return b""
    with p.open("rb") as fh:
        size = p.stat().st_size
        top = [a for a, *_ in _iter_atoms(fh, 0, size, _Budget())]
    if "moov" in top or (size and not {"mdat", "wide", "pnot", "free", "skip"} & set(top)):
        return b""
    for _id, body in resources(resource_fork(str(side)), "moov"):
        if body[4:8] == b"moov":
            return body
    return b""


@contextmanager
def fork_movie(target: str) -> Iterator[str | None]:
    """A temporary self-contained copy of a movie whose ``moov`` lives in its resource fork: the data
    fork with a to-EOF (size 0) atom given its real size, then the ``moov`` appended — the offsets
    stay valid because they count from the data fork's first byte. Yields ``None`` when there is
    nothing to merge or the data fork is over the copy cap; the copy is removed on exit."""
    moov = fork_moov(target)
    size = Path(target).stat().st_size if moov else 0
    if not moov or size > _MAX_MERGE_BYTES:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="autopsy-qt-") as tmp:
        out = Path(tmp) / "movie.mov"
        with open(target, "rb") as src, out.open("w+b") as dst:
            shutil.copyfileobj(src, dst)
            for _a, hstart, _ps, end in list(_iter_atoms(dst, 0, size, _Budget())):
                dst.seek(hstart)
                if dst.read(4) == b"\0\0\0\0":
                    dst.seek(hstart)
                    dst.write(struct.pack(">I", end - hstart))
            dst.seek(size)
            dst.write(moov)
        yield str(out)


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="quicktime",
    phases=(1, 3),
    handles_ext=(".mov", ".qt", ".qtl"),
    handles_mime=("video/quicktime",),
    handles_magic=QT_ATOM_MAGIC,
    handles_finder_type=("MooV",),
    description="QuickTime atom walk + stsd codec 4cc -> runtime-vs-transcode verdict.",
)
def quicktime(target: str, context: IntakeReport) -> list[Finding]:
    """Walk a QuickTime file's atom tree and classify its container + codec runtime.

    ``.qtl`` files are a small XML media-link, not a movie — handled separately. Never raises: a
    parse failure degrades to a single ``note`` Finding.
    """
    p = Path(target)
    if not p.is_file() or _is_sidecar(p):
        return []
    try:
        if p.suffix.lower() == ".qtl":
            return _analyze_qtl(target)
        return _analyze_mov(target)
    except Exception as exc:  # a corrupt/adversarial file must never fatal the static pass
        return [_degraded_finding(target, p.name, exc)]


def _degraded_finding(target: str, name: str, reason: object) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: quicktime atom walk could not parse ({reason})",
        detail={"from": name, "reason": str(reason)},
        evidence="quicktime (degraded)",
        source_tool=_SRC,
        confidence=Confidence.LOW,
        target_path=target,
    )


def _analyze_qtl(target: str) -> list[Finding]:
    """``.qtl`` is a tiny XML media-link pointing at the real media — sniff and note it, no atoms."""
    name = Path(target).name
    head = Path(target).read_bytes()[:4096]
    text = head.decode("utf-8", "replace")
    if "<?xml" not in text and "<embed" not in text:
        return [_degraded_finding(target, name, "not a recognizable QTL media-link")]
    return [
        Finding(
            kind="note",
            layer=Layer.GUEST,
            summary=f"{name}: QuickTime media-link (.qtl) — points at the real media, not a movie itself",
            detail={"from": name, "format": "qtl-media-link", "via": "qtl-xml-sniff"},
            evidence="<?xml / <embed sniff in first 4KiB",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


def _analyze_mov(target: str) -> list[Finding]:
    name = Path(target).name
    state = _walk_file(target)

    moov = b"" if "moov" in state["top_types"] else fork_moov(target)
    if moov:
        _walk(io.BytesIO(moov), 0, len(moov), _Budget(), state, depth=0)

    if not state["top_types"]:
        # Not even one atom header could be read — too short/garbage to be ISO-BMFF at all.
        return [_degraded_finding(target, name, "no valid QuickTime/ISO-BMFF atoms found")]

    findings: list[Finding] = [
        _container_finding(target, name, state["top_types"], state["ftyp_brand"]),
        _runtime_finding(target, name, state["codecs"]),
    ]
    if moov:
        findings.append(_fork_moov_finding(target, name, len(moov)))
    if state["special"]:
        findings.append(_qtvr_finding(target, name, state["special"]))
    return findings


def _container_finding(
    target: str, name: str, top_types: list[str], ftyp_brand: str | None
) -> Finding:
    if ftyp_brand == _QT_BRAND:
        container, evidence, confidence = (
            "quicktime",
            f"ftyp major brand {ftyp_brand!r}",
            Confidence.HIGH,
        )
    elif ftyp_brand in _MP4_BRANDS:
        container, evidence, confidence = "mp4", f"ftyp major brand {ftyp_brand!r}", Confidence.HIGH
    elif ftyp_brand is not None:
        container = "iso-bmff (unrecognized ftyp brand)"
        evidence, confidence = f"ftyp major brand {ftyp_brand!r}", Confidence.MEDIUM
    elif "moov" in top_types or "mdat" in top_types:
        container = "quicktime"
        evidence = "no ftyp; moov/mdat present (classic pre-QTFF-spec QuickTime)"
        confidence = Confidence.HIGH
    else:
        container, evidence, confidence = (
            "unknown",
            "no ftyp, no moov/mdat in top-level atoms",
            Confidence.LOW,
        )

    return Finding(
        kind="content-type",
        layer=Layer.GUEST,
        summary=f"{name}: container = {container}",
        detail={
            "from": name,
            "container": container,
            "top_level_atoms": top_types,
            "ftyp_brand": ftyp_brand,
        },
        evidence=evidence,
        source_tool=_SRC,
        confidence=confidence,
        target_path=target,
    )


def _runtime_finding(target: str, name: str, codecs: list[str]) -> Finding:
    unique_codecs = sorted(set(codecs))
    needs_qt = [c for c in unique_codecs if c in _QT_ONLY_CODECS]
    unknown = [c for c in unique_codecs if c not in _QT_ONLY_CODECS and c not in _FFMPEG_CODECS]

    if needs_qt:
        verdict = "needs_quicktime"
        handling = "needs QuickTime 7 runtime in a period VM"
        kind, confidence = "runtime", Confidence.HIGH
    elif unique_codecs and not unknown:
        verdict = "ffmpeg_suffices"
        handling = "ffmpeg/VLC transcode-for-access suffices"
        kind, confidence = "runtime", Confidence.HIGH
    elif unique_codecs:
        verdict = "unknown-codec"
        handling = "unrecognized codec 4cc(s) in stsd; re-deep-read or human triage needed"
        kind, confidence = "re-deep-read", Confidence.LOW
    else:
        verdict = "no-stsd-found"
        handling = "no sample-description (stsd) codecs found in atom walk; re-deep-read needed"
        kind, confidence = "re-deep-read", Confidence.LOW

    codec_label = ", ".join(unique_codecs) if unique_codecs else "none found"
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary=f"{name}: codec verdict = {verdict}"
        + (f" ({codec_label})" if unique_codecs else ""),
        detail={
            "from": name,
            "module_id": "quicktime",
            "codecs": unique_codecs,
            "verdict": verdict,
            "handling": handling,
        },
        evidence=f"stsd sample-description 4cc(s): {codec_label}",
        source_tool=_SRC,
        confidence=confidence,
        target_path=target,
    )


def _fork_moov_finding(target: str, name: str, moov_bytes: int) -> Finding:
    return Finding(
        kind="packaging",
        layer=Layer.GUEST,
        summary=f"{name}: movie header (moov) lives only in the resource fork — a data-fork-only "
        "copy (zip, web upload, plain cp) is a headerless mdat no player opens",
        detail={
            "from": name,
            "moov_source": "resource fork",
            "moov_bytes": moov_bytes,
            "carrier_path": f"._{name}",
        },
        evidence="'moov' resource in the AppleDouble sidecar; no top-level moov atom in the data fork",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _qtvr_finding(target: str, name: str, special: set[str]) -> Finding:
    atoms = sorted(special)
    return Finding(
        kind="note",
        layer=Layer.HOST,
        summary=f"{name}: QTVR panorama/object-movie atom(s) present ({', '.join(atoms)}) "
        "— QuickTime-only, no FOSS viewer",
        detail={"from": name, "atoms": atoms, "via": "qtvr-atom-sniff"},
        evidence=f"atom type(s) {atoms} found in atom tree",
        source_tool=_SRC,
        confidence=Confidence.MEDIUM,
        target_path=target,
    )
