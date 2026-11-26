"""Static tool: ``qt_behavior`` — PARSE-ONLY lift of a QuickTime movie's IDENTITY-DEFINING behaviour.

The sibling ``quicktime`` tool answers the codec-runtime question (which decoder a ``.mov`` pins). This
tool answers a different one: WHAT DOES THE MOVIE DO? A ``.mov`` is often just linear playback, but
QuickTime is also a born-digital-art RUNTIME — wired sprite tracks run actions, HREF/text tracks carry
clickable URLs, QTVR ``pano``/``qtvr`` tracks are navigable panoramas, chapter tracks add non-linear
navigation, and ``dref``/``url `` data references or a ``.qtl`` media-link stream external media over the
net. Those are the behaviours that make the movie an interactive work rather than a video file, so this
tool lifts them into ``behavior`` / ``fetch-mechanism`` Findings that ``domain.behavior._lift_code_semantics``
turns into behavior-map nodes.

PARSE, NEVER EXECUTE (DESIGN §2.2 / §4): we walk the atom tree with ``struct`` and read a bounded byte
window for URLs. We never open the movie in a player or run a wired action. Every read is bounded (atom
budget, recursion depth, a byte cap on the URL scan) and nothing raises into the pipeline — a
corrupt/garbage file degrades to ``[]`` (the codec tool already emits the "could not parse" note).

Atoms we read (https://developer.apple.com/documentation/quicktime-file-format):
  ``moov -> trak -> mdia -> hdlr``  the media handler (``mhlr``) subtype IS the track type (``soun``/
                                    ``vide``/``sprt``/``qtvr``/``text``/...); ISO/MP4 puts it at the
                                    same offset with a zero component-type.
  ``... -> minf -> stbl -> stsd``   each sample description's codec 4cc (named when cheap).
  ``trak -> tref``                  child atom types are track-reference kinds (``chap`` == chapter track).
  ``dref``/``rmra -> rdrf``         data references: an ``alis`` / relative ``url `` names an external
                                    file, an absolute ``url `` a net source (parsed, not scanned).
  ``moov`` (udta, dref, ...)        embedded ``http(s)://`` / ``rtsp://`` references (bounded raw scan).
  text/sprite/Flash track samples   HREF/wired-action URLs, located via ``stco``/``stsc``/``stsz`` —
                                    the only ``mdat`` bytes read; video/sound payload never is.
"""

from __future__ import annotations

import io
import re
import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.quicktime import QT_ATOM_MAGIC, _is_sidecar, fork_moov

_SRC = "qt_behavior (python atom-walker)"

#: Bounds (mirror the ``quicktime`` tool's zip-bomb-shaped-nesting discipline).
_MAX_ATOMS = 4096  # total atoms walked across the whole tree
_MAX_DEPTH = 64  # legitimate nesting is a handful deep
_MAX_STSD_ENTRIES = 64  # sample-description entries per stsd
_URL_SCAN_CAP = 8 << 20  # bytes of the moov region we regex for URLs (metadata, never mdat video)
_MAX_URLS = 32  # distinct URLs reported

_HEADER = 8  # u32 size + 4cc type

#: Atoms that contain more atoms — the only ones we recurse into.
_CONTAINERS = frozenset(
    {"moov", "trak", "mdia", "minf", "stbl", "udta", "edts", "meta", "dinf", "rmra", "rmda"}
)
#: Tracks whose SAMPLES are structure, not payload: HREF/text samples carry clickable URLs, wired
#: sprite and Flash-track samples carry their actions' URLs. Read sample by sample (stco/stsc/stsz).
_REF_SAMPLE_TRACKS = frozenset({"text", "sbtl", "sprt", "flsh"})
_SAMPLE_SCAN_CAP = 1 << 20  # bytes of such samples read per movie
_MAX_DREFS = 64

#: QuickTime media-handler subtype 4cc -> (human name, is-this-the-interactive/identity part).
_MEDIA_TYPES: dict[str, tuple[str, bool]] = {
    "vide": ("video", False),
    "soun": ("sound", False),
    "musi": ("music (QuickTime music / MIDI)", False),
    "MPEG": ("MPEG stream", False),
    "strm": ("streaming", False),
    "tmcd": ("timecode", False),
    "text": ("text", False),  # a text track is only interactive if it carries HREF URLs (below)
    "sbtl": ("subtitle", False),
    "clcp": ("closed-caption", False),
    "twen": ("tween (interpolated animation)", False),
    "sprt": ("sprite (wired actions)", True),  # INTERACTIVE: wired-sprite scripting
    "qtvr": ("QTVR controller (navigable panorama/object)", True),  # INTERACTIVE
    "pano": ("QTVR panorama", True),  # INTERACTIVE
    "obje": ("QTVR object movie", True),  # INTERACTIVE
    "flsh": ("Flash track", True),  # INTERACTIVE: embedded ActionScript movie
}

#: External-reference URL schemes worth surfacing as a net dependency (dref url / HREF / udta / qtl).
_URL_RE = re.compile(rb"(?:https?|rtsp|rtmp|mms)://[^\s\x00<>\"'\\)]{1,300}")
#: A QuickTime HREF in a text sample: ``<target>`` (``A<...>`` = auto-load), target a URL or a file.
_HREF_RE = re.compile(rb"<([^<>\s\x00]{1,255})>")


def _iter_atoms(fh, start: int, end: int, budget: list[int]):
    """Yield ``(type, payload_start, payload_end)`` for atoms in ``[start, end)`` — bounded/streaming.

    ``size == 1`` -> next 8 bytes are the real 64-bit size; ``size == 0`` -> extends to ``end``. Every
    step makes strictly forward progress, so a corrupt/adversarial size can't spin the loop.
    """
    offset = start
    while offset + _HEADER <= end:
        if budget[0] >= _MAX_ATOMS:
            return
        budget[0] += 1
        fh.seek(offset)
        header = fh.read(_HEADER)
        if len(header) < _HEADER:
            return
        size, raw_type = struct.unpack(">I4s", header)
        payload_start = offset + _HEADER
        if size == 1:
            ext = fh.read(8)
            if len(ext) < 8:
                return
            (size,) = struct.unpack(">Q", ext)
            payload_start = offset + 16
        elif size == 0:
            size = end - offset
        if size < payload_start - offset:
            return  # declared size smaller than its own header — corrupt, stop this level
        atom_end = min(offset + size, end)
        if atom_end <= offset:
            return  # no forward progress — corrupt, stop this level
        yield raw_type.decode("latin-1", "replace"), payload_start, atom_end
        offset = atom_end


def _read_hdlr_subtype(fh, payload_start: int, payload_end: int) -> str | None:
    """Media/handler type 4cc from an ``hdlr`` atom.

    Classic QuickTime: ``[ver+flags 4][component-type 4 == 'mhlr'/'dhlr'][component-subtype 4]...`` — the
    media type is the subtype, but ONLY for the media handler (``mhlr``); the data handler (``dhlr`` in
    ``minf``) carries a data-ref type we must not mistake for a track type. ISO/MP4: the component-type
    slot is zero and ``handler_type`` sits in the same subtype slot, so we accept that too.
    """
    fh.seek(payload_start)
    data = fh.read(min(12, payload_end - payload_start))
    if len(data) < 12:
        return None
    comp_type, subtype = data[4:8], data[8:12]
    if comp_type == b"mhlr" or comp_type == b"\x00\x00\x00\x00":
        return subtype.decode("latin-1", "replace")
    return None  # 'dhlr' data handler (or unknown) — not a track's media type


def _read_stsd_codecs(fh, payload_start: int, payload_end: int) -> list[str]:
    """Codec 4cc of each sample-description entry (bounded) — for a concrete "plays X" summary."""
    fh.seek(payload_start)
    head = fh.read(8)
    if len(head) < 8:
        return []
    entry_count = struct.unpack(">I", head[4:8])[0]
    codecs: list[str] = []
    offset = payload_start + 8
    for _ in range(min(entry_count, _MAX_STSD_ENTRIES)):
        if offset + 8 > payload_end:
            break
        fh.seek(offset)
        entry = fh.read(8)
        if len(entry) < 8:
            break
        entry_size, fmt = struct.unpack(">I4s", entry)
        if entry_size < 8:
            break
        codecs.append(fmt.decode("latin-1", "replace"))
        offset += entry_size
    return codecs


def _walk(fh, start: int, end: int, depth: int, budget: list[int], state: dict, track: dict | None):
    """Recursively walk atoms, filling ``state`` (top types, tracks, moov byte-range) — bounded."""
    if depth > _MAX_DEPTH:
        return
    for atype, ps, pe in _iter_atoms(fh, start, end, budget):
        if depth == 0:
            state["top"].append(atype)
            if atype == "moov":
                state["moov_range"] = (ps, pe)
        if atype == "trak":
            t: dict = {"media": None, "codecs": [], "refs": set()}
            state["tracks"].append(t)
            _walk(fh, ps, pe, depth + 1, budget, state, t)
        elif atype == "hdlr":
            sub = _read_hdlr_subtype(fh, ps, pe)
            if track is not None and track["media"] is None and sub:
                track["media"] = sub
        elif atype == "stsd":
            if track is not None:
                track["codecs"].extend(_read_stsd_codecs(fh, ps, pe))
            # stsd payload is sample entries, not nested atoms — never recurse into it.
        elif atype in ("stco", "co64", "stsz", "stsc"):
            # hdlr (in mdia) precedes stbl (in minf), so the track type is already known here.
            if track is not None and track["media"] in _REF_SAMPLE_TRACKS:
                track[atype] = _read_table(fh, atype, ps, pe)
        elif atype == "dref":
            _read_dref(fh, ps, pe, state)
        elif atype == "rdrf":
            # reference-movie data ref: [flags 4][data-ref type 4][size 4][data]
            fh.seek(ps)
            hdr = fh.read(12)
            if len(hdr) == 12:
                (size,) = struct.unpack(">I", hdr[8:12])
                state["drefs"].append((hdr[4:8], fh.read(min(size, pe - ps - 12, 4096))))
        elif atype == "tref":
            # Each child atom's TYPE is a track-reference kind ('chap' == chapter navigation track).
            if track is not None:
                for rtype, _rps, _rpe in _iter_atoms(fh, ps, pe, budget):
                    track["refs"].add(rtype)
        elif atype in _CONTAINERS and pe > ps:
            _walk(fh, ps, pe, depth + 1, budget, state, track)


def _read_table(fh, atype: str, ps: int, pe: int) -> list:
    """A sample table: ``stco``/``co64`` chunk offsets, ``stsz`` sample sizes (``[uniform, count]``
    when uniform), ``stsc`` ``(first_chunk, samples_per_chunk)`` runs — bounded to the atom."""
    fh.seek(ps)
    data = fh.read(min(pe - ps, _SAMPLE_SCAN_CAP))
    if len(data) < 8:
        return []
    if atype == "stsz":
        if len(data) < 12:
            return []
        uniform, count = struct.unpack(">II", data[4:12])
        if uniform:
            return [uniform] * min(count, 4096)
        n = min(count, (len(data) - 12) // 4)
        return list(struct.unpack(f">{n}I", data[12 : 12 + 4 * n]))
    (count,) = struct.unpack(">I", data[4:8])
    width = {"stco": 4, "co64": 8, "stsc": 12}[atype]
    n = min(count, (len(data) - 8) // width)
    if atype == "stsc":
        return [struct.unpack_from(">II", data, 8 + i * 12) for i in range(n)]
    return list(struct.unpack(f">{n}{'I' if width == 4 else 'Q'}", data[8 : 8 + width * n]))


def _read_dref(fh, ps: int, pe: int, state: dict) -> None:
    """Data-reference entries ``[size][type][ver+flags][data]`` — flag 1 = the movie itself (no
    data); an ``alis`` entry is a Mac alias record, a ``url `` entry a C-string URL."""
    fh.seek(ps)
    head = fh.read(8)
    if len(head) < 8:
        return
    offset = ps + 8
    for _ in range(min(struct.unpack(">I", head[4:8])[0], _MAX_DREFS)):
        fh.seek(offset)
        entry = fh.read(12)
        if len(entry) < 12:
            return
        size, dtype, flags = struct.unpack(">I4sI", entry)
        if size < 12 or offset + size > pe:
            return
        if not flags & 1:
            state["drefs"].append((dtype, fh.read(min(size - 12, 4096))))
        offset += size


def _dref_targets(drefs: list[tuple[bytes, bytes]]) -> tuple[list[str], list[str]]:
    """``(urls, file names)`` the external data references point at: an absolute ``url `` is a net
    reference, a relative one a file; an ``alis`` names its target file (Str63 at offset 50)."""
    urls: list[str] = []
    files: list[str] = []
    for dtype, data in drefs:
        if dtype == b"url ":
            ref = data.split(b"\x00", 1)[0].decode("latin-1").strip()
            if ref:
                (urls if _URL_RE.match(ref.encode("latin-1")) else files).append(ref)
        elif dtype == b"alis" and len(data) > 51 and 0 < data[50] <= 63:
            files.append(data[51 : 51 + data[50]].decode("mac_roman"))
    return urls, files


def _scan_samples(fh, tracks: list[dict]) -> tuple[list[str], list[str]]:
    """``(urls, files)`` inside the SAMPLES of text/HREF, sprite and Flash tracks
    (``_REF_SAMPLE_TRACKS``), located through each track's chunk offsets + sample-to-chunk runs +
    sample sizes — the movie's video and sound payload is never read. A text sample's HREF
    (``<target>``) that is not an absolute URL names a file (a link to another movie)."""
    urls: list[str] = []
    files: list[str] = []
    budget = _SAMPLE_SCAN_CAP
    for t in tracks:
        if t["media"] not in _REF_SAMPLE_TRACKS:
            continue
        chunks, sizes, runs = (
            t.get("stco") or t.get("co64") or [],
            t.get("stsz", []),
            t.get("stsc", []),
        )
        sample = run = per = 0
        for ci, off in enumerate(chunks, start=1):
            if budget <= 0 or sample >= len(sizes):
                break
            while run < len(runs) and runs[run][0] <= ci:  # stsc runs ascend by first chunk
                per = runs[run][1]
                run += 1
            length = sum(sizes[sample : sample + per])
            sample += per
            if length <= 0:
                continue
            fh.seek(off)
            blob = fh.read(min(length, budget))
            budget -= len(blob)
            for m in _URL_RE.finditer(blob):
                u = m.group().decode("latin-1", "replace").rstrip(".,);")
                if u not in urls:
                    urls.append(u)
            if t["media"] in ("text", "sbtl"):
                for m in _HREF_RE.finditer(blob):
                    ref = m.group(1).decode("mac_roman")
                    if not _URL_RE.match(m.group(1)) and ref not in files:
                        files.append(ref)
    return urls[:_MAX_URLS], files[:_MAX_URLS]


def _scan_urls(fh, moov_range: tuple[int, int] | None) -> list[str]:
    """Bounded regex for external references in the moov region (dref ``url ``, HREF text, udta)."""
    if not moov_range:
        return []
    start, end = moov_range
    fh.seek(start)
    blob = fh.read(min(end - start, _URL_SCAN_CAP))
    urls: list[str] = []
    for m in _URL_RE.finditer(blob):
        u = m.group().decode("latin-1", "replace").rstrip(".,);")
        if u not in urls:
            urls.append(u)
        if len(urls) >= _MAX_URLS:
            break
    return urls


def _host_of(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]


@register_tool(
    name="qt_behavior",
    phases=(1,),
    handles_ext=(".mov", ".qt", ".qtl", ".mp4", ".m4v", ".m4a", ".3gp"),
    handles_magic=(*QT_ATOM_MAGIC, (4, b"ftyp")),  # + ISO media (same atom tree)
    handles_finder_type=("MooV",),
    description="Parse a QuickTime movie's tracks/refs/URLs into identity-defining behaviour findings.",
)
def qt_behavior(target: str, context: IntakeReport) -> list[Finding]:
    """Lift a QuickTime movie's track inventory, interactive tracks, and net references to behaviours."""
    p = Path(target)
    if not p.is_file() or _is_sidecar(p):
        return []
    try:
        if p.suffix.lower() == ".qtl":
            return _analyze_qtl(target, target)
        return _analyze_mov(target, target)
    except Exception:  # a corrupt/adversarial movie must never fatal the static pass
        return []


def _behavior(member: str, kind_label: str, summary: str, ev: str, **detail: object) -> Finding:
    return Finding(
        kind="behavior",
        layer=Layer.GUEST,
        target_path=member,
        confidence=Confidence.HIGH,
        source_tool=_SRC,
        evidence=ev,
        summary=summary,
        detail={"behavior_kind": kind_label, **detail},
    )


def _analyze_mov(target: str, member: str) -> list[Finding]:
    state: dict = {"top": [], "tracks": [], "moov_range": None, "drefs": []}
    with Path(target).open("rb") as fh:
        _walk(fh, 0, Path(target).stat().st_size, 0, [0], state, None)
        urls = _scan_urls(fh, state["moov_range"])
        # A classic-Mac movie may keep its moov as a resource-fork resource: read the tracks from
        # there (its sample offsets still point into this data fork).
        moov = b"" if state["moov_range"] else fork_moov(target)
        if moov:
            _walk(io.BytesIO(moov), 0, len(moov), 0, [0], state, None)
            urls = _scan_urls(io.BytesIO(moov), state["moov_range"])
        href, href_files = _scan_samples(fh, state["tracks"])
    if not state["top"]:
        return []  # not even one atom header — the codec tool emits the degraded note
    dref_urls, dref_files = _dref_targets(state["drefs"])
    dref_files = list(dict.fromkeys([*dref_files, *href_files]))
    urls = list(dict.fromkeys([*urls, *dref_urls, *href]))[:_MAX_URLS]

    findings: list[Finding] = []

    # 1) TRACK INVENTORY -> what the movie plays (one aggregate node; per-track detail retained).
    named: list[str] = []
    interactive: list[str] = []
    has_text = False
    has_chapter = False
    for t in state["tracks"]:
        mt = t["media"] or "unknown"
        label, is_interactive = _MEDIA_TYPES.get(mt, (f"{mt} track", False))
        codecs = sorted(set(c for c in t["codecs"] if c.strip()))
        named.append(label + (f" [{', '.join(codecs)}]" if codecs else ""))
        if is_interactive:
            interactive.append(label)
        if mt == "text":
            has_text = True
        if "chap" in t["refs"]:
            has_chapter = True
    ev = f"moov atom walk: {len(state['tracks'])} trak(s), top-level {state['top']}" + (
        " (moov from the resource fork)" if moov else ""
    )
    findings.append(
        _behavior(
            member,
            "media-track",
            f"QuickTime movie plays {len(state['tracks'])} track(s): " + "; ".join(named) + ".",
            ev,
            tracks=named,
        )
    )

    # 2) INTERACTIVE tracks — the identity-defining part of interactive QuickTime art.
    ints = list(interactive)
    if has_chapter:
        ints.append("chapter-navigation track (non-linear playback)")
    if has_text and urls:
        ints.append(f"HREF/text track with {len(urls)} clickable URL(s)")
    if ints:
        findings.append(
            _behavior(
                member,
                "interactive",
                "Interactive QuickTime (a runtime, not linear playback): "
                + "; ".join(ints)
                + " — wired/navigable behaviour that a plain video transcode discards.",
                ev,
                features=ints,
            )
        )

    # 3) EMBEDDED URLs -> a network-call behaviour + a per-host fetch-mechanism endpoint.
    findings.extend(_network_findings(member, ev, urls, streamed=True))
    # 4) EXTERNAL FILES the movie's data references play from (a reference movie, an alias to the
    # media on another volume) — the graph links them as reads edges.
    if dref_files:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                target_path=member,
                confidence=Confidence.HIGH,
                source_tool=_SRC,
                evidence=f"{ev}; dref/rdrf data reference(s)",
                summary=f"{Path(member).name} plays media from {len(dref_files)} external file(s): "
                + ", ".join(dref_files[:6]),
                detail={
                    "from": member,
                    "references": dref_files,
                    "via": "quicktime data reference",
                },
            )
        )
    return findings


def _network_findings(member: str, ev: str, urls: list[str], *, streamed: bool) -> list[Finding]:
    if not urls:
        return []
    out: list[Finding] = [
        _behavior(
            member,
            "network-call",
            (
                "Movie references/streams external media over the net: "
                if streamed
                else "Media-link points at external media over the net: "
            )
            + ", ".join(urls[:6])
            + (" …" if len(urls) > 6 else "")
            + ".",
            ev,
            urls=urls,
        )
    ]
    for host in dict.fromkeys(_host_of(u) for u in urls):
        if not host:
            continue
        hurls = [u for u in urls if _host_of(u) == host]
        out.append(
            Finding(
                kind="fetch-mechanism",
                layer=Layer.NETWORK,
                target_path=member,
                confidence=Confidence.HIGH,
                source_tool=_SRC,
                evidence=f"external reference(s) to {host}: {', '.join(hurls[:4])}",
                summary=f"Streams/references external media from {host} (a live net dependency; "
                "a dead source host is often WHY such a movie no longer plays).",
                detail={"host": host, "mechanism": "quicktime-media-reference", "urls": hurls},
            )
        )
    return out


def _analyze_qtl(target: str, member: str) -> list[Finding]:
    """``.qtl`` is a tiny XML QuickTime Media Link — read the ``src`` URL it points at (a net reference)."""
    text = Path(target).read_bytes()[:8192].decode("utf-8", "replace")
    if "<?xml" not in text and "<embed" not in text and "src" not in text.lower():
        return []
    urls: list[str] = []
    for m in re.finditer(r'src\s*=\s*["\']([^"\']+)["\']', text, re.IGNORECASE):
        src = m.group(1).strip()
        if (
            src.startswith(("http://", "https://", "rtsp://", "rtmp://", "mms://"))
            and src not in urls
        ):
            urls.append(src)
    ev = f"{Path(member).name}: QuickTime media-link (.qtl) src attribute(s)"
    if not urls:
        return [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                target_path=member,
                confidence=Confidence.MEDIUM,
                source_tool=_SRC,
                evidence=ev,
                summary=f"{Path(member).name}: QuickTime media-link (.qtl) — points at media, no absolute net URL found.",
                detail={"format": "qtl-media-link"},
            )
        ]
    return _network_findings(member, ev, urls, streamed=False)
