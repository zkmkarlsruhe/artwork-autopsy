"""Pure-Python Director movie chunk reader — the score-level facts ProjectorRays does not emit.

ProjectorRays (the Lingo decompiler behind the Director side-car) dumps scripts, casts and a few
chunks as JSON, but not the SCORE: no frame labels (``VWLB``), no tempo channel (``VWSC``), no text
of field/text cast members (``STXT``). Those carry the work's timing and sequence — the marker names
every ``go to "label"`` jumps to, the frame rate the movie was authored for, and (for data-driven
works) navigation targets that live in field text instead of in Lingo literals.

This module reads them straight from the RIFX/XFIR container bytes. Layouts follow ScummVM
(``engines/director/score.cpp`` ``loadLabels``/``loadFrames``, ``frame.cpp`` ``readMainChannelsD4..D7``)
and ProjectorRays (``chunk.cpp`` ``ConfigChunk``/``KeyTableChunk``/``CastMemberChunk``). The container
maps (``imap``/``mmap``/``KEY_``) follow the file's endianness; every chunk payload read here is always
big-endian. Bounded and guarded: any malformed structure yields an empty/partial answer, never raises.

Lives in ``readers/`` beside ``director.py``; stdlib only.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from itertools import pairwise

from autopsy.textutil import decode_source

#: Bounds — a hostile/corrupt movie must stay O(cap).
_MAX_CHUNKS = 20_000
_MAX_FRAMES = 32_000
_MAX_LABELS = 2_000
_MAX_TEXTS = 4_000
_MAX_TEXT = 64 * 1024
#: Aggregate payload copied out of one container — a malformed mmap can point many entries at the
#: same large span; past this the remaining chunks are dropped, not copied.
_MAX_TOTAL = 64 * 1024 * 1024

#: Director file-version (``VWCF``/``DRCF`` ``directorVersion``) thresholds (ScummVM ``kFileVer*``).
_VER_D5 = 0x4B1
_VER_D6 = 0x4C2
_VER_D7 = 0x4C8

#: Score main-channel tempo byte offset per format generation (ScummVM ``readMainChannelsD4..D7``).
_TEMPO_OFFSET = ((0, 4), (_VER_D5, 21), (_VER_D6, 30), (_VER_D7, 54))
#: Tempo values 1..120 are frames per second; the rest are wait instructions (ScummVM
#: ``Score::updateNextFrameTime``), reported as waits, not as a frame rate.
_MAX_FPS_BYTE = 120
#: Pre-D6 wait instructions (``256 - n`` with n <= 60 = wait n seconds; 136+ = wait for video channel).
_WAITS_D4 = {128: "wait for mouse click/key", 135: "wait for sound 1", 134: "wait for sound 2"}
#: D6+ instructions; the u16 cue-point field before the tempo byte carries the operand. 246 is how a
#: frame rate above 120 fps is stored.
_TEMPO_FPS_FROM_CUE = 246
_WAITS_D6 = {255: "wait for sound 1", 254: "wait for sound 2", 248: "wait for mouse click/key"}

#: Classic-Mac font-number ranges per script system (Inside Macintosh: Text — script ``s`` > 0 owns
#: ``16384 + 512 * (s - 1)`` .. ``+ 511``; everything below 16384 is Roman). A text member set in a
#: font of a non-Roman script is DETERMINISTIC evidence of that script's encoding.
_MAC_SCRIPT_FONTS = (
    (16384, 16896, "cp932"),  # Japanese
    (16896, 17408, "big5"),  # Traditional Chinese
    (17408, 17920, "euc_kr"),  # Korean
    (28672, 29184, "gb2312"),  # Simplified Chinese
)

#: CASt member type of a field (D4 ``kFieldMember``) / rich text (``kTextMember``).
_TEXT_MEMBER_TYPES = {3: "field", 7: "text"}


@dataclass
class MovieScore:
    """What :func:`read_movie` recovered from one movie (any part may be empty)."""

    director_version: int = 0
    #: default tempo from the movie config (``VWCF``/``DRCF`` ``frameRate``), 0 = unknown
    config_fps: int = 0
    #: stage size and colour depth from the movie config (``movieRect``, ``bitDepth``), 0 = unknown
    stage_width: int = 0
    stage_height: int = 0
    color_depth: int = 0
    frame_count: int = 0
    #: ``(frame, label)`` in frame order (``VWLB``)
    labels: list[tuple[int, str]] = field(default_factory=list)
    #: frames per second set by the score tempo channel -> number of frames that SET it
    score_fps: dict[int, int] = field(default_factory=dict)
    #: non-rate tempo instructions (decoded: wait for seconds/click/sound/video) -> frames
    score_waits: dict[str, int] = field(default_factory=dict)
    #: ``(member name or "", member type, text)`` of field/text cast members (``STXT``)
    texts: list[tuple[str, str, str]] = field(default_factory=list)
    #: the movie's text encoding when the platform fixes it (a Mac movie: its script's codec), or
    #: ``None`` when unknown (a Windows movie — the caller falls back to the guessing ladder)
    text_codec: str | None = None


Chunk = tuple[str, int, bytes]  # (fourcc, chunk id, payload)


def _u16(b: bytes | bytearray, o: int) -> int:
    return int(struct.unpack_from(">H", b, o)[0])


def _u32(b: bytes, o: int) -> int:
    return int(struct.unpack_from(">I", b, o)[0])


def container_chunks(data: bytes) -> list[Chunk]:
    """Every chunk of an UNCOMPRESSED RIFX/XFIR movie/cast via its ``imap`` -> ``mmap`` (``[]`` if not
    one). Afterburned movies are mapped by ``director._afterburner_chunks`` instead."""
    try:
        if len(data) < 24 or data[:4] not in (b"RIFX", b"XFIR"):
            return []
        be = data[:4] == b"RIFX"
        e = ">" if be else "<"

        def cc(o: int) -> str:
            raw = data[o : o + 4]
            return (raw if be else raw[::-1]).decode("latin-1")

        if cc(12) != "imap":
            return []
        (mmap_off,) = struct.unpack_from(e + "I", data, 24)
        if cc(mmap_off) != "mmap":
            return []
        hdr_len, entry_len = struct.unpack_from(e + "hh", data, mmap_off + 8)
        (used,) = struct.unpack_from(e + "i", data, mmap_off + 16)
        first = mmap_off + 8 + hdr_len
        out: list[Chunk] = []
        total = 0
        for i in range(max(0, min(used, _MAX_CHUNKS))):
            at = first + i * entry_len
            if at + 12 > len(data):
                break
            tag = cc(at)
            length, off = struct.unpack_from(e + "II", data, at + 4)
            if tag in ("free", "junk") or off + 8 + length > len(data):
                continue
            total += length
            if total > _MAX_TOTAL:
                break
            out.append((tag, i, data[off + 8 : off + 8 + length]))
        return out
    except (struct.error, UnicodeDecodeError):
        return []


def parse_labels(blob: bytes, codec: str | None = "mac_roman") -> list[tuple[int, str]]:
    """``VWLB`` -> ``[(frame, label)]``. Layout (ScummVM ``loadLabels``): u16 count, then count+1
    ``(u16 frame, u16 string offset)`` pairs (the last a sentinel), then the label strings; a label
    ends at its first CR (anything after is the label's comment)."""
    try:
        count = _u16(blob, 0)
        base = 2 + (count + 1) * 4
        pairs = [(_u16(blob, 2 + i * 4), _u16(blob, 4 + i * 4)) for i in range(count + 1)]
    except struct.error:
        return []
    labels: list[tuple[int, str]] = []
    for (frame, start), (_nf, end) in pairwise(pairs):
        if end < start or base + end > len(blob):
            break
        text = decode_text(blob[base + start : base + end].split(b"\r", 1)[0], codec)
        if text.strip():
            labels.append((frame, text.strip()))
        if len(labels) >= _MAX_LABELS:
            break
    return labels


def parse_config(blob: bytes) -> tuple[int, int, int]:
    """``VWCF``/``DRCF`` -> ``(directorVersion, frameRate, platform)`` (ProjectorRays ``ConfigChunk``:
    offsets 36, 54, 56, big-endian always; platform 1 = Mac, 2 = Windows — ScummVM
    ``platformFromID``)."""
    try:
        return _u16(blob, 36), int(struct.unpack_from(">h", blob, 54)[0]), _u16(blob, 56)
    except struct.error:
        return 0, 0, 0


def parse_stage(blob: bytes) -> tuple[int, int, int]:
    """``VWCF``/``DRCF`` -> ``(stage width, stage height, bit depth)`` (ProjectorRays ``ConfigChunk``:
    ``movieTop/Left/Bottom/Right`` i16 at 4..12, ``bitDepth`` i16 at 28). ``(0, 0, 0)`` when the
    chunk is short or the values are not a plausible stage."""
    try:
        top, left, bottom, right = struct.unpack_from(">4h", blob, 4)
        depth = int(struct.unpack_from(">h", blob, 28)[0])
    except struct.error:
        return 0, 0, 0
    w, h = right - left, bottom - top
    if not (0 < w <= 8192 and 0 < h <= 8192):
        return 0, 0, 0
    return w, h, depth if depth in (1, 2, 4, 8, 16, 24, 32) else 0


def _tempo_offset(version: int) -> int:
    off = 4
    for floor, o in _TEMPO_OFFSET:
        if version >= floor:
            off = o
    return off


def _wait_label(tempo: int, cue: int, version: int) -> str:
    if version >= _VER_D6:
        if tempo == 247:
            return f"wait {cue}s"
        return _WAITS_D6.get(tempo, f"wait for video channel {tempo}")
    if tempo >= 196:
        return f"wait {256 - tempo}s"
    if tempo >= 136:
        return f"wait for video channel {tempo - 135}"
    return _WAITS_D4.get(tempo, f"tempo instruction {tempo}")


def parse_score_tempo(blob: bytes, version: int) -> tuple[int, dict[int, int], dict[str, int]]:
    """``VWSC`` (D4+) -> ``(frame count, {fps: frames}, {wait instruction: frames})``.

    The score is delta-encoded: each frame is ``u16 size`` + ``(u16 len, u16 offset, bytes)`` patches
    onto ONE running channel buffer (ScummVM ``readOneFrame``). Only the main-channel tempo byte is
    read after each frame; a tempo of 0 means "unchanged" and is not counted.

    Deviation from ScummVM, measured: ScummVM reads every D6+ tempo byte other than the 24x/25x
    instructions as a video-channel wait, but real D6.5 scores without any video member carry 5/10/30/
    100 there, matching the movies' config frame rates — so a byte <= 120 is read as fps on every
    version, and only the instruction values are decoded per version."""
    fps: dict[int, int] = {}
    waits: dict[str, int] = {}
    try:
        pos = 0
        data_off = 0
        if version >= _VER_D6:  # D6+: the frame stream is entry 0 of a sprite-detail list
            list_start = _u32(blob, 8)
            list_size = _u32(blob, list_start + 4)
            index_start = list_start + 12
            data_off = index_start + list_size * 4
            pos = data_off + _u32(blob, index_start)
        stream_size = _u32(blob, pos)
        pos += (
            4 + 4 + 4 + 2 + 2 + 2 + 2
        )  # size, frame1Offset, numFrames, version, recSize, chans, skip
        buf = bytearray()
        t_off = _tempo_offset(version)
        frames = 0
        while pos - data_off < stream_size and pos + 2 <= len(blob) and frames < _MAX_FRAMES:
            size = _u16(blob, pos)
            if size < 2:
                break  # 0 ends the stream; 2 is a valid frame with no channel changes
            end = pos + size
            pos += 2
            while pos + 4 <= end:
                ln, at = _u16(blob, pos), _u16(blob, pos + 2)
                pos += 4
                if len(buf) < at + ln:
                    buf.extend(bytes(at + ln - len(buf)))
                buf[at : at + ln] = blob[pos : pos + ln]
                pos += ln
            pos = end
            frames += 1
            if t_off >= len(buf) or not buf[t_off]:
                continue
            tempo = buf[t_off]
            cue = _u16(buf, t_off - 2) if version >= _VER_D6 else 0
            if version >= _VER_D6 and tempo == _TEMPO_FPS_FROM_CUE:
                fps[cue] = fps.get(cue, 0) + 1
            elif tempo <= _MAX_FPS_BYTE:
                fps[tempo] = fps.get(tempo, 0) + 1
            else:
                label = _wait_label(tempo, cue, version)
                waits[label] = waits.get(label, 0) + 1
        return frames, fps, waits
    except (struct.error, IndexError):
        return 0, fps, waits


def _cast_name_type(blob: bytes, version: int, codec: str | None) -> tuple[str, int]:
    """A ``CASt`` chunk -> ``(member name, member type)`` (ProjectorRays ``CastMemberChunk``)."""
    try:
        if version >= _VER_D5:
            mtype, info_len = _u32(blob, 0), _u32(blob, 4)
            info = blob[12 : 12 + info_len]
        else:
            spec_len, info_len = _u16(blob, 0), _u32(blob, 2)
            mtype = blob[6] if spec_len else 0
            info = blob[6 + spec_len : 6 + spec_len + info_len]
        if not info:
            return "", mtype
        data_off = _u32(info, 0)
        n = _u16(info, data_off)
        if n < 2:
            return "", mtype
        offs = [_u32(info, data_off + 2 + i * 4) for i in range(n)]
        items = data_off + 2 + n * 4 + 4
        at = items + offs[1]
        name = info[at + 1 : at + 1 + info[at]] if at < len(info) else b""
        return decode_text(name, codec), mtype
    except (struct.error, IndexError):
        return "", 0


def _key_owners(chunks: list[Chunk], big_endian: bool) -> dict[int, int]:
    """``KEY_`` -> ``{owned chunk id: owning CASt chunk id}`` (entries: section id, cast id, 4cc)."""
    e = ">" if big_endian else "<"
    for tag, _cid, blob in chunks:
        if tag != "KEY*":
            continue
        try:
            (count,) = struct.unpack_from(e + "I", blob, 4)
            out: dict[int, int] = {}
            for i in range(min(count, _MAX_CHUNKS)):
                at = 12 + i * 12
                if at + 12 > len(blob):
                    break
                sec, owner = struct.unpack_from(e + "ii", blob, at)
                out[sec] = owner
            return out
        except struct.error:
            return {}
    return {}


def decode_text(raw: bytes, codec: str | None) -> str:
    """Movie text bytes -> str: the platform's codec when known, else the guessing ladder."""
    return raw.decode(codec, "replace") if codec else decode_source(raw)


def parse_stxt(blob: bytes, codec: str | None = "mac_roman") -> str:
    """``STXT`` -> its text (u32 header length, u32 text length, then the text; CR lines)."""
    try:
        hdr, ln = _u32(blob, 0), _u32(blob, 4)
    except struct.error:
        return ""
    return decode_text(blob[hdr : hdr + min(ln, _MAX_TEXT)], codec).replace("\r", "\n")


def _stxt_font_ids(blob: bytes) -> list[int]:
    """Font numbers of an ``STXT``'s style runs (after the text: u16 count, 20-byte runs with the
    font number at +8 — ScummVM ``FontStyle::read``)."""
    try:
        hdr, ln, dlen = _u32(blob, 0), _u32(blob, 4), _u32(blob, 8)
        fmt = blob[hdr + ln : hdr + ln + dlen]
        n = min(_u16(fmt, 0), (len(fmt) - 2) // 20)  # only complete records
        return [_u16(fmt, 2 + i * 20 + 8) for i in range(n)]
    except struct.error:
        return []


def _script_codec(font_ids: list[int]) -> str | None:
    """The non-Roman script codec a Mac font number belongs to, or ``None`` (Roman)."""
    for fid in font_ids:
        for lo, hi, codec in _MAC_SCRIPT_FONTS:
            if lo <= fid < hi:
                return codec
    return None


def text_codec(chunks: list[Chunk], mac: bool) -> str | None:
    """The movie's text encoding, decided by the platform instead of guessed from the bytes.

    A Mac movie is Mac Roman, unless one of its text members is set in a font of a non-Roman script
    (then that script's codec). A Windows movie's ANSI code page is not recorded → ``None`` (guess).
    This MOVIE codec is for the text that carries no font of its own (Lingo source, labels, member
    names); each text member is decoded by its own style runs (:func:`read_movie`). Limit: a
    non-Roman Mac movie whose text uses only the system font (number 0) carries no script evidence
    and reads as Mac Roman."""
    if not mac:
        return None
    for tag, _cid, blob in chunks:
        if tag == "STXT":
            codec = _script_codec(_stxt_font_ids(blob))
            if codec:
                return codec
    return "mac_roman"


def read_movie(chunks: list[Chunk], big_endian: bool = True) -> MovieScore:
    """Assemble a :class:`MovieScore` from a movie's chunk list (ids may be -1 when unknown — then the
    text members simply carry no name)."""
    out = MovieScore()
    by_tag: dict[str, list[tuple[int, bytes]]] = {}
    for tag, cid, blob in chunks:
        by_tag.setdefault(tag, []).append((cid, blob))
    platform = 0
    for tag in ("VWCF", "DRCF"):
        if by_tag.get(tag):
            out.director_version, out.config_fps, platform = parse_config(by_tag[tag][0][1])
            out.stage_width, out.stage_height, out.color_depth = parse_stage(by_tag[tag][0][1])
            break
    # the authoring platform the config records; the container byte order when it records none
    out.text_codec = text_codec(chunks, platform == 1 if platform in (1, 2) else big_endian)
    if by_tag.get("VWLB"):
        out.labels = parse_labels(by_tag["VWLB"][0][1], out.text_codec)
    if by_tag.get("VWSC") and out.director_version:
        out.frame_count, out.score_fps, out.score_waits = parse_score_tempo(
            by_tag["VWSC"][0][1], out.director_version
        )
    owners = _key_owners(chunks, big_endian)
    casts = {cid: blob for cid, blob in by_tag.get("CASt", [])}
    for cid, blob in by_tag.get("STXT", [])[:_MAX_TEXTS]:
        # a Mac member's own style runs decide its script (mixed-script movies exist)
        ids = _stxt_font_ids(blob)  # no style records → no evidence → the movie's codec
        own = (
            ((_script_codec(ids) or "mac_roman") if ids else out.text_codec)
            if out.text_codec
            else None
        )
        text = parse_stxt(blob, own)
        if not text.strip():
            continue
        owner = casts.get(owners.get(cid, -1))
        name, mtype = (
            _cast_name_type(owner, out.director_version, out.text_codec) if owner else ("", 0)
        )
        out.texts.append((name, _TEXT_MEMBER_TYPES.get(mtype, "text"), text))
    return out


__all__ = ["Chunk", "MovieScore", "container_chunks", "decode_text", "read_movie"]
