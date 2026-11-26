"""Media-container sniffing — pure bytes, shared by the run-graph reference scan and the generic
content-scan reader so both agree on what a media file is.

A media container's PAYLOAD (compressed video/audio/image samples) is never mined for URLs or file
names: compressed bytes spell hostnames by chance (a QuickTime ``mdat`` run that reads ``WMR.ME``).
A media file's references come only from the container's STRUCTURAL fields — QuickTime data
references / HREF text samples (``qt_behavior``), AIFF/WAV text chunks (:func:`media_text_chunks`),
image metadata (the exif/Tika metadata tools).

Recognised by MAGIC or by classic-Mac Finder type, never by extension alone: a Mac disc names its
movies and sounds without suffixes, and a headerless QuickTime data fork starts straight with ``mdat``.
"""

from __future__ import annotations

import struct
from pathlib import Path

#: Bytes of a file head :func:`media_container` needs (MPEG-TS second sync byte at 188, PICT v2
#: version opcode after a 512-byte header at 522).
MEDIA_HEAD_BYTES = 1024

#: ``(offset, magic, container)`` — a match at ``offset`` names the container.
_MAGIC: tuple[tuple[int, bytes, str], ...] = (
    *((4, t, "quicktime") for t in (b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot")),
    (4, b"ftyp", "iso-media"),  # mp4 / m4v / m4a / 3gp / modern mov
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"II*\x00", "tiff"),
    (0, b"MM\x00*", "tiff"),
    (0, b"FLV\x01", "flv"),
    (0, b"OggS", "ogg"),
    (0, b"fLaC", "flac"),
    (0, b"ID3", "mp3"),
    (0, b"MThd", "midi"),
    (0, b".snd", "au"),
    (0, b"\x00\x00\x01\xba", "mpeg-ps"),
    (0, b"\x00\x00\x01\xb3", "mpeg-video"),
    (0, b"\x1a\x45\xdf\xa3", "matroska"),
    (0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "asf"),
)
#: IFF / RIFF form types that are media (an IFF ``FORM`` is also an Amiga ILBM/8SVX — those too).
_FORM_TYPES = {b"AIFF": "aiff", b"AIFC": "aiff", b"8SVX": "iff-audio", b"ILBM": "iff-image"}
_BMP_HEADER_SIZES = (b"\x0c", b"(", b"8", b"l", b"|")  # 12/40/56/108/124
_RIFF_TYPES = {b"WAVE": "wav", b"AVI ": "avi", b"RMID": "midi"}

#: Classic-Mac Finder file types of media documents (the data fork may be headerless or empty).
_FINDER_TYPES = {
    "MooV": "quicktime",
    "AIFF": "aiff",
    "AIFC": "aiff",
    "Sd2f": "sound",
    "sfil": "sound",
    "snd ": "sound",
    "ULAW": "au",
    "WAVE": "wav",
    "Midi": "midi",
    "MIDI": "midi",
    "PICT": "pict",
    "GIFf": "gif",
    "JPEG": "jpeg",
    "PNGf": "png",
    "TIFF": "tiff",
    "BMP ": "bmp",
    "BMPf": "bmp",
    "MPEG": "mpeg",
    "MPG ": "mpeg",
    "MPG3": "mp3",
    "Mp3 ": "mp3",
    "MP3 ": "mp3",
    "VfW ": "avi",
}


def media_container(head: bytes, finder_type: str | None = None) -> str:
    """The media container ``head`` (a file's first :data:`MEDIA_HEAD_BYTES`) starts, or its classic-
    Mac ``finder_type`` names — ``''`` when it is neither (code, text, scripts, executables, archives,
    Director/Flash movies all stay ``''`` and keep their full string scans)."""
    for off, magic, kind in _MAGIC:
        # An atom's u32 size before the 4cc keeps "The free ..." text from reading as an atom.
        if head.startswith(magic, off) and (off == 0 or head[0] < 0x20):
            return kind
    if head[:4] == b"FORM" and head[8:12] in _FORM_TYPES:
        return _FORM_TYPES[head[8:12]]
    if head[:4] == b"RIFF" and head[8:12] in _RIFF_TYPES:
        return _RIFF_TYPES[head[8:12]]
    if head[:2] == b"BM" and head[6:10] == b"\x00" * 4 and head[14:15] in _BMP_HEADER_SIZES:
        return "bmp"  # reserved words zero + a BITMAP*HEADER size
    if len(head) >= 565 and all(head[i] == 0x47 for i in (0, 188, 376, 564)):
        return "mpeg-ts"  # four 188-byte packets in sync
    # PICT v2: picSize + picFrame, then the version opcode 0x0011 0x02FF — with or without the
    # 512-byte file header (a Mac disc ships both).
    if any(head.startswith(b"\x00\x11\x02\xff", off) for off in (10, 522)):
        return "pict"
    return _FINDER_TYPES.get(finder_type or "", "")


def media_container_of(path: str | Path) -> str:
    """:func:`media_container` of the file at ``path`` — its head + the Finder type of its AppleDouble
    ``._name`` sidecar, or, when ``path`` IS such a sidecar (a deep-read carrier for an empty data
    fork), the Finder type it records itself."""
    # function-level: the static-tools package imports the domain back on registration.
    from autopsy.static.tools.mac_resource import appledouble_finder_info, finder_type

    try:
        with open(path, "rb") as fh:
            head = fh.read(MEDIA_HEAD_BYTES)
    except OSError:
        return ""
    own = appledouble_finder_info(head)[:4].decode("mac_roman")
    return media_container(head, own or finder_type(str(path)))


#: IFF/RIFF text chunks that carry authored text (name/author/copyright/annotation, RIFF ``INFO``).
_FORM_TEXT_CHUNKS = (b"NAME", b"AUTH", b"(c) ", b"ANNO")
_MAX_CHUNKS = 256
_MAX_TEXT = 64 * 1024


def media_text_chunks(path: str | Path) -> list[str]:
    """Text of an AIFF/AIFC (``NAME``/``AUTH``/``(c) ``/``ANNO``) or RIFF WAV/AVI (``LIST``/``INFO``
    sub-chunks) file — the structural fields a sound can carry a URL or a file name in. Seeks chunk
    headers only (never reads the sample payload); ``[]`` for any other file or on a short read."""
    out: list[str] = []
    try:
        with open(path, "rb") as fh:
            head = fh.read(12)
            if head[:4] not in (b"FORM", b"RIFF"):
                return []
            info = head[:4] == b"RIFF"  # RIFF: little-endian, text in LIST/INFO
            order = "<" if info else ">"
            end = 8 + struct.unpack(order + "I", head[4:8])[0]
            off = 12
            for _ in range(_MAX_CHUNKS):
                if off + 8 > end:
                    break
                fh.seek(off)
                hdr = fh.read(8)
                if len(hdr) < 8:
                    break
                cid, size = hdr[:4], struct.unpack(order + "I", hdr[4:])[0]
                if not info and cid in _FORM_TEXT_CHUNKS:
                    out.append(_text(fh.read(min(size, _MAX_TEXT))))
                elif info and cid == b"LIST" and size >= 4 and fh.read(4) == b"INFO":
                    out.extend(_riff_info(fh.read(min(size - 4, _MAX_TEXT))))
                off += 8 + size + (size & 1)  # chunks are padded to an even length
    except (OSError, struct.error):
        return out
    return [t for t in out if t]


def _riff_info(body: bytes) -> list[str]:
    """The text values of a RIFF ``LIST``/``INFO`` body (``INAM``/``ICMT``/``ICOP``/… sub-chunks)."""
    out: list[str] = []
    off = 0
    while off + 8 <= len(body):
        size = struct.unpack_from("<I", body, off + 4)[0]
        out.append(_text(body[off + 8 : off + 8 + size]))
        off += 8 + size + (size & 1)
    return out


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1").strip()


__all__ = ["MEDIA_HEAD_BYTES", "media_container", "media_container_of", "media_text_chunks"]
