"""Leaf string utilities — NO autopsy imports, so any layer can use them without a cycle.

The surrogate helpers exist because a classic-Mac / Japanese-Director work carries non-UTF-8 bytes
(Shift-JIS / MacRoman) in its MEMBER NAMES. The OS ``surrogateescape`` handler smuggles those bytes
through Python strings as lone ``\\udcXX`` surrogates so nothing is lost — but they must be handled
at two different boundaries:

* STORAGE (``artifacts.utf8_safe``): make the string strictly UTF-8-encodable by turning surrogates
  into VISIBLE ``\\udcXX`` escapes — lossless, machine-safe, but ugly to a human.
* DISPLAY (``readable_text`` here): reconstruct the original bytes and decode them with the most
  likely legacy codec, so a Japanese cast name reads as Japanese in the conservator-facing report.
"""

from __future__ import annotations

#: Legacy filename codecs tried, in order, to recover surrogate-escaped bytes into readable text.
#: cp932 = Shift-JIS (Japanese Director/Mac works); euc-jp; mac_roman (classic Mac); cp1252 last.
_RECOVER_CODECS = ("cp932", "euc-jp", "mac_roman", "cp1252")


def readable_text(text: str) -> str:
    """RENDER-time recovery of surrogate-escaped filenames into human-readable text.

    Reconstructs the original bytes behind lone ``\\udcXX`` surrogates and decodes them with the
    first legacy codec that succeeds, so a Shift-JIS / MacRoman member name reads correctly instead
    of as ``\\udcXX`` mojibake. Display ONLY — never mutate the STORED path (citation-matching runs
    against the real surrogate-escaped workspace path).

    No surrogates → returned unchanged. Nothing decodes → visible-escape fallback (never raises).
    """
    if not text or not any("\ud800" <= c <= "\udfff" for c in text):
        return text
    try:
        raw = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    for enc in _RECOVER_CODECS:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def decode_source(data: bytes) -> str:
    """Decode source-FILE bytes into text, honouring legacy encodings — a Japanese-Director cast
    script (``.ls``) or a classic-Mac source carries Shift-JIS / MacRoman CONTENT, not UTF-8. A plain
    ``decode('utf-8', 'replace')`` turns its comments into ``�`` junk that then reads as empty
    (filtered as noise), so the artist's Japanese words are lost. Try UTF-8 first (the common case,
    and correct for ASCII), then the same legacy codecs as :func:`readable_text`; last resort is
    latin-1, which never fails and preserves the bytes 1:1 for a downstream regex."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in _RECOVER_CODECS:
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")
