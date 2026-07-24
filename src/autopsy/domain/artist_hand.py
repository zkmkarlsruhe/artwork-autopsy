"""THE ARTIST'S HAND — harvest the human, art-historical layer from the artwork's source.

The CYF bench is an art-HISTORIAN's tool, not only a conservator's. A born-digital work's source —
decompiled (``analysis/<runtime>/.../{prays/*.ls, src/*.java}``) and original (the unpacked tree) —
carries the artist's VOICE: the comments they wrote, the author/copyright/contact strings, the dev
notes and dedications. This deterministic harvest surfaces that layer as ``artist-note`` findings a
researcher can read; ``domain.kb`` renders them into the "Artist's hand" doc. Bounded + read-only.

No LLM here — the deterministic pass EXTRACTS the artist's words; the analyst/researcher interprets.
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, Layer

#: Per-extension LINE-comment lead. Lingo/Lua use ``--``; C-family ``//``; scripting ``#``.
_LINE_COMMENT: dict[str, str] = {
    ".java": "//", ".js": "//", ".ts": "//", ".mjs": "//", ".cs": "//", ".c": "//", ".cpp": "//",
    ".cc": "//", ".h": "//", ".hpp": "//", ".m": "//", ".as": "//", ".jsx": "//",
    ".ls": "--", ".lingo": "--", ".lua": "--", ".sql": "--",
    ".py": "#", ".rb": "#", ".pl": "#", ".sh": "#", ".pde": "//", ".processing": "//",
}
_BLOCK_COMMENT = re.compile(r"/\*(.*?)\*/", re.S)  # C-style block
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
#: Provenance strings — author / copyright / contact / the artist's own URL.
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_COPYRIGHT = re.compile(r"(?i)\b(copyright|\(c\)|©|all rights reserved|author\s*[:=]|written by|created by)\b")

#: Source extensions we read (decompiled + hand-authored). HTML/text carry displayed words + notes.
_SOURCE_EXTS = frozenset(
    set(_LINE_COMMENT) | {".html", ".htm", ".xml", ".txt", ".md", ".css", ".json", ".ini"}
)

# Bounds (a giant tree must not flood the KB / stall the pass).
_MAX_FILES = 400
_MAX_BYTES = 512_000
_MAX_NOTES = 300
_MIN_COMMENT_LEN = 4
_MAX_COMMENT_LEN = 400
#: Comment lines that are pure ornament / noise — never the artist's words.
_NOISE = re.compile(r"^[\W_]*$|^(-{2,}|={2,}|\*{2,}|#{2,}|/{2,})")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip(" \t-*/#<>")


def _comments(text: str, ext: str) -> list[str]:
    """Comment + note lines from ``text`` for a file of extension ``ext``."""
    out: list[str] = []
    for m in _BLOCK_COMMENT.findall(text):
        out.append(m)
    for m in _HTML_COMMENT.findall(text):
        out.append(m)
    lead = _LINE_COMMENT.get(ext)
    if lead:
        for line in text.splitlines():
            idx = line.find(lead)
            if idx != -1:
                out.append(line[idx + len(lead) :])
    cleaned: list[str] = []
    for raw in out:
        c = _clean(raw)
        if _MIN_COMMENT_LEN <= len(c) <= _MAX_COMMENT_LEN and not _NOISE.match(c):
            cleaned.append(c)
    return cleaned


def _note(kind: str, text: str, source: str) -> Finding:
    return Finding(
        kind="artist-note",
        layer=Layer.GUEST,
        summary=f"{kind}: {text[:120]}",
        detail={"note_kind": kind, "text": text, "source": source},
        evidence=f"harvested from {source}",
        source_tool="artist-hand (source harvest)",
        confidence=Confidence.MEDIUM,
        target_path=source,
    )


def harvest_artist_hand(workspace: Path, exclude_roots: list[str] | None = None) -> list[Finding]:
    """Scan the workspace's source (decompiled ``analysis/`` output + the unpacked tree) for the
    artist's hand — comments, author/copyright strings, contact emails/URLs — as ``artist-note``
    findings. Bounded (``_MAX_FILES``/``_MAX_BYTES``/``_MAX_NOTES``); skips opaque-dependency subtrees.
    """
    exclude = exclude_roots or []
    findings: list[Finding] = []
    seen: set[str] = set()
    files = sorted(
        f
        for f in workspace.rglob("*")
        if f.is_file() and f.suffix.lower() in _SOURCE_EXTS
    )
    scanned = 0
    for f in files:
        if scanned >= _MAX_FILES or len(findings) >= _MAX_NOTES:
            break
        rel = f.relative_to(workspace).as_posix()
        # skip our own analysis JSON sidecars' noise but KEEP decompiled source; skip opaque subtrees
        if any(rel == r or f"/{r}/" in f"/{rel}" or rel.startswith(r + "/") for r in exclude):
            continue
        try:
            text = f.read_bytes()[:_MAX_BYTES].decode("utf-8", "replace")
        except OSError:
            continue
        scanned += 1
        for c in _comments(text, f.suffix.lower()):
            key = c.lower()
            if key in seen:
                continue
            seen.add(key)
            findings.append(_note("comment", c, rel))
            if len(findings) >= _MAX_NOTES:
                break
        # provenance strings (over the whole text, comment or not)
        for regex, kind in ((_EMAIL, "contact"), (_COPYRIGHT, "copyright")):
            for m in regex.findall(text)[:5]:
                val = m if isinstance(m, str) else (m[0] if m else "")
                val = _clean(val)
                if val and val.lower() not in seen:
                    seen.add(val.lower())
                    findings.append(_note(kind, val, rel))
    return findings
