"""Shared RESOLUTION for the authored-text (``artist-note``) analyzers — no regex, ever.

Every codesem language extracts the ARTIST's own words: source comments, doc-comments, docstrings,
POD, assembly metadata — the human, art-historical layer a work carries in-band. LOCATION is a
per-language ``queries/<lang>/authored.scm`` (structural predicates only; ``#match?`` is grep-banned).
This module owns the RESOLUTION that a tree-sitter query cannot do and that must stay identical across
languages: strip the comment lead/delimiters, classify the note kind by substring membership, bound
and de-duplicate. Substring / ``.lower()`` / ``.startswith`` membership is the allowed resolution step
(mirrors the net-verb sets in ``lingo.py``); the ``re`` module is forbidden here.

Emits ``CodeFact(kind="artist-note", detail={"note_kind": …, "text": …})`` — the façade passes ``kind``
straight to an ``artist-note`` Finding the report + behaviour-map lift already consume. Never raises.
"""

from __future__ import annotations

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem import queryrun as Q
from autopsy.readers.codesem.facts import CodeFact

#: Bounds mirror lingo's ``_MIN_DESC_LEN`` / ``_MAX_DESC_LEN`` — drop a one-word/empty note, keep a
#: paragraph but capped; ``_CAP`` bounds notes per member (a generated header can repeat hundreds).
_MIN_LEN = 4
_MAX_LEN = 2000
_CAP = 60

#: Paired block-comment / docstring delimiters, longest-open first (``/**`` before ``/*``).
_BLOCK_DELIMS: tuple[tuple[str, str], ...] = (
    ("/**", "*/"),
    ("/*", "*/"),
    ("<#", "#>"),
    ('"""', '"""'),
    ("'''", "'''"),
    ("--[[", "]]"),
    ("[[", "]]"),
)
#: Per-line lead delimiters, longest first (``///`` before ``//``).
_LINE_LEADS: tuple[str, ...] = ("///", "//", "--", "*", "#")

#: Author / copyright / contact substring markers (case-folded membership — NOT a regex).
_AUTHOR_MARKS = ("@author", "author:", "written by", "created by")
_COPYRIGHT_MARKS = ("copyright", "(c)", "©", "all rights reserved")


def strip_lead(text: str) -> str:
    """Strip comment/doc delimiters from ``text`` (substring/prefix only — NO regex).

    Removes a wrapping block delimiter (``/* … */`` / ``<# … #>`` / triple-quote / ``--[[ … ]]``) and
    each line's lead (``//`` / ``--`` / ``#`` / a javadoc ``*`` continuation), and a POD ``=head1 NAME``
    / ``=pod`` / ``=cut`` directive. Whitespace-collapsed, blank lines dropped."""
    t = text.strip()
    for open_, close_ in _BLOCK_DELIMS:
        if t.startswith(open_):
            t = t[len(open_) :]
            if t.endswith(close_):
                t = t[: -len(close_)]
            break
    out: list[str] = []
    for ln in t.splitlines():
        s = ln.strip()
        if s.startswith("="):  # perl POD directive line: keep the text after "=word"
            parts = s[1:].split(None, 1)
            s = parts[1] if len(parts) > 1 else ""
        else:
            for lead in _LINE_LEADS:
                if s.startswith(lead):
                    s = s[len(lead) :].strip()
                    break
        if s:
            out.append(s)
    return "\n".join(out).strip()


def classify(text: str, *, is_doc: bool = False) -> str:
    """The ``note_kind`` for a piece of authored text — substring membership, NO regex.

    ``author`` (``@author`` / ``written by`` / …) > ``copyright`` (``copyright`` / ``(c)`` / ``©`` / …)
    > ``contact`` (an email token ``"@"`` + ``"."`` or an ``"://"`` URL) > ``description`` for a
    doc-comment/docstring, else ``comment``."""
    low = text.lower()
    if any(m in low for m in _AUTHOR_MARKS):
        return "author"
    if any(m in low for m in _COPYRIGHT_MARKS):
        return "copyright"
    if "://" in text or any(("@" in tok and "." in tok) for tok in text.split()):
        return "contact"
    return "description" if is_doc else "comment"


def dedup_notes(items: list[tuple[int, str, str]], member: str) -> list[CodeFact]:
    """``(line, clean_text, note_kind)`` triples → bounded, de-duplicated ``artist-note`` CodeFacts."""
    facts: list[CodeFact] = []
    seen: set[str] = set()
    for line, text, kind in sorted(items, key=lambda r: (r[0], r[1])):
        text = text.strip()
        if not (_MIN_LEN <= len(text) <= _MAX_LEN) or text in seen:
            continue
        seen.add(text)
        facts.append(
            CodeFact(
                kind="artist-note",
                summary=f"{kind}: {text[:120]}",
                detail={"note_kind": kind, "text": text},
                evidence=f"authored text in {member}",
                line=line,
                confidence="high",
            )
        )
        if len(facts) >= _CAP:
            break
    return facts


def comment_notes(
    parsed: P.ParsedSource, member: str, *, doc_prefixes: tuple[str, ...] = ("/**",)
) -> list[CodeFact]:
    """The COMMON path: lift every ``@c``-captured comment from ``queries/<lang>/authored.scm``,
    strip its lead, classify (a ``doc_prefixes`` comment is a ``description``), dedup + bound.

    Every grammar's comment node(s) are captured ``@c`` in that language's ``authored.scm`` (the node
    NAME differs — ``comment`` / ``line_comment`` / ``block_comment`` — but the capture is uniform).
    A ``#!`` shebang is skipped (not authored prose)."""
    items: list[tuple[int, str, str]] = []
    for _, caps in Q.matches(parsed, "authored"):
        for node in caps.get("c", []):
            raw = parsed.text(node)
            if raw.lstrip().startswith("#!"):
                continue
            clean = strip_lead(raw)
            items.append(
                (
                    parsed.line(node),
                    clean,
                    classify(clean, is_doc=raw.lstrip().startswith(doc_prefixes)),
                )
            )
    return dedup_notes(items, member)


__all__ = ["classify", "comment_notes", "dedup_notes", "strip_lead"]
