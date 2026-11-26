"""M1 — the shared tree-sitter parsing substrate for the code-semantics probe.

One place that turns ``(bytes, language)`` into a queryable AST, and one place that owns "is a
grammar available". Everything downstream (the dispatcher / sink / RFI / deadness / behavior
analyzers) is a thin client of this module; it emits NO Findings itself.

Degradation (charter guard): tree-sitter is the ONE engine and the language-pack ships every grammar
as a hard dep, but should a grammar be absent every entry point returns ``None`` / ``(False, reason)``
— it NEVER raises into the deterministic pipeline and the pass degrades to nothing (no regex tier).

Lives in ``reason/`` (RE tooling); imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import cache
from pathlib import PurePosixPath
from typing import Any

_log = logging.getLogger(__name__)

#: Extension -> tree-sitter language id (names as ``tree-sitter-language-pack`` knows them). One
#: grammar per born-digital-art source language we can parse; ``.cgi`` stays out (ambiguous
#: perl/bash/python). Markup that EMBEDS code (``.html``/``.htm``) is parsed as HTML and its
#: ``<script>`` bodies + ``on*`` handler attributes are injection-parsed as JavaScript (see
#: :func:`injections`) — the HTML->JS seam. ``.php`` uses the PHP+HTML grammar (markup in-grammar).
LANG_BY_EXT: dict[str, str] = {
    # markup that hosts code (injection host)
    ".html": "html",
    ".htm": "html",
    ".xhtml": "html",
    ".xml": "xml",
    # web scripting
    ".php": "php",
    ".php3": "php",
    ".php4": "php",
    ".php5": "php",
    ".phtml": "php",
    ".inc": "php",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".css": "css",
    # shell / scripting
    ".sh": "bash",
    ".bash": "bash",
    ".command": "bash",
    ".py": "python",
    ".pl": "perl",
    ".pm": "perl",
    ".rb": "ruby",
    ".lua": "lua",
    ".tcl": "tcl",
    ".awk": "awk",
    ".ps1": "powershell",
    # actionscript (Flash) — the JPEXS decompile output; a real grammar, not regex
    ".as": "actionscript",
    # compiled-source languages a work may ship / a launcher may invoke (bash->java seam etc.)
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    # ``c_sharp`` (underscore) is the id the analyzer registry, .scm query dir, and the auto-discovered
    # ``lang/csharp.py`` all use — the path-derived language MUST match it or ``_analyzer_facts`` finds
    # no analyzer for a decompiled ``.cs`` (both grammar aliases load, so parse is unaffected).
    ".cs": "c_sharp",
    ".go": "go",
    ".rs": "rust",
    # lingo (Adobe/Macromedia Director) — the ProjectorRays/DirectorCastRipper decompile output;
    # a VENDORED grammar (tree-sitter-language-pack ships no Lingo), loaded via _LEGACY_WHEEL below.
    ".ls": "lingo",
}

#: Per-language wheels loaded when the language-pack lacks a grammar. Two uses: a fallback for
#: languages the pack DOES ship (so an image built before the pack still parses php/bash/js/python),
#: and the ONLY source for ``lingo`` — the pack ships no Lingo grammar, so the vendored
#: ``tree_sitter_lingo`` wheel (built from ``vendor/tree-sitter-lingo``) is the primary loader.
_LEGACY_WHEEL = {
    "php": ("tree_sitter_php", "language_php"),
    "bash": ("tree_sitter_bash", "language"),
    "javascript": ("tree_sitter_javascript", "language"),
    "python": ("tree_sitter_python", "language"),
    "lingo": ("tree_sitter_lingo", "language"),
}


def lang_for_path(path: str) -> str | None:
    """The tree-sitter language id for ``path`` by extension, or ``None`` (not a supported source)."""
    return LANG_BY_EXT.get(PurePosixPath(path).suffix.lower())


#: The pack's download name where it differs from ours: the pack resolves ``c_sharp`` only once the
#: ``csharp`` grammar is cached, so on a fresh container ``c_sharp`` alone fails to download.
_PACK_NAME = {"c_sharp": "csharp"}


@cache
def _load_language(lang: str) -> Any | None:
    """The ``tree_sitter.Language`` for ``lang``, or ``None`` if unavailable (→ pass degrades to nothing).

    Primary: ``tree-sitter-language-pack`` — one pre-compiled wheel exposing every grammar via
    ``get_language(name)``, so "teach a new language" is one ``LANG_BY_EXT`` line, not a new wheel.
    Fallback: the older per-language wheels (``tree-sitter-php`` …) so an image built before the pack
    still parses php/bash/js/python. Cached: one load per language per process. Never raises."""
    try:
        from tree_sitter_language_pack import get_language

        return get_language(_PACK_NAME.get(lang, lang))  # type: ignore[arg-type]
    except Exception as exc:  # pack absent / unknown grammar → try the legacy wheel below
        _log.debug("codesem: language-pack has no %r (%s); trying legacy wheel", lang, exc)
    legacy = _LEGACY_WHEEL.get(lang)
    if legacy is None:
        return None
    try:
        from importlib import import_module

        from tree_sitter import Language

        mod = import_module(legacy[0])
        return Language(getattr(mod, legacy[1])())
    except Exception as exc:  # ImportError (wheel absent) or ABI mismatch — degrade, never crash
        _log.debug("codesem: grammar %r unavailable: %s", lang, exc)
        return None


def availability(lang: str) -> tuple[bool, str]:
    """``(available?, reason)`` for ``lang`` — the router/self-report shape used across the bench."""
    if _load_language(lang) is not None:
        return True, f"tree-sitter {lang} grammar loaded"
    return False, f"tree-sitter {lang} grammar not installed (regex fallback)"


@dataclass
class ParsedSource:
    """A parsed source member: the tree + the small helpers the analyzers need.

    Thin by design — ``query`` runs a tree-sitter query and returns the capture dict
    ``{capture_name: [nodes]}`` (py-tree-sitter 0.26 ``QueryCursor.captures``); ``text``/``line``
    render a node back to a string / 1-based line for citations and evidence.
    """

    lang: str
    src: bytes
    _language: Any
    tree: Any

    @property
    def root(self) -> Any:
        return self.tree.root_node

    def text(self, node: Any) -> str:
        """The source text of ``node`` as a str (lossy-decoded — evidence, not bytes-exact)."""
        try:
            return node.text.decode("utf-8", "replace")
        except Exception:
            return ""

    def line(self, node: Any) -> int:
        """1-based start line of ``node`` (for ``member:line`` citations)."""
        return int(node.start_point[0]) + 1

    def query(self, scm: str) -> dict[str, list[Any]]:
        """Run a tree-sitter query, returning ``{capture_name: [nodes]}`` (empty on any failure)."""
        try:
            from tree_sitter import Query, QueryCursor

            return QueryCursor(Query(self._language, scm)).captures(self.root)
        except Exception as exc:
            _log.debug("codesem: query failed (%s): %s", self.lang, exc)
            return {}


def parse(data: bytes | str, lang: str) -> ParsedSource | None:
    """Parse ``data`` as ``lang`` into a :class:`ParsedSource`, or ``None`` if unavailable/failed.

    tree-sitter is error-RECOVERING: malformed or legacy syntax (dead PHP4) yields a partial tree
    with ERROR nodes rather than a hard failure — exactly what inspecting broken code needs.
    """
    language = _load_language(lang)
    if language is None:
        return None
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    # Normalise line endings before parsing: classic-Mac source (CR-only) and DOS (CRLF) are
    # pervasive in obsolete artworks — a line-oriented grammar (Lingo, bash) treats a bare ``\r``
    # as non-newline and collapses the whole file into one ERROR node (measured: 45/47 ProjectorRays
    # /DirectorCastRipper .ls). CRLF -> LF -> lone-CR -> LF; a no-op for modern LF source.
    if b"\r" in data:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    # Strip NUL bytes: classic-Mac exports pad the tail (and occasionally interleave) with ``\x00``,
    # which tree-sitter reads as EOF — a lone trailing NUL leaves the final handler's ``end`` unable to
    # close and turns the tail into an ERROR node. NULs are never meaningful in these text sources.
    if b"\x00" in data:
        data = data.replace(b"\x00", b"")
    try:
        from tree_sitter import Parser

        tree = Parser(language).parse(data)
    except Exception as exc:
        _log.debug("codesem: parse failed (%s): %s", lang, exc)
        return None
    return ParsedSource(lang=lang, src=data, _language=language, tree=tree)


@dataclass
class Injection:
    """An embedded-language region inside a markup host — the HTML->JS seam. ``trigger`` is the event
    that fires it (an ``on*`` attribute IS the event; an inline ``<script>`` runs at page load)."""

    lang: str
    code: bytes
    trigger: str  # 'inline-script' | 'onclick' | 'onload' | …
    line: int  # 1-based start line in the host file (for citations)


def injections(parsed: ParsedSource) -> list[Injection]:
    """Embedded-code regions to re-parse with their own grammar: inline ``<script>`` bodies (JS, run
    at load) and ``on*`` handler attribute values (JS, run on the named event). The facade parses each
    with the JS grammar and runs the JS analyzers — so a nav/net call inside ``onclick`` is attributed
    to the click, and inline script to page-load. Empty for a non-markup member. Never raises."""
    if parsed.lang not in ("html", "xml"):
        return []
    out: list[Injection] = []

    def _attr_name(attr: Any) -> str:
        nn = next((c for c in named_children(attr) if c.type == "attribute_name"), None)
        return parsed.text(nn).strip().lower() if nn is not None else ""

    for se in descendants(parsed.root, {"script_element"}):
        start = next((c for c in se.children if c.type == "start_tag"), None)
        external = start is not None and any(
            _attr_name(a) == "src" for a in named_children(start) if a.type == "attribute"
        )
        raw = next((c for c in se.children if c.type == "raw_text"), None)
        if raw is not None and not external and raw.text.strip():
            out.append(
                Injection("javascript", raw.text, "inline-script", int(raw.start_point[0]) + 1)
            )

    for attr in descendants(parsed.root, {"attribute"}):
        name = _attr_name(attr)
        if not name.startswith("on"):
            continue
        qval = next(
            (
                c
                for c in named_children(attr)
                if c.type in ("quoted_attribute_value", "attribute_value")
            ),
            None,
        )
        if qval is None:
            continue
        inner = next((c for c in named_children(qval) if c.type == "attribute_value"), None)
        code = (inner if inner is not None else qval).text.strip(b"\"'")
        if code.strip():
            out.append(Injection("javascript", code, name, int(attr.start_point[0]) + 1))
    return out


def descendants(node: Any, types: set[str]) -> list[Any]:
    """Every descendant of ``node`` whose ``type`` is in ``types`` (pre-order, node included)."""
    out: list[Any] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in types:
            out.append(n)
        stack.extend(reversed(n.children))
    return out


def named_children(node: Any) -> list[Any]:
    """The named children of ``node`` (skips anonymous punctuation tokens)."""
    return [c for c in node.children if c.is_named]


__all__ = [
    "LANG_BY_EXT",
    "Injection",
    "ParsedSource",
    "availability",
    "descendants",
    "injections",
    "lang_for_path",
    "named_children",
    "parse",
]
