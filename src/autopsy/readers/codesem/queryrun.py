"""codesem.queryrun — the QUERY-FIRST substrate: load a language's ``.scm`` query files and run them.

The doctrine (non-negotiable), of which this module is the enforcement point:

* **QUERY-FIRST** — pattern LOCATION lives in ``codesem/queries/<lang>/*.scm`` tree-sitter query
  files, NEVER in hand-written Python tree-walkers. One place (this module) owns "run the queries
  for a language"; every analyzer is a client of it.
* **STRUCTURAL PREDICATES ONLY** — a query may use ``#eq?`` / ``#any-of?`` / ``#not-eq?`` /
  ``#not-any-of?`` (structural set membership, applied by py-tree-sitter's ``QueryCursor`` itself).
  ``#match?`` is a regex and is BANNED — removing regex from pattern location is the whole point.
* **the thin Python layer** (``codesem.analyzers`` resolution helpers + the generic ``causal`` pass)
  stays ONLY for what a query genuinely cannot do: dataflow/resolution (resolve a ``$var`` to its
  assigned string), the dispatcher switch→case→include routing assembly, and the seam-first walk-up.
  That layer operates ON the captures this module returns.

Convention for a new language: drop ``codesem/queries/<lang>/<name>.scm`` and call
``captures(parsed, "<name>")`` — no loader change, no new wheel. Compiled queries are cached one per
``(lang, name)`` per process. Degrades like the rest of codesem: a missing/broken ``.scm`` or an
absent grammar yields empty captures, never a raise into the pipeline (charter guard).

Lives in ``reason/`` (RE tooling); imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from autopsy.readers.codesem import parse as P

_log = logging.getLogger(__name__)

#: ``codesem/queries/<lang>/<name>.scm`` — the query tree, read relative to this file (also shipped
#: in the wheel via the pyproject ``include`` glob, so an installed image finds it the same way).
_QUERIES_DIR = Path(__file__).parent / "queries"

#: Compiled ``tree_sitter.Query`` cache, one per ``(lang, name)``. ``None`` memoises a load failure
#: (missing file / grammar / bad query) so we do not re-read + re-compile a known-bad query per member.
_QUERY_CACHE: dict[tuple[str, str], Any] = {}


def _scm_path(lang: str, name: str) -> Path:
    return _QUERIES_DIR / lang / f"{name}.scm"


def _get_query(lang: str, name: str) -> Any | None:
    """The compiled query for ``(lang, name)``, or ``None`` if unavailable (→ empty captures).

    Cached one per process. Reads the ``.scm`` text, compiles it against the language grammar. Any
    failure (grammar absent, file missing, malformed/unsupported query) is logged at debug and
    memoised as ``None`` — callers degrade to nothing (no regex tier), never crash."""
    key = (lang, name)
    if key in _QUERY_CACHE:
        return _QUERY_CACHE[key]
    query: Any | None = None
    language = P._load_language(lang)
    path = _scm_path(lang, name)
    if language is None:
        _log.debug("codesem.queryrun: no grammar for %r (query %r)", lang, name)
    elif not path.is_file():
        _log.debug("codesem.queryrun: no query file %s", path)
    else:
        try:
            from tree_sitter import Query

            query = Query(language, path.read_text(encoding="utf-8"))
        except Exception as exc:  # malformed query / grammar mismatch — degrade, never raise
            _log.debug("codesem.queryrun: query %s/%s failed to compile: %s", lang, name, exc)
            query = None
    _QUERY_CACHE[key] = query
    return query


def captures(parsed: P.ParsedSource, name: str, node: Any | None = None) -> dict[str, list[Any]]:
    """Run the named ``.scm`` query for ``parsed.lang`` and return ``{capture_name: [nodes]}``.

    ``node`` scopes the query to a subtree (default: the whole tree) — this is how "query locates
    switch / case / include" stays literally true for the dispatcher: the case query runs scoped to
    a switch node, the include query scoped to a case node. Structural ``#eq?``/``#any-of?``/…
    predicates are applied by ``QueryCursor``; ``#match?`` (regex) is banned from the ``.scm`` files.
    Empty dict on any failure (charter guard)."""
    query = _get_query(parsed.lang, name)
    if query is None:
        return {}
    try:
        from tree_sitter import QueryCursor

        return QueryCursor(query).captures(node if node is not None else parsed.root)
    except Exception as exc:
        _log.debug("codesem.queryrun: captures %s/%s failed: %s", parsed.lang, name, exc)
        return {}


def matches(
    parsed: P.ParsedSource, name: str, node: Any | None = None
) -> list[tuple[int, dict[str, list[Any]]]]:
    """Like :func:`captures` but PER-MATCH: ``[(pattern_index, {capture_name: [nodes]}), …]``.

    Preserves which captures co-occur in ONE pattern match — needed when a single call must be paired
    with its own name/arg (an exec sink and its argument) rather than flattened into by-name lists.
    Empty list on any failure (charter guard)."""
    query = _get_query(parsed.lang, name)
    if query is None:
        return []
    try:
        from tree_sitter import QueryCursor

        return QueryCursor(query).matches(node if node is not None else parsed.root)
    except Exception as exc:
        _log.debug("codesem.queryrun: matches %s/%s failed: %s", parsed.lang, name, exc)
        return []


__all__ = ["captures", "matches"]
