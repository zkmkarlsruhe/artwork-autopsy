"""Read-only, path-jailed navigation tools (``list_tree`` / ``grep_sources`` / ``read_slice``) plus
the citation-grounding helpers they feed (``_rel_label`` / ``_record_read`` / ``_citation_valid``).

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`), so this module stays framework-free
at import."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

from autopsy.ai.graph_nav import match_citation
from autopsy.ai.investigate.deps import (
    InvestigationDeps,
    _activity,
    _JailDeps,
    _resolve_jailed,
    _scrub_text,
)
from autopsy.ai.investigate.tools.accumulator import (
    _SCHEME_URL,
    _attach_guidance,
    _auto_capture_endpoints,
    _checkpoint,
)

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger("autopsy.ai.investigate")

_MAX_READ_BYTES = 8000  # hard ceiling on one read_slice
_MAX_GREP_HITS = 30
_MAX_GREP_FILE_BYTES = 512_000  # per-file read cap while grepping
_MAX_TREE_ENTRIES = 200

#: File suffixes read as TEXT by read_slice/grep (everything else → printable strings).
_TEXT_SUFFIXES = frozenset(
    {
        ".txt",
        ".md",
        ".html",
        ".htm",
        ".xml",
        ".json",
        ".ini",
        ".cfg",
        ".conf",
        ".bat",
        ".sh",
        ".command",
        ".plist",
        ".rdf",
        ".js",
        ".css",
        ".desktop",
        ".inf",
        ".log",
        ".csv",
        ".yaml",
        ".yml",
        ".toml",
        ".properties",
        ".ls",
        ".lasm",
        ".as",
        ".cs",
        ".java",
        ".j",
        ".py",
        ".lua",
        ".pl",
        ".tcl",
        ".c",
        ".cpp",
        ".h",
        ".rs",
    }
)


def _rel_label(deps: _JailDeps, p: Path) -> str:
    """Render an absolute jailed path back as ``label:relative/path`` (the citation frame)."""
    for lbl, root in deps.roots:
        if p.is_relative_to(root):
            return _scrub_text(f"{lbl}:{p.relative_to(root).as_posix()}")
    return _scrub_text(p.name)


def _is_texty(p: Path, head: bytes) -> bool:
    return p.suffix.lower() in _TEXT_SUFFIXES or (bool(head) and b"\x00" not in head[:1024])


_CITE_LINE_RE = re.compile(r":(\d+)(?:-\d+)?$")
#: The SAME trailing locator, but capturing both ends → ``(start, end)`` (end defaults to start).
_CITE_RANGE_RE = re.compile(r":(\d+)(?:-(\d+))?$")


def _cite_range(citation: str) -> tuple[int, int] | None:
    """Parse a trailing ``:start`` / ``:start-end`` locator → ``(start, end)`` (end≥start), or None."""
    m = _CITE_RANGE_RE.search(citation)
    if m is None:
        return None
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else start
    return (start, end) if end >= start else (end, start)


def _ranges_overlap(rng: tuple[int, int], seen: list[tuple[int, int]]) -> bool:
    """True if ``rng`` (a cited ``start-end``) intersects ANY interval the analyst actually read."""
    s, e = rng
    return any(not (e < a or s > b) for a, b in seen)


def _record_read(deps: InvestigationDeps, resolved: Path | None, start: int, end: int) -> None:
    """Note that lines ``[start, end]`` of ``resolved`` were actually seen (read_slice / grep hit)."""
    if resolved is None or end < start:
        return
    deps.reads_seen.setdefault(str(resolved), []).append((start, end))


def _citation_valid(
    deps: InvestigationDeps,
    citation: str,
    node_ids: set[str],
    codesem_names: set[str] | None = None,
) -> bool:
    """A citation is REAL when it anchors to a run-graph node (tolerant match), resolves to a file
    inside the workspace jail (an optional ``:line[-range]`` suffix is stripped first), OR names a
    code-semantics finding's member. The last case is the fix for the analyst citing a code-semantics
    lead by name (``exec-sink:btn_air.php:...``): node ids are full paths, so a bare basename never
    grounds via ``match_citation`` — but a codesem member basename anchors to a REAL bundle member, so
    it is grounded, not a hallucination. Scoped to codesem members → an invented name still fails.

    A1 line-range grounding (ADDITIVE — never loosens the above): when the citation carries a
    ``:line[-range]`` AND we have positive read evidence for the resolved file (it was read_slice'd or
    grep-hit), the cited range must overlap something actually read; a range outside every read window
    is a fabricated locator into a real file. Files never read (or anchor-only cites) are unaffected —
    backward-compatible with every existing citation shape."""
    c = str(citation).strip()
    if not c:
        return False
    anchored = (node_ids and match_citation(c, node_ids) is not None) or bool(
        codesem_names and any(tok in codesem_names for tok in re.split(r"[\s:]+", c))
    )
    resolved = _resolve_jailed(deps, _CITE_LINE_RE.sub("", c))
    if resolved is not None:
        anchored = True
    if not anchored:
        return False
    rng = _cite_range(c)
    if rng is not None and resolved is not None:
        seen = deps.reads_seen.get(str(resolved))
        if seen and not _ranges_overlap(rng, seen):
            return False
    return True


# ---------------------------------------------------------------------------
# read-only navigation tools (path-jailed)
# ---------------------------------------------------------------------------


def list_tree(ctx: RunContext[InvestigationDeps], path: str = "", max_entries: int = 100) -> dict:
    """List files under a workspace dir (or all roots when path=''). Paths are 'label:rel/path'."""
    _checkpoint(ctx.deps, f"listing files under {path or 'the workspace'}")
    cap = min(int(max_entries or 100), _MAX_TREE_ENTRIES)
    entries: list[str] = []
    if path:
        base = _resolve_jailed(ctx.deps, path)
        if base is None or not base.is_dir():
            _activity(ctx.deps, f"→ no such workspace dir: {path}")
            return {"error": f"no such workspace dir: {path}"}
        scopes = [base]
    else:
        scopes = [root for _, root in ctx.deps.roots]
    truncated = False
    for scope in scopes:
        for p in sorted(scope.rglob("*")):
            if len(entries) >= cap:
                truncated = True
                break
            if p.is_file():
                entries.append(f"{_rel_label(ctx.deps, p)} ({p.stat().st_size}B)")
        if truncated:
            break
    _activity(ctx.deps, f"→ {len(entries)} file(s){' (truncated)' if truncated else ''}")
    return _attach_guidance(ctx.deps, {"entries": entries, "truncated": truncated})


def grep_sources(ctx: RunContext[InvestigationDeps], pattern: str, max_hits: int = 20) -> dict:
    """Regex-search the workspace's TEXT files. Hits come back as 'label:path:line: text'."""
    _checkpoint(ctx.deps, f"searching for /{pattern}/")
    try:
        rx = re.compile(pattern)
    except re.error as exc:
        _log.warning("investigate grep_sources: bad regex %r (%s)", pattern, exc)
        _activity(ctx.deps, f"→ bad pattern: {exc}")
        return {"error": f"bad pattern: {exc}"}
    cap = min(int(max_hits or 20), _MAX_GREP_HITS)
    hits: list[str] = []
    files_hit: set[str] = set()
    truncated = False
    for _, root in ctx.deps.roots:
        for p in sorted(root.rglob("*")):
            if len(hits) >= cap:
                truncated = True
                break
            if not p.is_file() or p.stat().st_size > _MAX_GREP_FILE_BYTES:
                continue
            try:
                head = p.open("rb").read(2048)
                if not _is_texty(p, head):
                    continue
                text = p.read_bytes()[:_MAX_GREP_FILE_BYTES].decode("utf-8", "replace")
            except OSError as exc:
                _log.debug("investigate grep_sources: skipped unreadable %s (%s)", p, exc)
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hit = f"{_rel_label(ctx.deps, p)}:{i}: {line.strip()[:200]}"
                    hits.append(hit)
                    files_hit.add(_rel_label(ctx.deps, p))
                    _record_read(ctx.deps, p.resolve(), i, i)
                    _auto_capture_endpoints(ctx.deps, line, f"{_rel_label(ctx.deps, p)}:{i}")
                    if len(hits) >= cap:
                        break
        if truncated:
            break
    _activity(
        ctx.deps,
        f"→ {len(hits)} match(es) in {len(files_hit)} file(s){' (capped)' if truncated else ''}",
    )
    return _attach_guidance(ctx.deps, {"hits": hits, "truncated": truncated})


def read_slice(
    ctx: RunContext[InvestigationDeps], path: str, start_line: int = 1, max_bytes: int = 4000
) -> dict:
    """Read a bounded slice of one workspace file: text for text files, printable strings
    for binaries. The ONLY way to see file content."""
    _checkpoint(ctx.deps, f"reading {path}")
    f = _resolve_jailed(ctx.deps, path)
    if f is None or not f.is_file():
        _activity(ctx.deps, f"→ no such workspace file: {path}")
        return {"error": f"no such workspace file: {path}"}
    cap = min(int(max_bytes or 4000), _MAX_READ_BYTES)
    label = _rel_label(ctx.deps, f)
    try:
        head = f.open("rb").read(2048)
        if _is_texty(f, head):
            lines = f.read_bytes().decode("utf-8", "replace").splitlines()
            start = max(1, int(start_line or 1))
            out_lines: list[str] = []
            size = 0
            for i, line in enumerate(lines[start - 1 :], start):
                entry = f"{i}: {line}"
                size += len(entry) + 1
                if size > cap:
                    break
                out_lines.append(entry)
            if out_lines:
                _record_read(ctx.deps, f, start, start + len(out_lines) - 1)
            body = "\n".join(out_lines)
            _auto_capture_endpoints(ctx.deps, body, label)
            urls = len(set(_SCHEME_URL.findall(body)))
            _activity(
                ctx.deps,
                f"→ {label}: {len(out_lines)} line(s){f'; saw {urls} URL(s)' if urls else ''}",
            )
            return _attach_guidance(ctx.deps, {"path": label, "text": body})
        raw = f.open("rb").read(cap)
    except OSError as exc:
        _log.warning("investigate read_slice: could not read %s (%s)", path, exc)
        _activity(ctx.deps, f"→ could not read {label}: {exc}")
        return {"error": str(exc)}
    strings = [s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e]{5,}", raw)[:80]]
    joined = "\n".join(strings)
    _auto_capture_endpoints(ctx.deps, joined, label)
    urls = len(set(_SCHEME_URL.findall(joined)))
    _activity(
        ctx.deps,
        f"→ {label}: binary, {len(strings)} printable string(s)"
        f"{f'; saw {urls} URL(s)' if urls else ''}",
    )
    return _attach_guidance(ctx.deps, {"path": label, "strings": strings})
