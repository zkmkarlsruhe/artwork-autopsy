"""Read-only, path-jailed navigation tools (``list_tree`` / ``grep_sources`` / ``read_slice``) plus
the citation-grounding helpers they feed (``_rel_label`` / ``_record_read`` / ``_citation_valid``).

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`), so this module stays framework-free
at import."""

from __future__ import annotations

import difflib
import json
import logging
import re
from collections.abc import Iterable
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
    _untrusted,
)
from autopsy.domain.model import Finding
from autopsy.domain.own_records import is_own_record
from autopsy.textutil import mask_personal_contacts

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger("autopsy.ai.investigate")

_MAX_READ_BYTES = 8000  # hard ceiling on one read_slice
_MAX_BINARY_SCAN = 4_000_000  # bytes of a binary scanned for strings (paged by read_slice)
_MAX_BINARY_STRINGS = 80  # strings per binary page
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


#: A fact word: a run of word characters, kept whole across ``.`` and ``=`` so a VALUE stays one
#: token (``linker=5.0``, ``dotnet=false``, ``opengl32.dll``) and cannot be matched piecewise.
_WORD_RE = re.compile(r"\w+(?:[.=]\w+)*")
#: A word and the value right after it (up to 4 separator characters: ``": "``, ``=``, `` = ``).
_PAIR_RE = re.compile(r"(\w+)(?=\W{1,4}(\w+(?:\.\w+)*))")
#: The framing words an analyst wraps around a quoted finding ("finding: …", "deterministic leads
#: JSON: …", "KB digest: …", "capability findings: …") — they name WHERE it read the fact, not the fact.
_CITE_FRAME_WORDS = frozenset(
    {
        "finding",
        "findings",
        "capability",
        "capabilities",
        "deterministic",
        "leads",
        "lead",
        "json",
        "kb",
        "digest",
        "identity",
        "clues",
        "clue",
        "fact",
        "facts",
        "manifest",
        "report",
        "the",
        "a",
        "an",
        "of",
        "in",
        "from",
        "and",
        "for",
        "on",
        "per",
        "see",
    }
)
#: A citation grounds in a finding when this share of its fact words occurs in ONE finding's text,
#: and it has at least this many distinct fact words (a two-word pointer names nothing checkable).
_FINDING_MATCH_SHARE = 0.85
_FINDING_MATCH_MIN_WORDS = 3
_FINDING_TEXT_CAP = 100_000


def finding_word_sets(findings: Iterable[Finding]) -> list[frozenset[str]]:
    """Per finding, the lowercased words of its kind, summary, evidence, target and detail — what an
    analyst citing autopsy's OWN findings (a decompiled member, a carved movie, a resource fork's
    type/creator, an Info.plist key, a shipped-document requirement line) quotes from."""
    out: list[frozenset[str]] = []
    for f in findings:
        detail = json.dumps(f.detail, ensure_ascii=False, default=str)[:_FINDING_TEXT_CAP]
        blob = " ".join((f.kind, f.summary, f.evidence, f.target_path or "", detail)).lower()
        # a key next to its value ("Title": "Installation …" in the detail JSON) also reads as the
        # ``title=installation`` an analyst writes — the pair, never the key with any other value
        pairs = (f"{k}={v}" for k, v in _PAIR_RE.findall(blob))
        out.append(frozenset((*_WORD_RE.findall(blob), *pairs)))
    return out


def _cites_finding(citation: str, finding_words: list[frozenset[str]]) -> bool:
    """True when the citation quotes a finding: nearly all its fact words — and EVERY number and
    ``key=value`` in it — occur in ONE finding. An invented claim ("streams video from a camera
    server"), a wrong count ("all 6 applications" where the finding says 12) or an altered value
    (``dotnet=True`` for ``dotnet=False``) still fails."""
    need = {w for w in _WORD_RE.findall(citation.lower()) if w not in _CITE_FRAME_WORDS}
    if len(need) < _FINDING_MATCH_MIN_WORDS:
        return False
    numbers = {w for w in need if "=" in w or any(ch.isdigit() for ch in w)}
    floor = _FINDING_MATCH_SHARE * len(need)
    return any(numbers <= words and len(need & words) >= floor for words in finding_words)


def _citation_valid(
    deps: InvestigationDeps,
    citation: str,
    node_ids: set[str],
    codesem_names: set[str] | None = None,
    finding_words: list[frozenset[str]] | None = None,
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
    backward-compatible with every existing citation shape.

    ``finding_words`` (:func:`finding_word_sets`): a citation that quotes one of autopsy's OWN
    findings — its summary, evidence or detail — is grounded too; true deterministic facts were
    otherwise dropped as "possible hallucination" because they are neither a path nor a node id."""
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
        return bool(finding_words) and _cites_finding(c, finding_words or [])
    rng = _cite_range(c)
    if rng is not None and resolved is not None:
        seen = deps.reads_seen.get(str(resolved))
        if seen and not _ranges_overlap(rng, seen):
            return False
    return True


def _answers_unknown(
    deps: InvestigationDeps,
    citation: str,
    node_ids: set[str],
    codesem_names: set[str] | None = None,
    finding_words: list[frozenset[str]] | None = None,
) -> bool:
    """The citation shape that may set an unknown ``answered``: ``label:path:line[-range]`` naming a
    real file in the jail AND passing :func:`_citation_valid` (the components' check). A quote, a
    path without a line, a node id or a finding paraphrase can support it, never settle it."""
    c = str(citation).strip()
    return (
        _cite_range(c) is not None
        and _resolve_jailed(deps, _CITE_LINE_RE.sub("", c)) is not None
        and _citation_valid(deps, c, node_ids, codesem_names, finding_words)
    )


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
            if p.is_file() and not is_own_record(p):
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
            if not p.is_file() or p.stat().st_size > _MAX_GREP_FILE_BYTES or is_own_record(p):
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
                    hit = f"{_rel_label(ctx.deps, p)}:{i}: {mask_personal_contacts(line.strip()[:200])}"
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
    return _untrusted(_attach_guidance(ctx.deps, {"hits": hits, "truncated": truncated}))


def read_slice(
    ctx: RunContext[InvestigationDeps], path: str, start_line: int = 1, max_bytes: int = 4000
) -> dict:
    """Read a bounded slice of one workspace file: text for text files, printable strings
    for binaries. The ONLY way to see file content. ``start_line`` is the first line (text) or the
    first string (binary); a binary page names ``next_start_line`` (null: no more strings)."""
    _checkpoint(ctx.deps, f"reading {path}")
    f = _resolve_jailed(ctx.deps, path)
    if f is None or not f.is_file():
        _activity(ctx.deps, f"→ no such workspace file: {path}")
        near = _near_names(ctx.deps, path)
        return {
            "error": f"no such workspace file: {path}",
            **({"did_you_mean": near} if near else {}),
        }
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
            return _untrusted(_attach_guidance(ctx.deps, {"path": label, "text": body}))
        raw = f.open("rb").read(_MAX_BINARY_SCAN)
    except OSError as exc:
        _log.warning("investigate read_slice: could not read %s (%s)", path, exc)
        _activity(ctx.deps, f"→ could not read {label}: {exc}")
        return {"error": str(exc)}
    # A binary pages by STRING: start_line = the first string to return. Ignoring it returned the
    # same first strings for every page, and the analyst paged one cast 18 times (2026-11-03).
    found = re.findall(rb"[\x20-\x7e]{5,}", raw)
    first = max(1, int(start_line or 1))
    strings: list[str] = []
    size = 0
    for s in found[first - 1 :]:
        size += len(s) + 1
        if size > cap or len(strings) >= _MAX_BINARY_STRINGS:
            break
        strings.append(s.decode("latin-1"))
    nxt = first + len(strings)
    joined = "\n".join(strings)
    _auto_capture_endpoints(ctx.deps, joined, label)
    urls = len(set(_SCHEME_URL.findall(joined)))
    _activity(
        ctx.deps,
        f"→ {label}: binary, {len(strings)} printable string(s)"
        f"{f'; saw {urls} URL(s)' if urls else ''}",
    )
    page: dict[str, object] = {"path": label, "strings": strings}
    page["next_start_line"] = nxt if nxt <= len(found) else None  # None = no more strings
    return _untrusted(_attach_guidance(ctx.deps, page))


def _near_names(deps: InvestigationDeps, path: str) -> list[str]:
    """Up to 3 existing names in the requested file's folder that are close to the one asked for
    (a miscounted run of bullets in a Mac name: ``•• ••••`` for ``•• •••••``)."""
    parent, _, name = path.rstrip("/").rpartition("/")
    folder = _resolve_jailed(deps, parent) if parent else None
    if folder is None or not folder.is_dir() or not name:
        return []
    try:
        names = [c.name for c in folder.iterdir()]
    except OSError:
        return []
    return [f"{parent}/{n}" for n in difflib.get_close_matches(name, names, n=3, cutoff=0.6)]
