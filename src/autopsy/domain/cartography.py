"""cartography.py — the shared engine that grounds a member's outbound references into typed edges.

Every track's structure extractor is a thin client of this module: it produces :class:`RefEdge`s (a
raw reference + the edge it implies), and :func:`resolve_and_link` resolves each against the bundle —
path-resolved relative to the referrer's directory, optionally basename-matched — and either links a
tier-1 typed edge (marking the target important) or records the unresolved local reference on the
referrer's ``detail.missing_local_refs``. External URLs (scheme/anchor/pseudo) are left to the network
pass. The web page graph, VRML scene graph, extension manifests and the deep-reader file-reference
fold all reduce to "emit RefEdges, call resolve_and_link" — one engine, many ref sources.

Framework-free (``domain/`` charter): pure resolution + graph mutation, no I/O, no runtime import.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterable
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph


class RefEdge(BaseModel):
    """One outbound reference from a member, BEFORE resolution: the raw ref + the edge it implies.

    Extractors emit these; :func:`resolve_and_link` grounds each ``ref`` against the bundle. ``tier``
    is 1 for a declared reference (a parsed ``src=``/``href=``, a manifest key, a decompiled
    ``filePath``) — a formal fact, not a heuristic byte-match.
    """

    model_config = ConfigDict(frozen=True)

    relation: EdgeRelation
    ref: str
    evidence: str = ""
    tier: int = 1


def normalize_local_ref(src_member: str, ref: str) -> str | None:
    """Resolve a RELATIVE in-bundle reference against the referrer's dir → a POSIX member id.

    Returns ``None`` for anything that is NOT a local in-bundle file: an external ``scheme://`` /
    protocol-relative ``//host`` URL (those become network nodes elsewhere), a bare ``#anchor``, or a
    ``mailto:``/``javascript:``/``data:``/``tel:`` pseudo-URL. Query/fragment are stripped; ``.``/``..``
    are normalised; a root-absolute ``/x`` is treated as bundle-root-relative. A non-``None`` result
    is a LOCAL reference (whether or not it names a real member — the caller checks membership)."""
    r = ref.strip()
    if not r or r.startswith(("#", "//")):
        return None
    low = r.lower()
    if "://" in low or low.split(":", 1)[0] in ("mailto", "javascript", "data", "tel"):
        return None
    r = r.split("#", 1)[0].split("?", 1)[0]
    if not r:
        return None
    joined = r if r.startswith("/") else posixpath.join(posixpath.dirname(src_member), r)
    norm = posixpath.normpath(joined).lstrip("/")
    return norm or None


def match_member(
    name: str, basename_index: dict[str, list[str]], member_set: set[str]
) -> str | None:
    """Resolve a bare name / path to a real member id, if one exists (exact, else basename match)."""
    norm = name.replace("\\", "/")
    if norm in member_set:
        return norm
    base = Path(norm).name.lower()
    candidates = basename_index.get(base)
    if candidates:
        return sorted(candidates, key=lambda c: (len(c.split("/")), c))[0]
    return None


def _record_missing_refs(graph: RunGraph, src: str, missing: list[str]) -> None:
    """Record unresolved LOCAL references on the referrer node (a broken part of the work; the analyst
    judges whether it matters). Deduped, append-only, and sets the node ``incomplete`` reason."""
    referrer = graph.get(src)
    if referrer is None:
        return
    prev = referrer.detail.get("missing_local_refs")
    acc = list(prev) if isinstance(prev, list) else []
    for m in missing:
        if m not in acc:
            acc.append(m)
    referrer.detail["missing_local_refs"] = acc
    referrer.incomplete = referrer.incomplete or "references local file(s) absent from the bundle"


def resolve_and_link(
    graph: RunGraph,
    src: str,
    refs: Iterable[RefEdge],
    member_set: set[str],
    *,
    src_role: NodeRole | None = None,
    target_role: Callable[[str], NodeRole | None] | None = None,
    basename_index: dict[str, list[str]] | None = None,
    flag_missing: bool = True,
) -> None:
    """Ground each :class:`RefEdge` against the bundle and add a typed edge — the shared engine.

    ``src_role`` (when given) upserts the referrer's role unconditionally (an HTML/scene member becomes
    a ``PAGE`` even with zero refs). Each ref is resolved via :func:`normalize_local_ref` (external →
    skipped); a resolved path that is a member links a tier-``e.tier`` edge and marks the target
    important, applying ``target_role(target)`` if the client wants to promote it (e.g. an HTML target
    → ``PAGE``). When ``basename_index`` is given, a path miss falls back to a bare-name match
    (decompiled strings are often bare filenames). A resolved-LOCAL-but-not-a-member ref is recorded
    as missing only when ``flag_missing`` (True for high-confidence declared tags; False for the noisy
    decompiled-string fold, where an unresolved name is left to the LLM)."""
    if src_role is not None:
        graph.upsert(src, src_role, label=Path(src).name)
    missing: list[str] = []
    for edge in refs:
        local = normalize_local_ref(src, edge.ref)
        if local is None:
            continue  # external / anchor / pseudo-URL — the network pass owns it
        if local in member_set:
            target: str | None = local
        elif basename_index is not None:
            target = match_member(edge.ref, basename_index, member_set)
        else:
            target = None
        if target is None:
            if flag_missing and edge.ref not in missing:
                missing.append(edge.ref)
            continue
        if target == src:
            continue
        role = target_role(target) if target_role is not None else None
        if role is not None:
            graph.upsert(target, role, label=Path(target).name)
        graph.link(src, target, edge.relation, evidence=edge.evidence, confidence_tier=edge.tier)
        tnode = graph.get(target)
        if tnode is not None:
            tnode.important = True
    if missing:
        _record_missing_refs(graph, src, missing)


__all__ = ["RefEdge", "match_member", "normalize_local_ref", "resolve_and_link"]
