"""member_id.py — the ONE canonical member identity + the ONE structural resolver.

A "member" is a file inside the unpacked bundle. Its canonical id (:data:`MemberId`) is its POSIX path
relative to the ``*.unpacked/`` root — the same string :func:`autopsy.domain.pipeline._unpacked_members`
produces. Every structural boundary (run-graph node ids, behavior-map ``source_refs``, a finding's
``target_path``, an analyst's traced id) is meant to speak this ONE id space.

The bug this kills (marc's orphan/duplicate-node class): historically each boundary re-implemented "which
member is this string?" with a slightly different exact→basename fallback — five member representations
(relative id, absolute workspace path, bare basename, ``.unpacked/``-prefixed path, decompiled
``from::rel`` id) resolved by four near-duplicate resolvers (``_member_target`` inverse, ``_member_for_
target``, ``match_member``, and the structural half of ``ref_resolver.resolve_ref``). When two boundaries
disagreed, a traced edge landed on a duplicate node and the real member stayed orphan (the Java-QuickTime
blind test: 38/46 members orphaned). See ``docs/design/runtime-architecture-review.md`` §H3/P1.

:class:`MemberIndex` is that single resolver. It normalises any of the five representations to the
canonical id at every ingress (exact → path → basename, and NOTHING fuzzy — fuzzy name-matching is an
explicit opt-in on the STRING-mined path, :func:`autopsy.domain.ref_resolver.resolve_ref`, never on the
structural path). ``_member_target`` (id → absolute disk path) stays as the INVERSE for materialising a
member's bytes; only the *forward* id resolution collapses here.

Pure domain code — stdlib only, no I/O, no framework import (the ``domain/`` charter).
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable, Mapping
from typing import NewType

#: The canonical member identity: a POSIX path relative to the unpacked-bundle root. A ``NewType`` over
#: ``str`` so a resolved id is distinguishable in signatures from an arbitrary raw string, at zero runtime
#: cost (it IS a str). Produce one only via :meth:`MemberIndex.resolve` (or ``MemberId(x)`` when ``x`` is
#: already known-canonical, e.g. straight from ``_unpacked_members``).
MemberId = NewType("MemberId", str)

#: The decompiled-tree id separator: ``{owning_member}::{path_inside_decompile_outdir}`` (pipeline builds
#: it at the decompile handback). Only the part BEFORE it names a real bundle member.
_DECOMPILE_SEP = "::"

#: The unpack tool's frame marker. An absolute or wrapper-prefixed path carries ``…/<bundle>.unpacked/<rel>``;
#: the canonical id is everything after the LAST occurrence of this marker.
_UNPACKED_MARKER = ".unpacked/"


def strip_to_relative(raw: str, *, unpacked_root: str = "") -> str:
    """Fold one of the five member representations toward the canonical relative POSIX form (no membership
    check — that is :meth:`MemberIndex.resolve`). Backslashes → slashes; a decompiled ``from::rel`` id
    reduces to its owning member; an absolute / ``.unpacked/``-prefixed path reduces to the tail after the
    unpacked root; ``.``/``..`` are collapsed and a leading ``/`` dropped."""
    norm = raw.strip().replace("\\", "/")
    if not norm:
        return ""
    if _DECOMPILE_SEP in norm:  # (e) decompiled id → its owning member
        norm = norm.split(_DECOMPILE_SEP, 1)[0]
    marker = norm.rfind(_UNPACKED_MARKER)  # (b)/(d) absolute or wrapper-prefixed → tail after root
    if marker != -1:
        norm = norm[marker + len(_UNPACKED_MARKER) :]
    elif unpacked_root:
        root = unpacked_root.replace("\\", "/").rstrip("/") + "/"
        if norm.startswith(root):
            norm = norm[len(root) :]
    norm = posixpath.normpath(norm).lstrip("/")
    return "" if norm in ("", ".") else norm


class MemberIndex:
    """The canonical member id space for one bundle, plus the single structural resolver over it.

    Built ONCE from the member list (``_unpacked_members``, or the run-graph's member-node ids) and reused
    for every resolution — the same prepare-once pattern the behavior-linker uses. Resolution is
    exact → path → basename, deterministic on a basename collision (shallowest path, then alphabetical),
    and returns ``None`` when the string names no real member (the work's external boundary)."""

    __slots__ = ("_aliases", "_by_basename", "member_set")

    def __init__(self, members: Iterable[str], aliases: Mapping[str, str] | None = None) -> None:
        self.member_set: set[str] = {m.replace("\\", "/") for m in members}
        self._by_basename: dict[str, list[str]] = {}
        for m in self.member_set:
            self._by_basename.setdefault(posixpath.basename(m).lower(), []).append(m)
        # A member FOLDED into another's node (an AppleDouble sidecar — see
        # ``RunGraph.member_aliases``) resolves to the member that stands for it, by path or name.
        self._aliases: dict[str, str] = dict(aliases or {})
        for alias, canonical in self._aliases.items():
            self._by_basename.setdefault(posixpath.basename(alias).lower(), []).append(canonical)

    def resolve(self, raw: str, *, unpacked_root: str = "") -> MemberId | None:
        """Resolve any member representation to its canonical :data:`MemberId`, or ``None`` if it names no
        real member. Exact (after folding to relative) → basename (shallowest-then-alphabetical). NEVER
        fuzzy — a name that lines up on no member is the boundary, not a guess."""
        norm = strip_to_relative(raw, unpacked_root=unpacked_root)
        if not norm:
            return None
        if norm in self.member_set:  # exact / path (membership after normalisation)
            return MemberId(norm)
        if norm in self._aliases:
            return MemberId(self._aliases[norm])
        cands = self._by_basename.get(posixpath.basename(norm).lower())
        if cands:  # basename — deterministic tie-break: shallowest path, then alphabetical
            return MemberId(min(cands, key=lambda c: (len(c.split("/")), c)))
        return None

    def has_basename(self, name: str) -> bool:
        """Whether any member carries this basename (case-insensitive). Used by dependency resolution to
        decide a needed library is ``bundled`` — the same ``basename in index`` check the old inline
        basename dict served, now on the one index."""
        return posixpath.basename(name.replace("\\", "/")).lower() in self._by_basename

    def resolve_or_basename(self, raw: str, *, unpacked_root: str = "") -> str:
        """Like :meth:`resolve` but falls back to the bare basename string when nothing matches — the
        miss-contract the behavior-map lift depends on (a component keyed on a name that has no member yet
        is still a stable id, not ``None``). Prefer :meth:`resolve` on the structural path; this is only
        for callers that must always produce an id string."""
        hit = self.resolve(raw, unpacked_root=unpacked_root)
        return str(hit) if hit is not None else posixpath.basename(raw.replace("\\", "/"))


__all__ = ["MemberId", "MemberIndex", "strip_to_relative"]
