"""ref_resolver.py — the name-based join that grounds ONE outbound reference string against the nodes
other format modules registered, so a cross-format chain can be stitched into the BehaviorMap.

A Flash front-end POSTs to a route; a PHP handler ``shell_exec``s an argv; a bash script ``curl``s the
net. Each is a bare STRING pointing at something another module already posted as a node. This is the
CHARON/Joern name-based join and the Understand-Anything ``resolve_domain_to_code`` shape: try the
cheapest, most certain match first, widen only on a miss —

    exact  → the ref *is* a node id or its member path                      (score ~1.0)
    path   → the ref, resolved relative to the referrer's dir, is a path    (score ~0.9)
    base   → the ref's basename uniquely names a member                     (score ~0.75)
    fuzzy  → token overlap, boilerplate-penalised, above a floor            (score  <0.6)
    ─       otherwise UNRESOLVED — and that is a first-class answer, not an error.

An unresolved ref is the work's EXTERNAL BOUNDARY: a POST to a dead host, a ``curl`` to the live net, an
include of a file that never shipped. The caller keeps it (a live/dead endpoint node), it is never
dropped. Ambiguity is surfaced, not hidden: when a basename collides across members (CHARON's ~0.28%
false-positive mode) the best-ranked id wins and the rest ride in :attr:`Match.alternatives` so the
caller can track the conflict.

Framework-free (``domain/`` charter): pure string resolution, no I/O, no runtime import, stdlib +
pydantic only — the same contract as its sibling :mod:`autopsy.domain.cartography`.
"""

from __future__ import annotations

import posixpath
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Tokens that carry almost no identifying signal: they name a slot, not a work. A ref and a candidate
# sharing only these ("index"↔"index", "the handler"↔"submit handler") is a near-coincidence, so a
# shared boilerplate token is weighted down in the fuzzy score instead of counting as real overlap.
# Small and tunable on purpose — extend it, don't scatter the strings across the ladder.
BOILERPLATE: frozenset[str] = frozenset(
    {
        "index",
        "main",
        "default",
        "handler",
        "submit",
        "config",
        "data",
        "tmp",
        "www",
        "htdocs",
        "public",
    }
)

_BOILER_WEIGHT = 0.15  # a shared boilerplate token is worth ~1/7th of a distinctive one
_FUZZY_FLOOR = 0.3  # below this, the overlap is noise → unresolved, not a bad guess
_FUZZY_CAP = 0.59  # fuzzy is inherently low-confidence: keep it strictly under the basename tier

# Split a ref/label into comparable tokens: first on path/word separators, then camelCase within each
# chunk ("getUserData" → get, user, data). Digits are kept as their own token ("v2" → v, 2).
_SEP_RE = re.compile(r"[\\/_\-.\s]+")
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z]+|[a-z]+|[A-Z]+|\d+")


class Match(BaseModel):
    """The verdict for one resolved reference. Frozen — resolution is a pure function of its inputs.

    ``target_id`` is "" when unresolved (the external boundary). ``how`` names the ladder rung that fired
    so the caller can weight or explain the edge. ``alternatives`` holds the OTHER candidate ids in an
    ambiguous match (a basename shared by several members) for the caller's conflict tracking.
    """

    model_config = ConfigDict(frozen=True)

    target_id: str = ""
    how: Literal["exact", "path", "basename", "fuzzy", "unresolved"] = "unresolved"
    score: float = 0.0
    alternatives: list[str] = Field(default_factory=list)


_UNRESOLVED = Match()


def _clean_path(text: str) -> str:
    """Normalise a path-like string to a comparable POSIX member id: backslashes → slashes, ``.``/``..``
    collapsed, leading ``/`` dropped. Applied uniformly to refs and candidate texts so equal paths
    written differently compare equal. A free-text summary just normalises to harmless nonsense that
    won't equal any real path — it only ever matters in the fuzzy rung, which tokenises anyway."""
    t = text.strip().replace("\\", "/")
    if not t:
        return ""
    return posixpath.normpath(t).lstrip("/")


def _resolve_local(ref: str, referrer_dir: str) -> str | None:
    """Resolve a ref against ``referrer_dir`` → a POSIX member id, or ``None`` if it is NOT a local file.

    ``None`` means the ref is the work's external boundary: a ``scheme://`` / protocol-relative ``//host``
    URL, a bare ``#anchor``, or a ``mailto:``/``javascript:``/``data:``/``tel:`` pseudo-URL — those become
    endpoint nodes, they are never token-matched against local members. Query and fragment are stripped;
    a root-absolute ``/x`` is treated as bundle-root-relative. Mirrors
    :func:`autopsy.domain.cartography.normalize_local_ref`, but keyed off a directory the caller already
    holds rather than a source member."""
    r = ref.strip().replace("\\", "/")
    if not r or r.startswith(("#", "//")):
        return None
    low = r.lower()
    if "://" in low or low.split(":", 1)[0] in ("mailto", "javascript", "data", "tel"):
        return None
    r = r.split("#", 1)[0].split("?", 1)[0]
    if not r:
        return None
    joined = r if r.startswith("/") or not referrer_dir else posixpath.join(referrer_dir, r)
    return posixpath.normpath(joined).lstrip("/") or None


def _tokens(text: str) -> list[str]:
    """Break a ref/label into lowercase comparison tokens (separators, then camelCase)."""
    out: list[str] = []
    for chunk in _SEP_RE.split(text):
        out.extend(m.group(0).lower() for m in _CAMEL_RE.finditer(chunk))
    return out


def _weight(tok: str) -> float:
    return _BOILER_WEIGHT if tok in BOILERPLATE else 1.0


def _fuzzy(ref_tokens: set[str], denom: float, hay_tokens: frozenset[str]) -> float:
    """Weighted token overlap of a ref (pre-tokenised) against a candidate's pre-tokenised text, 0..1.

    Numerator = summed weight of ref-tokens present in the haystack; denominator = summed weight of ALL
    ref-tokens — so the score answers "how much of the ref is accounted for", and a ref that overlaps
    only on boilerplate ("submit", "index") lands near zero because those tokens barely count. Both token
    sets are computed ONCE by the caller (ref per resolve, candidate in ``prepare_candidates``) — the old
    per-candidate re-tokenisation made the linker O(refs x candidates x tokenise) and stalled large
    bundles (surface-browser: 2154 members) for >30 min."""
    if denom <= 0:
        return 0.0
    num = sum(_weight(t) for t in ref_tokens if t in hay_tokens)
    return num / denom


#: A candidate prepared for resolution: (node id, searchable text, normalised path, basename, token set).
#: Built once by :func:`prepare_candidates` and reused across every :func:`resolve_prepared` call.
_CandRow = tuple[str, str, str, str, frozenset[str]]


def prepare_candidates(candidates: dict[str, str]) -> list[_CandRow]:
    """Precompute the per-candidate derivations the resolution ladder needs — normalised path, basename,
    and fuzzy token set — ONCE, so a batch of :func:`resolve_prepared` calls over the same candidate set
    (the behavior-linker's whole edge/node sweep) is O(refs x candidates), not O(refs x candidates x
    tokenise). The token set mirrors the old fuzzy haystack ``f"{text} {cid}"``."""
    rows: list[_CandRow] = []
    for cid, text in candidates.items():
        cpath = _clean_path(text)
        rows.append(
            (cid, text, cpath, posixpath.basename(cpath), frozenset(_tokens(f"{text} {cid}")))
        )
    return rows


def resolve_prepared(ref: str, rows: list[_CandRow], *, referrer_dir: str = "") -> Match:
    """Resolve one outbound reference against a PRE-BUILT candidate index (see :func:`prepare_candidates`).

    Same exact → path → basename → fuzzy ladder, iteration order, and score bands as :func:`resolve_ref`
    — only the redundant per-call tokenisation is hoisted out. The ref is tokenised at most once (and only
    if a deterministic rung misses)."""
    norm_ref = ref.strip().replace("\\", "/")
    if not norm_ref or not rows:
        return _UNRESOLVED

    ref_clean = _clean_path(norm_ref.split("#", 1)[0].split("?", 1)[0])

    # 1) exact — the ref literally names a node id or equals a member path. Certain.
    for cid, text, cpath, _cbase, _hay in rows:
        if norm_ref == cid or (ref_clean and ref_clean == cpath) or norm_ref == text.strip():
            return Match(target_id=cid, how="exact", score=1.0)

    # An external URL / anchor / pseudo-URL that did not match a registered endpoint exactly IS the
    # boundary — it is not token-matched against local files (that is the CHARON false-positive trap).
    local = _resolve_local(ref, referrer_dir)
    if local is None:
        return _UNRESOLVED

    # 2) path — resolved relative to the referrer's directory, does it land on a member path?
    for cid, _text, cpath, _cbase, _hay in rows:
        if cpath and local == cpath:
            return Match(target_id=cid, how="path", score=0.9)

    # 3) basename — the filename alone names a member. Unique → take it; collision → best-ranked wins
    #    and the rest are surfaced as alternatives so the caller can track the ambiguity.
    rbase = posixpath.basename(local)
    if rbase:
        shared = [(cid, hay) for cid, _t, _cp, cbase, hay in rows if cbase == rbase]
        if len(shared) == 1:
            return Match(target_id=shared[0][0], how="basename", score=0.75)
        if len(shared) > 1:
            ref_tokens = set(_tokens(ref))
            denom = sum(_weight(t) for t in ref_tokens)
            ranked = sorted(shared, key=lambda ch: (-_fuzzy(ref_tokens, denom, ch[1]), ch[0]))
            return Match(
                target_id=ranked[0][0],
                how="basename",
                score=0.75,
                alternatives=[cid for cid, _h in ranked[1:]],
            )

    # 4) fuzzy — no name lined up; rank by boilerplate-penalised token overlap and take the best, but
    #    only if it clears the floor (otherwise the overlap is coincidence → the ref is external).
    ref_tokens = set(_tokens(ref))
    denom = sum(_weight(t) for t in ref_tokens)
    best_id, best_raw = "", 0.0
    for cid, _text, _cpath, _cbase, hay in rows:
        raw = _fuzzy(ref_tokens, denom, hay)
        if raw > best_raw:
            best_id, best_raw = cid, raw
    if best_id and best_raw >= _FUZZY_FLOOR:
        return Match(target_id=best_id, how="fuzzy", score=min(best_raw, _FUZZY_CAP))

    # 5) unresolved — the ref points past the bundle's edge. A fact about the work, not a failure.
    return _UNRESOLVED


def resolve_ref(ref: str, candidates: dict[str, str], *, referrer_dir: str = "") -> Match:
    """Resolve one outbound reference string to a registered node id — the name-based cross-format join.

    ``candidates`` maps a node id → its searchable text (its member path / label / summary). Walks the
    exact → path → basename → fuzzy ladder and returns on the FIRST rung that fires; a miss all the way
    down is an :attr:`Match.how` == ``"unresolved"`` (the external boundary), never an exception. See the
    module docstring for the doctrine behind each rung and the score bands.

    Convenience wrapper for a SINGLE resolution: it builds the candidate index inline. To resolve many
    refs against the same candidate set, call :func:`prepare_candidates` once and reuse
    :func:`resolve_prepared` — that is the O(refs x candidates) path the behavior-linker takes.
    """
    if not ref.strip() or not candidates:
        return _UNRESOLVED
    return resolve_prepared(ref, prepare_candidates(candidates), referrer_dir=referrer_dir)


__all__ = ["BOILERPLATE", "Match", "prepare_candidates", "resolve_prepared", "resolve_ref"]
