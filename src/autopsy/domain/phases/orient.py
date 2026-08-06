"""Orientation phase — the entry-point / work-vs-commodity judgment, run right after static-1
extraction and BEFORE the scope collapse (docs/design/entry-point-and-commodity-scoping.md §5).

Deterministic EXTRACTS the bundle portrait (tree + per-executable metadata that ``binary_parse``
already folded into ``kb.findings``); the ORIENT judge (``Reasoner.orient_bundle``, the max-thinker)
JUDGES the entry point(s) + the work-vs-commodity partition. This is the automated stand-in for the
curator declaration the preservation field defers to.

The judge is GATED: a lone/clear entry needs no LLM (the deterministic entry-point tool already
resolved it), so the max-thinker call is spent only on genuine ambiguity — more than one executable,
which is exactly the artwork-interleaved-with-runtime / multi-exe case. The verdict is a PROPOSAL:
this phase applies only the non-destructive part (fill the entry point at LLM authority, never
overriding a deterministic one) and RETURNS the verdict so the caller can feed the anchor-aware
collapse + the researcher gate.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from autopsy.domain.enums import Authority, authority_rank
from autopsy.domain.model import Confidence, EntryPoint, Layer, Note
from autopsy.domain.scoping import BundleVerdict, build_bundle_portrait

if TYPE_CHECKING:
    from pathlib import Path

    from autopsy.domain.model import IntakeReport
    from autopsy.domain.ports import Reasoner

#: Executable extensions that stay kept even when a broad work PREFIX is capped (the dispatch +
#: code-semantics anchors — the launcher + the authored assembly; bulk asset files re-collapse).
_ANCHOR_EXTS = frozenset({".exe", ".dll", ".ocx"})
#: Backstop cap on the anchor keep-set. A judge that returns a directory PREFIX as a work member
#: (``Game_Data/``) would otherwise re-keep thousands of asset files + stock DLLs the collapse exists
#: to subtract; past this, keep only the executables + the exact entry, so scale stays bounded.
_KEEP_CAP = 200


def _apply_orient_entry(kb: IntakeReport, verdict: BundleVerdict, members: set[str]) -> None:
    """Fill ``kb.entry_point`` from the judge's PRIMARY entry — LLM authority, so a deterministic or
    human entry ALWAYS wins (authority precedence, DESIGN §3). Only sets when nothing stronger owns
    it AND the proposed path is a REAL member (never ship a drifted/hallucinated entry path)."""
    primary = next((e for e in verdict.entry_points if e.role == "primary"), None)
    if primary is None or not primary.path or primary.path not in members:
        return  # no primary / a non-member path (drift or hallucination) — never set it
    if kb.entry_point is not None and authority_rank(kb.entry_point.authority) >= authority_rank(
        Authority.LLM_FALLBACK
    ):
        return  # a deterministic/human (or prior LLM) entry already stands — never downgrade it
    kb.entry_point = EntryPoint(
        path=primary.path,
        kind="orient",
        authority=Authority.LLM_FALLBACK,
        evidence=f"orient judge: {primary.reason}"[:300],
        confidence=Confidence.MEDIUM,
    )
    kb.layers.guest.entry_point = primary.path


def _match_members(members: list[str], specs: list[str]) -> set[str]:
    """Members that equal, or live under, any non-empty spec (exact or ``dir/`` PREFIX)."""
    clean = [s.rstrip("/") for s in specs if s]
    out: set[str] = set()
    for m in members:
        if any(m == s or m.startswith(s + "/") for s in clean):
            out.add(m)
    return out


def orient_keep_members(
    members: list[str], entry_point: object, verdict: BundleVerdict
) -> set[str]:
    """The members to KEEP through the opaque-subtree collapse — the artwork's own anchor: the entry
    point + every judged WORK member — so a Unity build's launcher + ``Assembly-CSharp.dll`` stay
    visible for dispatch/code-semantics while the runtime-dense ``Build/`` tree collapses to one node.

    Guards two ways so the collapse/scale guarantee holds even on a loose verdict: (1) the judge's OWN
    ``commodity_members`` win over a broad work PREFIX — a member the judge named commodity (a stock
    ``UnityEngine.*.dll`` under ``Game_Data/``) is never re-kept; (2) a backstop cap — if a directory-
    prefix work member still pulls in more than ``_KEEP_CAP`` members (thousands of assets), keep only
    the executables + the exact entry (the real anchors), so the bulk re-collapses. Entry paths are
    matched exactly (a member set); a work member may be exact or a ``dir/`` prefix."""
    ep_path = getattr(entry_point, "path", None)
    work = list(verdict.work_members) + [e.path for e in verdict.entry_points if e.path]
    if isinstance(ep_path, str) and ep_path:
        work.append(ep_path)
    memberset = set(members)
    entry_exact = {e.path for e in verdict.entry_points if e.path in memberset}
    if isinstance(ep_path, str) and ep_path in memberset:
        entry_exact.add(ep_path)

    keep = _match_members(members, work) - _match_members(members, verdict.commodity_members)
    keep |= entry_exact  # the entry is the anchor — keep it even if it fell in a commodity prefix
    if len(keep) > _KEEP_CAP:
        keep = {
            m for m in keep if m.rsplit(".", 1)[-1].lower() in _ANCHOR_EXT_SUFFIXES
        } | entry_exact
    return keep


#: The bare suffixes (no dot) of ``_ANCHOR_EXTS`` — for the O(1) cap filter above.
_ANCHOR_EXT_SUFFIXES = frozenset(e.lstrip(".") for e in _ANCHOR_EXTS)


async def _orient_phase(
    kb: IntakeReport,
    workspace: Path,
    members: list[str],
    *,
    reasoner: Reasoner,
    on_activity: Callable[[str], None] | None = None,
) -> BundleVerdict:
    """Build the portrait, gate + run the orient judge, apply the non-destructive part, return the
    verdict. Never raises into the pipeline (the reasoner adapter swallows LLM failures)."""
    portrait = build_bundle_portrait(kb, members)
    # GATE: spend the max-thinker only on ambiguity. A single (or no) executable → the deterministic
    # entry-point tool already owns it; skip the LLM entirely (cost + latency discipline).
    if len(portrait.executables) <= 1:
        kb.phase_trace.append("orient: single/clear entry — deterministic (no judge)")
        return BundleVerdict()
    if on_activity is not None:
        on_activity(f"orient: judging {len(portrait.executables)} executable(s)")
    verdict = await reasoner.orient_bundle(portrait, kb)
    if verdict is None:  # a Reasoner double that inherits the Protocol stub returns None — degrade
        kb.phase_trace.append("orient: no verdict — deterministic fallback")
        return BundleVerdict()
    _apply_orient_entry(kb, verdict, set(members))
    # Surface the judge's open question to the researcher (design note §4: when the bytes are
    # ambiguous, flag — never guess destructively). A tagged Note rides into the report + is the
    # hook the researcher answers (re-submit with an entry hint, or the HITL chat). Kept non-blocking
    # here: the pre-plan researcher gate is the preflight checkpoint; orient only records.
    if verdict.need_researcher and verdict.question:
        kb.notes.append(
            Note(
                kind="orient-question",
                layer=Layer.GUEST,
                note=verdict.question,
                evidence=f"orient confidence={verdict.confidence}",
            )
        )
    entry = ", ".join(e.path for e in verdict.entry_points) or "none"
    kb.phase_trace.append(
        f"orient: entry={entry}; {len(verdict.work_members)} work / "
        f"{len(verdict.commodity_members)} commodity member(s); confidence={verdict.confidence}"
        + ("; needs researcher" if verdict.need_researcher else "")
    )
    return verdict
