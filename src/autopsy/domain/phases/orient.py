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

import asyncio
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from autopsy.domain.enums import Authority, authority_rank
from autopsy.domain.model import Confidence, EntryPoint, Layer, Note
from autopsy.domain.scoping import BundlePortrait, BundleVerdict, build_bundle_portrait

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


#: Files that launch what their directory holds (an extension's manifest, a site's index page), in
#: order of preference — how a DIRECTORY the judge named as the entry resolves to a file.
_LAUNCH_NAMES = ("manifest.json", "install.rdf", "index.html", "index.htm")


def _resolve_entry_file(path: str, members: list[str], portrait: BundlePortrait) -> str:
    """The FILE an entry ``path`` stands for: the path itself when it is a member; for a directory
    (``…/Contents/MacOS/``, ``extension/``) the first non-installer executable of the portrait inside
    it, else its shallowest launch file (:data:`_LAUNCH_NAMES`); ``""`` when nothing fits. An entry
    point is a file — a directory there left dispatch and the analyst with nothing to start from."""
    if path in members:
        return path
    prefix = path.rstrip("/") + "/"
    if prefix == "/":
        return ""
    exes = [
        e.path
        for e in portrait.executables
        if e.path.startswith(prefix) and e.kind == "exe" and not e.name_says_installer
    ]
    launch = [
        m for m in members if m.startswith(prefix) and m.rsplit("/", 1)[-1].lower() in _LAUNCH_NAMES
    ]

    def rank(m: str) -> tuple[int, int]:  # shallowest first; an executable before a launch file
        name = m.rsplit("/", 1)[-1].lower()
        return m.count("/"), (_LAUNCH_NAMES.index(name) + 1) if name in _LAUNCH_NAMES else 0

    return min(exes + launch, key=rank, default="")


def _deterministic_candidates(kb: IntakeReport, portrait: BundlePortrait) -> list[str]:
    """Entry candidates the extraction itself produced: the entry tool's undecided ``entry-candidates``
    rows, then the portrait's executables that are no installer."""
    out: list[str] = []
    for f in kb.findings:
        if f.kind == "entry-candidates" and isinstance(f.detail, dict):
            for key in ("applications", "stacks"):
                rows = f.detail.get(key)
                out += [
                    str(r["path"])
                    for r in (rows if isinstance(rows, list) else [])
                    if isinstance(r, dict) and r.get("path")
                ]
    out += [e.path for e in portrait.executables if e.kind == "exe" and not e.name_says_installer]
    return out


def _apply_orient_entry(
    kb: IntakeReport, verdict: BundleVerdict, members: list[str], portrait: BundlePortrait
) -> None:
    """Fill ``kb.entry_point`` from the judge's PRIMARY entry — LLM authority, so a deterministic or
    human entry ALWAYS wins (authority precedence, DESIGN §3). Only sets when nothing stronger owns
    it AND the proposed path resolves to a REAL member file (never ship a drifted/hallucinated entry
    path). A directory resolves to the file inside it; when no judged entry resolves, the
    deterministic candidates stand in — the entry is never left empty while one exists."""
    if kb.entry_point is not None and authority_rank(kb.entry_point.authority) >= authority_rank(
        Authority.LLM_FALLBACK
    ):
        return  # a deterministic/human (or prior LLM) entry already stands — never downgrade it
    # A multi-variant work (fullscreen + windowed, or a Mac/Windows pair) is often returned as two
    # `installed-together` entries and NO primary — a true reading, and one that used to leave the
    # phase setting no entry at all, so dispatch had nothing to aim at over a bundle whose entry the
    # judge had in fact identified. Any declared entry is a better anchor than none.
    ordered = sorted(verdict.entry_points, key=lambda e: e.role != "primary")
    path, evidence = "", ""
    for e in ordered:
        if e.path and (path := _resolve_entry_file(e.path, members, portrait)):
            how = "" if path == e.path else f" (named the directory {e.path}; the file in it)"
            evidence = f"orient judge: {e.reason}{how}"
            break
    if not path:
        memberset = set(members)
        path = next((c for c in _deterministic_candidates(kb, portrait) if c in memberset), "")
        named = ", ".join(e.path for e in verdict.entry_points) or "nothing"
        evidence = f"orient judge named {named}; the first deterministic entry candidate stands in"
    if not path:
        return
    kb.entry_point = EntryPoint(
        path=path,
        kind="orient",
        authority=Authority.LLM_FALLBACK,
        evidence=evidence[:300],
        confidence=Confidence.MEDIUM if "judge:" in evidence else Confidence.LOW,
    )
    kb.layers.guest.entry_point = path


def _best_match(member: str, specs: list[str]) -> int:
    """Length of the LONGEST spec that covers ``member`` (exact, or a ``dir/`` prefix); -1 if none.

    Length stands for SPECIFICITY: ``.../Managed/Assembly-CSharp.dll`` is a more precise statement
    about that file than ``.../Managed/`` is, and when the two sides of the verdict disagree the
    precise one has to win."""
    best = -1
    for spec in specs:
        s = spec.rstrip("/")
        if s and (member == s or member.startswith(s + "/")):
            best = max(best, len(s))
    return best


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

    # SPECIFICITY, not subtraction. A real verdict says both things at once: "``_Data/Managed/`` is
    # the stock runtime bulk" AND "``_Data/Managed/Assembly-CSharp.dll`` is the authored code" —
    # both true, and the second is the more precise statement about that one file. Subtracting the
    # commodity set wholesale dropped the authored assembly and kept ``resources.assets``, i.e. it
    # threw away exactly what this phase exists to protect and kept the bulk instead. (Measured on
    # the live judgment for a real Unity work, not hypothesised.) So each member is decided by the
    # LONGEST spec that covers it; a tie keeps it, because the collapse is the destructive direction.
    keep = {
        m
        for m in members
        if (w := _best_match(m, work)) >= 0 and w >= _best_match(m, verdict.commodity_members)
    }
    keep |= entry_exact  # the entry is the anchor — keep it even if it fell in a commodity prefix
    if len(keep) > _KEEP_CAP:
        keep = {
            m for m in keep if m.rsplit(".", 1)[-1].lower() in _ANCHOR_EXT_SUFFIXES
        } | entry_exact
    return keep


#: The bare suffixes (no dot) of ``_ANCHOR_EXTS`` — for the O(1) cap filter above.
_ANCHOR_EXT_SUFFIXES = frozenset(e.lstrip(".") for e in _ANCHOR_EXTS)


def _unexplained_identity(portrait: BundlePortrait, verdict: BundleVerdict) -> str:
    """The product name an entry/work binary claims for itself, when the judge left it unaddressed.

    The portrait states this as a fact (``ExeJist.self_identifies_as``): this binary's VERSIONINFO
    names a product that is not what the work was delivered as. On a stock engine DLL that is the
    ordinary commodity tell. On the binary the judge just called the WORK it is an unresolved
    question — either the name is a shared authoring engine, and the executable is commodity while
    the work is the data beside it, or it is the studio's own program renamed at build time. Those
    partition the bundle differently and static analysis cannot choose between them.

    Returns the claimed name when the mismatch sits on a judged entry/work binary and the judge did
    not already raise it, else "". Deciding nothing — it only refuses to let a run report high
    confidence over a fact it never addressed, which is the one outcome a conservation report must
    not contain. Measured need: a mid-tier model raised this on 2 of 4 identical runs, and one of
    the silent runs asserted the product name MATCHED."""
    # PREFIX-aware, for the same reason the keep-set is: a verdict names the work as often by
    # directory ("app/") as by exact path, and an exact-membership test simply missed those — a run
    # that listed the work as the folder sailed through at high confidence with the mismatch
    # unaddressed. Commodity wins where it is the more specific statement, so a stock engine DLL
    # under a broad work prefix does not drag the whole judgment into a question.
    work = list(verdict.work_members) + [e.path for e in verdict.entry_points if e.path]
    for exe in portrait.executables:
        claimed = exe.self_identifies_as
        if not claimed:
            continue
        w = _best_match(exe.path, work)
        if w < 0 or w < _best_match(exe.path, verdict.commodity_members):
            continue
        if claimed.lower() in (verdict.question or "").lower():
            return ""  # the judge already asked about this exact name
        return claimed
    return ""


async def _orient_phase(
    kb: IntakeReport,
    workspace: Path,
    members: list[str],
    *,
    reasoner: Reasoner,
    on_activity: Callable[[str], None] | None = None,
    ask: Callable[[str], str | None] | None = None,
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
    # ASK, when the judge says the bytes are not enough (design note §4: flag, never guess
    # destructively). This is the whole point of the researcher gate — the field standard is a HUMAN
    # curator declaring the work when the delivery is ambiguous, and the question here is a sharp
    # one ("is that product name a shared engine, or this studio's own program renamed?") that a
    # curator can answer in a sentence and no amount of static analysis can.
    #
    # The answer goes back through the JUDGE rather than being applied by this phase: the human
    # supplies knowledge, the judge re-reads the portrait against it. ``ask`` blocks (bounded, see
    # the session host) and is only wired where a researcher can actually answer — headless runs get
    # ``None`` and fall through to the note, unchanged.
    # A judged entry/work binary that self-identifies as a DIFFERENT product is an open question by
    # construction, whether or not the judge thought to raise it — see _unexplained_identity.
    if claimed := _unexplained_identity(portrait, verdict):
        verdict = replace(
            verdict,
            need_researcher=True,
            question=verdict.question
            or (
                f"The executable(s) named as the work self-identify as {claimed!r}, which is not "
                f"what this work was delivered as. Is that a shared authoring engine used across "
                f"several works — in which case the executable is commodity and the work is the "
                f"data beside it — or this studio's own program renamed at build time?"
            ),
            # A run must not report HIGH confidence over an identity it never explained.
            confidence="medium" if verdict.confidence == "high" else verdict.confidence,
        )
        kb.phase_trace.append(
            f"orient: unexplained identity — binaries named as the work call themselves {claimed!r}"
        )

    answer: str | None = None
    if verdict.need_researcher and verdict.question and ask is not None:
        if on_activity is not None:
            on_activity("orient: asking the researcher")
        kb.phase_trace.append(f"orient: asking the researcher — {verdict.question[:160]}")
        answer = await asyncio.to_thread(ask, verdict.question)
        if answer:
            kb.notes.append(
                Note(
                    kind="orient-answer",
                    layer=Layer.GUEST,
                    note=answer[:2000],
                    evidence=f"researcher answered: {verdict.question}"[:300],
                )
            )
            second = await reasoner.orient_bundle(portrait, kb, answer)
            if second is not None:
                verdict = second
                kb.phase_trace.append(
                    f"orient: re-judged with the researcher's answer; confidence={verdict.confidence}"
                )
    _apply_orient_entry(kb, verdict, members, portrait)
    # Whether or not anyone answered, the open question rides into the report as a tagged Note — it
    # is the record of what the analysis could not decide from the bytes, which is a finding in its
    # own right for a conservation report.
    if verdict.need_researcher and verdict.question and not answer:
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
