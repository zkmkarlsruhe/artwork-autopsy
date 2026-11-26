"""Human-in-the-loop chat tools (``ask_researcher`` / ``check_messages``) — optional; a headless /
CLI / test run with no researcher attached degrades gracefully.

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

import asyncio
import re
from difflib import SequenceMatcher
from typing import TYPE_CHECKING

from autopsy.ai.investigate.deps import _MAX_NOTES, InvestigationDeps, _scrub_text
from autopsy.ai.investigate.tools.accumulator import (
    _attach_guidance,
    _checkpoint,
    _merge_findings,
)
from autopsy.domain.model import Authority, Confidence, Finding, Layer, blank_text

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251


#: The analyst handing its own job back ("are there any other URLs I should record?", "before I
#: finalize, is there anything else …"): the inventory is the analyst's to make from the files.
_HAND_BACK = re.compile(
    r"\bany (?:other|more|additional|further)\b[^?]{0,120}?\b(?:should|need to|ought to|must)\s+"
    r"(?:record|add|include|capture|check|consider|look at)\b|\bbefore i finali[sz]e\b"
    r"|\b(?:have i|did i) (?:missed|miss|captured|capture|overlooked)\b",
    re.IGNORECASE,
)
_WORD = re.compile(r"[a-z0-9]{3,}")
#: What a question is ABOUT: file names, hosts, dotted identifiers, numbers ("START.DIR",
#: "a.example", "4.6") — two questions about different subjects are different questions.
_SUBJECT = re.compile(r"[\w-]+(?:\.[\w-]+)+|\b\d+\b")


def _same_question(a: str, b: str) -> bool:
    """Near-identical questions: the same text give or take a few words."""
    x, y = a.casefold(), b.casefold()
    if set(_SUBJECT.findall(x)) != set(_SUBJECT.findall(y)):
        return False
    wa, wb = set(_WORD.findall(x)), set(_WORD.findall(y))
    jaccard = len(wa & wb) / len(wa | wb) if wa | wb else 0.0
    return jaccard >= 0.6 or SequenceMatcher(None, x[:600], y[:600]).ratio() >= 0.75


def _asked_before(deps: InvestigationDeps, q: str) -> tuple[bool, str | None]:
    """Whether this job already put (nearly) ``q`` to the researcher, and the answer it got (``None``
    when it went unanswered). Answers survive across sessions as ``researcher-answer`` findings;
    this session's unanswered questions as notes."""
    for f in deps.kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        if f.kind == "researcher-answer" and _same_question(str(d.get("question") or ""), q):
            return True, str(d.get("answer") or "")
    for n in deps.notes:
        if n.get("kind") == "question" and _same_question(str(n.get("summary") or ""), q):
            return True, None
    return False, None


_DECIDE = (
    "decide it yourself from the files; what the files cannot settle, record as 'undetermined' "
    "with the evidence for each side — do not ask again"
)


async def ask_researcher(
    ctx: RunContext[InvestigationDeps], question: str, context: str = ""
) -> dict:
    """Ask the HUMAN researcher a question and WAIT for the answer. Use SPARINGLY, only when a
    human plausibly knows something you cannot derive from the evidence — provenance the files
    don't carry (which of several launchers is the real work, what a dead endpoint used to
    serve, whether a bundled installer IS the artwork), or a judgment call you're stuck on.
    The researcher is a conservator who may know this work; treat their answer as
    high-authority. Returns {"answer": <text>} or, if no researcher is reachable / they skip,
    {"answer": null} — then decide on your best judgment and FLAG it as an unknown."""
    if blank_text(question):  # a null question (str(None) == "None") is never put to a human
        return {"error": "empty question — ask something concrete, or proceed without asking"}
    q = str(question).strip()
    if _HAND_BACK.search(q):
        return {
            "error": "the inventory is yours: the researcher knows provenance, not what the files "
            "hold — " + _DECIDE
        }
    asked, prior = _asked_before(ctx.deps, q)
    if asked:  # answered (even "unknown") or unanswered: asking again yields nothing new
        return {"answer": prior or None, "note": "already asked in this job — " + _DECIDE}
    _checkpoint(ctx.deps, f"ask_researcher: {q[:80]}")
    # Record the question immediately — a death mid-wait must not lose that we asked.
    if len(ctx.deps.notes) < _MAX_NOTES:
        ctx.deps.notes.append({"kind": "question", "summary": q[:400], "citation": "researcher"})
    if ctx.deps.ask is None:
        return {
            "answer": None,
            "note": "no researcher is attached — decide on your best judgment and flag it as an unknown if it matters",
        }
    prompt = _scrub_text(q if not context else f"{q}\n\ncontext: {context.strip()[:600]}")
    # BLOCKING poll of the store — off the event loop so the heartbeat + cancel stay live.
    answer = await asyncio.to_thread(ctx.deps.ask, prompt)
    # A cancel that arrived DURING the wait comes back as answer=None (the ask unblocks on it);
    # re-run the checkpoint so it raises → graceful partial, exactly like a cancel between any
    # two tools. Without this the agent could finalize on this turn and slip the researcher's stop.
    _checkpoint(ctx.deps, "ask_researcher: resumed")
    if answer is None:
        return {
            "answer": None,
            "note": "the researcher did not answer (skipped, unavailable, or the run was cancelled) — proceed and flag as an unknown",
        }
    answer = _scrub_text(str(answer))
    if len(ctx.deps.notes) < _MAX_NOTES:
        ctx.deps.notes.append(
            {
                "kind": "note",
                "summary": f"researcher answered '{q[:80]}': {answer[:300]}",
                "citation": "researcher",
            }
        )
    # A note is a session artefact; this answer is EVIDENCE. The tool's own contract tells the
    # model to "treat their answer as high-authority", and until this fold that promise had no
    # backing in the data model — the answer never became a Finding, so it carried no authority,
    # entered no precedence comparison, and reached neither the narrator nor the report. Same
    # break as the intake context had (see domain.context).
    _merge_findings(
        ctx.deps.kb,
        [
            Finding(
                kind="researcher-answer",
                layer=Layer.GUEST,
                summary=f"researcher on '{q[:120]}': {answer[:400]}",
                detail={"question": q, "answer": answer},
                evidence="answered by the researcher in the job chat",
                source_tool="ask_researcher (human-in-the-loop)",
                confidence=Confidence.MEDIUM,
                authority=Authority.HUMAN,
            )
        ],
    )
    return _attach_guidance(ctx.deps, {"answer": answer})


def check_messages(ctx: RunContext[InvestigationDeps]) -> dict:
    """Read any UNSOLICITED guidance the researcher has sent (they can chime in at any time,
    without you asking). Call this when you pause to decide what to explore next — the
    researcher may be steering you away from a runtime dead-end or toward the real artwork.
    Guidance also rides on other tool results, so this is just the explicit check."""
    # progress=False: reading messages yields no evidence — a check_messages-only loop is non-progress.
    _checkpoint(ctx.deps, "check_messages", progress=False)
    msgs = list(ctx.deps.pending_guidance)
    ctx.deps.pending_guidance.clear()
    # Route through _attach_guidance so the per-window stall self-check reaches this path too (it
    # otherwise never fires when the model loops purely on check_messages/think).
    if not msgs:
        return _attach_guidance(ctx.deps, {"guidance": [], "note": "no new researcher guidance"})
    return _attach_guidance(ctx.deps, {"guidance": msgs})
