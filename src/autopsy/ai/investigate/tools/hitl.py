"""Human-in-the-loop chat tools (``ask_researcher`` / ``check_messages``) — optional; a headless /
CLI / test run with no researcher attached degrades gracefully.

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from autopsy.ai.investigate.deps import _MAX_NOTES, InvestigationDeps, _scrub_text
from autopsy.ai.investigate.tools.accumulator import _attach_guidance, _checkpoint

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251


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
    q = str(question).strip()
    if not q:
        return {"error": "empty question"}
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
