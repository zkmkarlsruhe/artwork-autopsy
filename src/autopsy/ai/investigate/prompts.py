"""Prompt assembly + the pydantic-ai history processors (tool-name repair, context trimming).

Split out of the former monolithic ``investigate.py`` (module-split P1). The history processors here
are plain callables over a message list (they touch only ``getattr`` shapes, never ``pydantic_ai``
types), so this module stays framework-free."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

from autopsy.ai.investigate.deps import InvestigationDeps, _scrub_text
from autopsy.ai.investigate.leads import _deterministic_leads, _tree_summary
from autopsy.ai.pydanticai import _bounded_digest, _load_playbook, _load_prompt
from autopsy.domain.model import IntakeReport

_MAX_PRIOR_CHARS = 8_000


def _user_prompt(kb: IntakeReport, deps: InvestigationDeps) -> str:
    prior = ""
    if kb.investigation is not None:
        prior_json = kb.investigation.model_dump_json(exclude={"findings", "notes"})
        prior = (
            "\n\nPRIOR SESSION REPORT (extend/correct it — do NOT restart blind; its unknowns "
            "and unexplored list are your first leads):\n" + prior_json[:_MAX_PRIOR_CHARS]
        )
    return _scrub_text(
        f"Artwork bundle: {kb.source.filename}\n\n"
        f"DETERMINISTIC LEADS:\n{_deterministic_leads(kb)}\n\n"
        f"EVIDENCE WORKSPACE (roots are the jail; cite as label:path:line):\n"
        f"{_tree_summary(deps)}\n\n"
        f"KB DIGEST (accumulated deterministic facts):\n{_bounded_digest(kb)}"
        f"{prior}\n\nBegin the investigation."
    )


def _system_prompt(name: str = "investigate") -> str:
    return _load_prompt(name) + "\n\nApproach playbook (priors):\n" + _load_playbook()


def _repair_tool_names(valid: set[str]) -> Callable[[list], list]:
    """A pydantic-ai ``ProcessHistory`` processor that repairs a malformed tool name a flaky model
    baked into the message history — observed: a leading space, ``" neighbors"`` (gwdg-mistral) —
    which the provider then 400s on for the rest of the session, killing an otherwise-good run.
    Drops all whitespace (real tool names have none) and snaps case-insensitively to ``valid``; an
    unknown name falls back to a plain strip so it at least passes provider validation. Mutates the
    parts in place (they are mutable), so the call both validates AND resolves to the real tool — the
    session survives instead of dying and retrying from an empty partial."""

    def _fix(name: str) -> str:
        collapsed = "".join(name.split())
        if collapsed in valid:
            return collapsed
        low = collapsed.lower()
        for v in valid:
            if v.lower() == low:
                return v
        return name.strip() or name

    def _process(messages: list) -> list:
        for message in messages:
            for part in getattr(message, "parts", ()):
                tn = getattr(part, "tool_name", None)
                if isinstance(tn, str) and tn:
                    fixed = _fix(tn)
                    if fixed != tn:
                        with contextlib.suppress(Exception):
                            part.tool_name = fixed
        return messages

    return _process


_STUB_PREFIX = "[elided old tool result: "


def _trim_tool_history(keep_last: int) -> Callable[[list], list]:
    """A pydantic-ai ``ProcessHistory`` processor that bounds the analyst's growing context.

    Tool-return payloads (decompiled source, file reads, graph dumps) stay in the message history and
    are re-sent on EVERY subsequent model request — linear growth that pushes long runs past the
    provider's per-minute token cap (measured: ~48k tok/turn at ~turn 50, where Groq 429s and the
    session dies). Keep the last ``keep_last`` model turns' tool results verbatim; replace OLDER ones
    with a one-line stub naming the tool. This is LOSSLESS: the payload is still on disk in the
    workspace, so the analyst re-calls the tool if it genuinely needs old content (it rarely does after
    moving on). Runs before every request; idempotent (already-stubbed parts are left alone) and slides
    the window forward each turn. The system prompt + the initial KB dump are never tool-returns, so the
    stable front stays byte-identical (prefix-cache friendly)."""

    def _process(messages: list) -> list:
        turns = [i for i, m in enumerate(messages) if getattr(m, "kind", None) == "response"]
        if len(turns) <= keep_last:
            return messages  # short run — nothing has fallen out of the recent window yet
        cutoff = turns[-keep_last]  # first message index inside the "keep verbatim" window
        for message in messages[:cutoff]:
            for part in getattr(message, "parts", ()):
                if getattr(part, "part_kind", None) != "tool-return":
                    continue
                content = getattr(part, "content", None)
                if isinstance(content, str) and content.startswith(_STUB_PREFIX):
                    continue  # already stubbed
                with contextlib.suppress(Exception):
                    part.content = (
                        f"{_STUB_PREFIX}{getattr(part, 'tool_name', '?')} — re-call if needed]"
                    )
        return messages

    return _process


def _finalize_prompt(kb: IntakeReport, deps: InvestigationDeps, explorer_out: Any | None) -> str:
    """The evidence DOSSIER handed to the finalizer — everything the explorer gathered, so the verdict
    is SYNTHESIZED from facts rather than re-derived. Endpoints are not re-listed (they live in
    ``recorded_endpoints``; the finalizer leaves ``endpoints`` empty and ``_merged_endpoints`` folds
    them in)."""
    parts = [
        f"Artwork bundle: {kb.source.filename}",
        f"DETERMINISTIC LEADS:\n{_deterministic_leads(kb)}",
        f"KB DIGEST (accumulated deterministic facts):\n{_bounded_digest(kb)}",
    ]
    if deps.notes:
        noted = [
            f"- [{n.get('kind', 'note')}] {str(n.get('summary', ''))[:300]} ({n.get('citation', '')})"
            for n in deps.notes[:120]
        ]
        parts.append("ANALYST NOTES (findings gathered during exploration):\n" + "\n".join(noted))
    if deps.recorded_endpoints:
        eps = [f"- {e.value} [{e.origin}] {e.purpose[:120]}" for e in deps.recorded_endpoints[:80]]
        parts.append(
            f"RECORDED ENDPOINTS ({len(deps.recorded_endpoints)} — already captured; leave "
            "final_result.endpoints EMPTY):\n" + "\n".join(eps)
        )
    if explorer_out is not None:
        with contextlib.suppress(Exception):
            draft = explorer_out.model_dump_json(exclude={"endpoints"})[:_MAX_PRIOR_CHARS]
            parts.append(
                "EXPLORER DRAFT VERDICT (a starting point — correct + complete it):\n" + draft
            )
    parts.append("Now synthesize the DEFINITIVE structured verdict from this evidence.")
    return _scrub_text("\n\n".join(parts))
