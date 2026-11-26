"""The analyst tool set — the ~16 tools the pydantic-ai agent drives, split by concern out of the
former inline closures in ``run_investigation`` (module-split P1).

Each tool is a plain module-level function taking ``ctx: RunContext[InvestigationDeps]`` (the context
that replaces the old closure capture). :func:`register` binds them onto a live agent, preserving the
EXACT tool names, signatures, docstrings and registration order the LLM used to see."""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import logging
from collections.abc import Callable
from typing import Any

from autopsy.ai.investigate.deps import KEEP_LAST_TOOL_TURNS
from autopsy.ai.investigate.tools import (
    accumulator,
    archive,
    extraction,
    graph,
    hitl,
    identity,
    navigation,
)

# Tool modules whose ``RunContext`` forward-ref must resolve at registration time.
_TOOL_MODULES = (navigation, graph, accumulator, hitl, archive, extraction, identity)

# Registration order MUST match the original nested-closure order (this IS the agent's tool surface).
_TOOLS = (
    navigation.list_tree,
    navigation.grep_sources,
    navigation.read_slice,
    graph.entry_candidates,
    graph.top_by_rank,
    graph.get_node,
    graph.neighbors,
    accumulator.think,
    accumulator.note_finding,
    accumulator.record_endpoint,
    accumulator.record_unknown,
    accumulator.resolve_unknown,
    hitl.ask_researcher,
    hitl.check_messages,
    archive.check_archive,
    archive.resolve_archive,
    extraction.unpack,
    extraction.deep_read,
    identity.research_identity,
)


#: Tools a repeat never short-circuits: the reflective ones and the researcher channel (asking
#: again, or polling for a reply, is the point of calling them).
_NO_REPEAT_GUARD = frozenset({accumulator.think, hitl.ask_researcher, hitl.check_messages})


#: Short-circuited identical repeats IN A ROW (no call that delivered evidence between them) after
#: which the session ends. A running total ended a working session after eight repeats spread over
#: half an hour (2026-10-13, a CD-ROM run cut off mid-read).
_MAX_SHORT_CIRCUITS = 8
#: Arguments that only move a window over the same target (see ``repeat_guard``).
_PAGING = frozenset({"start_line", "max_bytes", "max_entries", "max_hits", "offset", "limit"})
_log = logging.getLogger("autopsy.ai.investigate")


def _digest(x: object) -> str:
    return hashlib.sha1(json.dumps(x, sort_keys=True, default=str).encode()).hexdigest()


def repeat_guard(fn: Callable[..., Any]) -> Callable[..., Any]:
    """``fn`` with identical repeats short-circuited: the same call (tool + arguments) that returns
    the same result as last time gets a short note instead of the result again — measured: an
    analyst unpacked one Flash movie four times, each "0 new finding(s)". The call still runs (a
    changed workspace still shows), only an unchanged answer is folded."""

    def settle(ctx: Any, args: tuple[Any, ...], kwargs: dict[str, Any], result: Any) -> Any:
        # Paging arguments are not part of the call's identity: the same file read at another
        # offset that returns the same content IS a repeat (2026-11-03: one cast read 18 times).
        key = _digest([fn.__name__, args, {k: v for k, v in kwargs.items() if k not in _PAGING}])
        digest = _digest(result)
        deps = ctx.deps
        prev = deps.call_results.get(key)
        # Fold only while the model can still SEE the earlier result: tool returns older than the
        # history window are stubbed (``_trim_tool_history``), and "use that result" over a stub
        # sent the model back for it, forever (2026-10-13: entry candidates re-called 8x, session
        # forced to finalize). Tool calls since are a safe proxy: every turn makes at least one.
        if prev is None or prev[0] != digest or deps.tool_calls - prev[2] > KEEP_LAST_TOOL_TURNS:
            deps.call_results[key] = (digest, 1, deps.tool_calls)
            deps.short_circuited = 0  # the streak is over: this call delivered evidence
            return result
        n = prev[1] + 1
        deps.call_results[key] = (digest, n, prev[2])
        deps.short_circuited += 1
        if deps.short_circuited >= _MAX_SHORT_CIRCUITS and not deps.force_finalize:
            # repeats that change nothing are the model stuck, not working: end the session and
            # compose the report from the evidence gathered (the loop breaks on force_finalize)
            _log.warning(
                "investigate: %d identical repeated calls short-circuited — finalizing the session",
                deps.short_circuited,
            )
            deps.force_finalize = True
        # The exit is named: the stuck model announced "let me produce the final result" and then
        # re-issued the same no-argument lookup — "take a different step" never told it how to stop.
        return {
            "status": "repeat",
            "note": f"identical {fn.__name__} call, identical result ({n}x in a row): nothing "
            "changed since your last call and its result is still above — use it and take a "
            "different step, or, if your picture is coherent, end the session now by calling "
            "final_result with your report",
        }

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def guarded_async(ctx: Any, *args: Any, **kwargs: Any) -> Any:
            return settle(ctx, args, kwargs, await fn(ctx, *args, **kwargs))

        return guarded_async

    @functools.wraps(fn)
    def guarded(ctx: Any, *args: Any, **kwargs: Any) -> Any:
        return settle(ctx, args, kwargs, fn(ctx, *args, **kwargs))

    return guarded


def register(agent: Any, *, identity_research: bool = True) -> None:
    """Bind the analyst tool set onto ``agent`` — identical names/signatures/docstrings/order to the
    former inline ``@agent.tool`` closures.

    ``RunContext`` is injected into each tool module's namespace here so the lazy
    ``from __future__ import annotations`` forward-ref in every tool signature resolves when pydantic-ai
    builds each schema — the exact move the monolith made with ``globals()["RunContext"] = RunContext``.
    This keeps the tool modules framework-free at import (``pydantic_ai`` is only touched at runtime,
    inside ``run_investigation``)."""
    from pydantic_ai import RunContext  # noqa: TID251

    for mod in _TOOL_MODULES:
        mod.RunContext = RunContext  # type: ignore[attr-defined]
    for fn in _TOOLS:
        if fn is identity.research_identity and not identity_research:
            continue  # external research off (config or this job): the tool does not exist
        agent.tool(fn if fn in _NO_REPEAT_GUARD else repeat_guard(fn))
