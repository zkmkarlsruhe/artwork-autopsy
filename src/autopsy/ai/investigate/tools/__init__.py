"""The analyst tool set — the ~16 tools the pydantic-ai agent drives, split by concern out of the
former inline closures in ``run_investigation`` (module-split P1).

Each tool is a plain module-level function taking ``ctx: RunContext[InvestigationDeps]`` (the context
that replaces the old closure capture). :func:`register` binds them onto a live agent, preserving the
EXACT tool names, signatures, docstrings and registration order the LLM used to see."""

from __future__ import annotations

from typing import Any

from autopsy.ai.investigate.tools import (
    accumulator,
    archive,
    extraction,
    graph,
    hitl,
    navigation,
)

# Tool modules whose ``RunContext`` forward-ref must resolve at registration time.
_TOOL_MODULES = (navigation, graph, accumulator, hitl, archive, extraction)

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
    hitl.ask_researcher,
    hitl.check_messages,
    archive.check_archive,
    archive.resolve_archive,
    extraction.unpack,
    extraction.deep_read,
)


def register(agent: Any) -> None:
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
        agent.tool(fn)
