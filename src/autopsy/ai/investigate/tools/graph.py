"""The run-graph tools — thin wrappers over the SHARED ``graph_nav`` accessors.

Split out of the former monolithic ``investigate.py`` (module-split P1). The accessors are the
closure the graph tools formerly captured; they now live on ``deps.graph_accessors`` (bound once in
``run_investigation``), so these tools are plain module-level functions. ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from autopsy.ai.investigate.deps import InvestigationDeps, _scrub_text
from autopsy.ai.investigate.tools.accumulator import (
    _attach_guidance,
    _checkpoint,
    _untrusted,
)

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_MAX_TOOL_RESULT = 6000  # chars of any one JSON-ish tool payload


def _graph_call(deps: InvestigationDeps, name: str, **kwargs: Any) -> Any:
    fn = deps.graph_accessors.get(name)
    if fn is None:
        return {"error": "no run graph available"}
    result = fn(**kwargs)
    payload = _scrub_text(json.dumps(result, default=str))
    if len(payload) > _MAX_TOOL_RESULT:
        # A sliced JSON string no longer parses — hand the model the truncated TEXT, never
        # json.loads it (crashes on any big graph result).
        return {"truncated_json": payload[:_MAX_TOOL_RESULT]}
    return json.loads(payload)


def entry_candidates(ctx: RunContext[InvestigationDeps]) -> Any:
    """Deterministically-scored ranked entry candidates with per-signal provenance."""
    _checkpoint(ctx.deps, "graph: entry candidates")
    accessors = ctx.deps.graph_accessors
    result = accessors["entry_candidates"]() if accessors else {"error": "no run graph"}
    return _untrusted(_attach_guidance(ctx.deps, result))


def top_by_rank(ctx: RunContext[InvestigationDeps], k: int = 10) -> Any:
    """Top run-graph components by PageRank."""
    _checkpoint(ctx.deps, f"graph: top {k} by rank")
    return _untrusted(
        _attach_guidance(ctx.deps, _graph_call(ctx.deps, "top_by_rank", k=min(int(k or 10), 25)))
    )


def get_node(ctx: RunContext[InvestigationDeps], id: str) -> Any:
    """Deterministic facts for one run-graph node id."""
    _checkpoint(ctx.deps, f"graph: node {str(id)[:100]}")
    return _untrusted(_attach_guidance(ctx.deps, _graph_call(ctx.deps, "get_node", id=id)))


def neighbors(ctx: RunContext[InvestigationDeps], id: str, direction: str = "both") -> Any:
    """Graph edges in/out of a node (imports/reads/entry-of/connects)."""
    _checkpoint(ctx.deps, f"graph: {direction} edges of {str(id)[:100]}")
    return _untrusted(
        _attach_guidance(ctx.deps, _graph_call(ctx.deps, "neighbors", id=id, direction=direction))
    )
