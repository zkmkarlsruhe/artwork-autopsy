"""The agentic investigator — ONE analyst session over the evidence workspace.

Implements ``Reasoner.investigate`` (agentic-investigation-design.md): a pydantic-ai tool-loop
agent that navigates what the deterministic tools already extracted (the unpacked member tree +
the deep readers' persisted output under ``analysis/<runtime>/<artifact>/``), judges it, and
returns a grounded :class:`~autopsy.domain.model.InvestigationReport` — the artwork's crucial
parts mapped, every network endpoint judged generically, unknowns flagged, and what was
deliberately left unexplored listed. It supersedes the one-shot ``opine_network`` judge and the
separate graph-nav ``identify`` verdict.

Doctrine anchors:
  * DETERMINISTIC TOOLS EXTRACT, THE LLM JUDGES — the navigation tools are READ-ONLY and
    path-jailed to the workspace roots; the two extraction tools (``unpack`` / ``deep_read``)
    invoke ONLY existing deterministic module code paths on jail-validated member paths (no
    shell, no model-supplied commands). Nothing here is ever set-fitting to one artwork.
  * GRACEFUL PARTIAL — ``note_finding`` accumulates findings as the agent works; ANY stop
    (researcher cancel, gateway death, tool explosion) composes a partial report from the
    accumulated notes instead of returning nothing.
  * NO CAPS — no step cap and no default time cap: a work with 300 endpoints must review 300, and
    any fixed bound would starve it (a missed endpoint = an unrestorable work). The analysis runs
    until the agent judges the picture coherent OR the researcher CANCELS. A per-turn checkpoint
    (``_checkpoint``, in every tool) emits a progress heartbeat so the researcher sees churn and
    honours the cooperative cancel. A deadline is optional runaway-insurance only, off by default.
  * GROUNDING — every citation is validated post-hoc against real workspace paths / run-graph
    node ids; hallucinations are dropped + counted and confidence is downgraded.

``pydantic_ai`` imports are LAZY (inside :func:`run_investigation` and the tool ``register`` hook)
and confined to ``reason/`` (the charter seam — enforced by ``scripts/check_import_ban.py``; the
per-line ``noqa: TID251`` carries ruff's project-wide ban).

MODULE SPLIT (P1): this package replaces the former monolithic ``investigate.py``. The public entry
``run_investigation`` and every name the tests / ``graph_refine`` import stay importable from
``autopsy.ai.investigate`` (re-exported below)."""

from __future__ import annotations

from autopsy.ai.investigate.deps import (
    _MAX_ACTIVITY_CHARS,
    _MAX_ENDPOINTS,
    _MAX_NOTES,
    InvestigationAborted,
    InvestigationDeps,
    _activity,
    _emit_reasoning,
    _JailDeps,
    _resolve_jailed,
    _resolved_roots,
    _scrub_text,
)
from autopsy.ai.investigate.leads import (
    _MAX_INDICATOR_LINES,
    _MAX_TREE_PROMPT_LINES,
    _codesem_leads,
    _codesem_member_basenames,
    _deterministic_leads,
    _node_id_for_target,
    _tree_summary,
    _unreached_members,
)
from autopsy.ai.investigate.loop import (
    _MAX_IDLE_NODES,
    _finalize,
    run_investigation,
)
from autopsy.ai.investigate.prompts import (
    _MAX_PRIOR_CHARS,
    _STUB_PREFIX,
    _finalize_prompt,
    _repair_tool_names,
    _system_prompt,
    _trim_tool_history,
    _user_prompt,
)
from autopsy.ai.investigate.report import (
    _coerce_conf,
    _ComponentOut,
    _endpoint_finding,
    _EndpointOut,
    _EntryOut,
    _InvestigationOutput,
    _merged_endpoints,
    _partial_report,
    _to_report,
)
from autopsy.ai.investigate.tools.accumulator import (
    _SELF_EVAL_EVERY,
    _SELF_EVAL_MIN_NEW,
    _STALL_FORCE_WINDOWS,
    _attach_guidance,
    _auto_capture_endpoints,
    _checkpoint,
    _merge_findings,
    _route_stalled_plan,
    _self_eval_notice,
    note_finding,
    record_endpoint,
    think,
)
from autopsy.ai.investigate.tools.archive import (
    _MAX_RESOLVE_ARCHIVE,
    check_archive,
    resolve_archive,
)
from autopsy.ai.investigate.tools.extraction import (
    _member_manifest,
    _produced_paths,
    deep_read,
    unpack,
)
from autopsy.ai.investigate.tools.graph import (
    _MAX_TOOL_RESULT,
    entry_candidates,
    get_node,
    neighbors,
    top_by_rank,
)
from autopsy.ai.investigate.tools.hitl import ask_researcher, check_messages
from autopsy.ai.investigate.tools.navigation import (
    _MAX_GREP_FILE_BYTES,
    _MAX_GREP_HITS,
    _MAX_READ_BYTES,
    _MAX_TREE_ENTRIES,
    _citation_valid,
    _is_texty,
    _record_read,
    _rel_label,
    grep_sources,
    list_tree,
    read_slice,
)

__all__ = [
    "_MAX_ACTIVITY_CHARS",
    "_MAX_ENDPOINTS",
    "_MAX_GREP_FILE_BYTES",
    "_MAX_GREP_HITS",
    "_MAX_IDLE_NODES",
    "_MAX_INDICATOR_LINES",
    "_MAX_NOTES",
    "_MAX_PRIOR_CHARS",
    "_MAX_READ_BYTES",
    "_MAX_RESOLVE_ARCHIVE",
    "_MAX_TOOL_RESULT",
    "_MAX_TREE_ENTRIES",
    "_MAX_TREE_PROMPT_LINES",
    "_SELF_EVAL_EVERY",
    "_SELF_EVAL_MIN_NEW",
    "_STALL_FORCE_WINDOWS",
    "_STUB_PREFIX",
    "InvestigationAborted",
    # deps / context
    "InvestigationDeps",
    "_ComponentOut",
    "_EndpointOut",
    # report / output models
    "_EntryOut",
    "_InvestigationOutput",
    "_JailDeps",
    "_activity",
    "_attach_guidance",
    "_auto_capture_endpoints",
    "_checkpoint",
    "_citation_valid",
    "_codesem_leads",
    "_codesem_member_basenames",
    "_coerce_conf",
    # leads
    "_deterministic_leads",
    "_emit_reasoning",
    "_endpoint_finding",
    # loop
    "_finalize",
    "_finalize_prompt",
    "_is_texty",
    "_member_manifest",
    "_merge_findings",
    "_merged_endpoints",
    "_node_id_for_target",
    "_partial_report",
    "_produced_paths",
    "_record_read",
    "_rel_label",
    "_repair_tool_names",
    "_resolve_jailed",
    "_resolved_roots",
    "_route_stalled_plan",
    "_scrub_text",
    "_self_eval_notice",
    "_system_prompt",
    "_to_report",
    "_tree_summary",
    "_trim_tool_history",
    "_unreached_members",
    # prompts / history processors
    "_user_prompt",
    # hitl tools
    "ask_researcher",
    # archive tools
    "check_archive",
    "check_messages",
    "deep_read",
    # graph tools
    "entry_candidates",
    "get_node",
    "grep_sources",
    # navigation tools + grounding
    "list_tree",
    "neighbors",
    "note_finding",
    "read_slice",
    "record_endpoint",
    "resolve_archive",
    # public entry
    "run_investigation",
    # accumulator + checkpoint plumbing
    "think",
    "top_by_rank",
    # extraction tools
    "unpack",
]
