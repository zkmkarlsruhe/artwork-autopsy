"""The analyst session orchestration — ``run_investigation`` (build deps, register the tool set, drive
the agent loop with checkpoint/stall/idle-node detection) and the tool-free LAYER-3 ``_finalize`` pass.

Split out of the former monolithic ``investigate.py`` (module-split P1). ``pydantic_ai`` imports are
LAZY (inside the functions) and confined to ``reason/`` — the charter seam."""

from __future__ import annotations

import contextlib
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from autopsy.ai.graph_nav import graph_accessors, score_entry_candidates
from autopsy.ai.investigate.deps import (
    KEEP_LAST_TOOL_TURNS,
    InvestigationDeps,
    _emit_reasoning,
    _resolved_roots,
)
from autopsy.ai.investigate.prompts import (
    _finalize_prompt,
    _fit_history,
    _repair_tool_names,
    _system_prompt,
    _trim_tool_history,
    _user_prompt,
)
from autopsy.ai.investigate.report import (
    _carried_unknowns,
    _InvestigationOutput,
    _partial_report,
    _to_report,
)
from autopsy.ai.investigate.tools import register
from autopsy.ai.investigate.tools.accumulator import _checkpoint
from autopsy.ai.throttle import is_transient_provider_error
from autopsy.ai.understand import _CHARS_PER_TOKEN
from autopsy.config import Settings
from autopsy.domain.model import (
    IdentityResearchRecord,
    IntakeReport,
    InvestigationReport,
    Workspace,
)
from autopsy.domain.ports import DeepReader

_log = logging.getLogger("autopsy.ai.investigate")

#: The tool-step stall detector can't see a NO-TOOL churn — a weakly-agentic model emitting text
#: instead of tool calls loops with zero tool execution, so ``tool_calls`` never advances. Break the run
#: after this many consecutive iter-loop nodes with NO tool executed. High enough that a healthy turn
#: (model request → tool) never trips it; low vs the 200+ idle nodes a real churn produces.
_MAX_IDLE_NODES = 30
#: Per-tool retry budget for the analyst agent. pydantic-ai defaults to 1 → a single hallucinated /
#: malformed tool call (a flaky-model session case: ``read_bytes``, which is not a tool) kills the session. Give the model
#: a few chances to snap to a real tool before the run is declared dead (step cap is the real bound).
_TOOL_RETRIES = 4


async def _finalize(
    kb: IntakeReport,
    deps: InvestigationDeps,
    explorer_out: Any | None,
    *,
    model: Any,
    model_name: str,
) -> _InvestigationOutput:
    """LAYER 3 of the layered-model design: ONE tool-free synthesis call on the FINALIZE-tier model,
    over the evidence dossier, → the structured verdict. No tool loop (that was the explorer's job) —
    just focused reasoning, which is what a big/thinking model is good at and where the tool-loop
    instability of reasoning models does not apply."""
    from pydantic_ai import Agent  # noqa: TID251

    _log.info(
        "finalize: synthesizing the verdict on %s (from %d note(s), %d recorded endpoint(s))",
        model_name,
        len(deps.notes),
        len(deps.recorded_endpoints),
    )
    _checkpoint(deps, f"finalize: synthesizing the verdict on {model_name}")
    agent: Any = Agent(
        model,
        output_type=_InvestigationOutput,
        system_prompt=_system_prompt("finalize"),
        retries=_TOOL_RETRIES,
    )
    run = await agent.run(_finalize_prompt(kb, deps, explorer_out))
    return run.output  # type: ignore[no-any-return]


async def run_investigation(
    kb: IntakeReport,
    workspace: Workspace,
    settings: Settings,
    *,
    model: Any,
    model_name: str = "investigate",
    finalize_model: Any | None = None,
    finalize_model_name: str = "finalize",
    deep_reader: DeepReader | None = None,
    extra_toolsets: list[Any] | None = None,
    step_cap: int | None = None,
    deadline_s: float | None = None,
    on_activity: Callable[[str], None] | None = None,
    cancel: Callable[[], bool] | None = None,
    ask: Callable[[str], str | None] | None = None,
    guidance: Callable[[], list[str]] | None = None,
    spawn_wayback: Callable[[str, str, str], Any] | None = None,
    prognose_archives: Callable[[list[str], str], Any] | None = None,
) -> InvestigationReport:
    """Run ONE analyst session → an :class:`InvestigationReport` (NEVER ``None``, never raises).

    ``model`` is a pydantic-ai model object (built by the adapter from the INVESTIGATE alias, or a
    ``FunctionModel``/``TestModel`` in tests). NO caps by default: ``step_cap``/``deadline_s`` are
    optional runaway-insurance only — the analysis runs until coherent or the researcher cancels.
    ``on_activity`` is the progress heartbeat (churn view); ``cancel`` is the cooperative stop signal
    (True → compose the partial from accumulated notes). ``ask``/``guidance`` are the human-in-the-loop
    chat: ``ask`` posts a question and BLOCKS for the researcher's answer (the ``ask_researcher`` tool
    wraps it off the event loop); ``guidance`` drains the researcher's unsolicited notes each turn.
    Both absent → the analyst runs fully autonomously (headless/CLI/tests unchanged).
    """
    if not settings.identity_research.enabled and kb.identity_research.enabled:
        # the config switch binds every entry path (enrich builds its KB without run_pipeline)
        kb.identity_research = IdentityResearchRecord(enabled=False, disabled_by="config")
    deps = InvestigationDeps(
        kb=kb,
        roots=_resolved_roots(workspace),
        deep_reader=deep_reader,
        deadline=(time.monotonic() + deadline_s) if deadline_s else None,
        on_activity=on_activity,
        cancel=cancel,
        ask=ask,
        guidance=guidance,
        spawn_wayback=spawn_wayback,
        prognose_archives=prognose_archives,
        unknowns=_carried_unknowns(kb),
    )
    if not deps.roots:
        return _partial_report(deps, "empty evidence workspace (no readable roots)")
    # The SHARED graph_nav accessors (the closure the graph tools formerly captured) — bound onto the
    # context so those tools can live as plain module-level functions. Empty dict → no run graph.
    graph = kb.run_graph
    deps.graph_accessors = (
        graph_accessors(graph, score_entry_candidates(graph)) if graph is not None else {}
    )
    try:
        from pydantic_ai import Agent  # noqa: TID251
        from pydantic_ai.capabilities import ProcessHistory  # noqa: TID251
        from pydantic_ai.usage import UsageLimits  # noqa: TID251
    except ImportError as exc:
        return _partial_report(deps, f"pydantic_ai unavailable: {exc}")

    # A flaky model (gwdg-mistral) intermittently emits a malformed tool name — a leading space,
    # ``" neighbors"`` — which the provider then 400s on for the REST of the session (the bad name is
    # baked into the message history), killing an otherwise-good run. This history processor repairs
    # the name (strip/snap to a real tool) before every model request, so the call passes validation
    # AND resolves — the session survives instead of dying + retrying from an empty partial. The valid
    # set is filled after the tools register below (empty → the strip fallback still fixes the space).
    _valid_tools: set[str] = set()
    agent: Any = Agent(
        model,
        deps_type=InvestigationDeps,
        output_type=_InvestigationOutput,
        system_prompt=_system_prompt(
            settings.investigate.prompt, identity_research=kb.identity_research.enabled
        ),
        toolsets=list(extra_toolsets or []),
        capabilities=[
            ProcessHistory(_repair_tool_names(_valid_tools)),
            # Bound the growing context: stub tool-return payloads older than the recent window so
            # long runs don't blow past the provider's per-minute token cap (see KEEP_LAST_TOOL_TURNS).
            ProcessHistory(_trim_tool_history(KEEP_LAST_TOOL_TURNS)),
            # ... and the whole request to the configured prompt budget (the model's window).
            ProcessHistory(_fit_history(settings.llm.prompt_budget_tokens * _CHARS_PER_TOKEN)),
        ],
        # A flaky model HALLUCINATES a tool name (a flaky-model session case: called ``read_bytes``, which does not exist) —
        # with pydantic-ai's default retries=1 a single bad call raises UnexpectedModelBehavior and
        # kills the whole session. Give the model room to self-correct to a real tool. The step cap +
        # request_limit remain the real runaway backstops.
        retries=_TOOL_RETRIES,
    )

    # Bind the analyst tool set (identical names/signatures/docstrings/order to the former closures).
    register(agent, identity_research=kb.identity_research.enabled)

    # NO step cap by default — a work with any number of endpoints gets reviewed to completion.
    # What actually bounds a pathological run is NOT the wall-clock deadline this comment used to
    # point at (that is opt-in and off by default): it is the idle-node churn detector below, now
    # that a REPEATED real call no longer counts as progress, plus the session ceiling
    # (``max_sessions``). Keep those honest rather than reaching for a cap.
    # A positive max_steps is only a runaway backstop; None → request_limit unset (unlimited).
    cap = step_cap if step_cap is not None else settings.investigate.max_steps
    # ``UsageLimits()`` DEFAULTS request_limit to 50 — so "no cap" must pass request_limit=None
    # EXPLICITLY, else a hidden 50-step cap silently starves the mandate review (bit us live).
    # Now that every tool has registered, fill the valid-name set the history repair snaps to (best-
    # effort: a private attr, guarded — an empty set still leaves the strip fallback that fixes a space).
    with contextlib.suppress(Exception):
        _valid_tools.update(getattr(agent._function_toolset, "tools", {}))

    limits = UsageLimits(
        request_limit=cap
    )  # cap is None → unlimited; a positive int → runaway backstop
    # Drive the loop with ``agent.iter`` (not ``agent.run``) so we can surface the analyst's OWN
    # reasoning to the researcher between tool calls — the transparency win. Same result object at the
    # end (``run.result`` == what ``agent.run`` returns), same usage_limits, same partial doctrine.
    explore_died: str | None = None
    died_transient = False
    try:
        result = None
        # No-PROGRESS churn detector: a weakly-agentic model (qwen3.6-27b, gemini-flash) can emit its
        # intent as PLAIN TEXT instead of a tool call — pydantic-ai re-requests, the model repeats, and
        # the run churns LLM calls forever with ZERO tools executing (measured: gemini-flash ran 278 calls
        # / $2.67 before a kill). It can ALSO churn purely on the no-yield reflective tools (think /
        # check_messages), which DO bump ``tool_calls`` yet touch no evidence. Both are caught by keying
        # on ``progress_calls`` (advances only on evidence-touching tools): count consecutive loop nodes
        # with no PROGRESS; past _MAX_IDLE_NODES it is churn → finalize from what we have. A real tool
        # resets the counter, so a legitimately-advancing investigation is never cut off.
        last_pc, idle_nodes = deps.progress_calls, 0
        async with agent.iter(_user_prompt(kb, deps), deps=deps, usage_limits=limits) as run:
            async for node in run:
                _emit_reasoning(deps, node)  # narration/thinking per model turn (guarded telemetry)
                if deps.progress_calls != last_pc:  # a progress tool ran → reset the idle counter
                    last_pc, idle_nodes = deps.progress_calls, 0
                else:
                    idle_nodes += 1
                if idle_nodes >= _MAX_IDLE_NODES and not deps.force_finalize:
                    _log.warning(
                        "investigate: no-tool churn (%d idle nodes) — forcing finalize", idle_nodes
                    )
                    deps.force_finalize = True
                # the cooperative stop also between model turns (MCP tools never checkpoint)
                if deps.cancel is not None and deps.cancel():
                    deps.force_finalize = True
                if (
                    deps.force_finalize
                ):  # loop detector tripped — stop a non-converging model gracefully
                    _log.warning("investigate: stall detected (loop) — forcing finalize")
                    break
            result = run.result
    except Exception as exc:  # wall-clock / gateway / tool death → the partial doctrine
        _log.warning("investigate session died (%s: %s)", type(exc).__name__, exc, exc_info=True)
        explore_died = f"{type(exc).__name__}: {exc}"[:300]
        # The ONE classifier decides (a 400 "internal server error" is a provider hiccup, not a
        # rejection) — the pipeline's fail-fast must not stop the analysis on it.
        died_transient = is_transient_provider_error(exc)
    with contextlib.suppress(
        Exception
    ):  # env-gated transcript dump (context-budget experiment; no-op normally)
        if (_dump := os.getenv("AUTOPSY_DUMP_MESSAGES")) and result is not None:
            Path(_dump).write_bytes(result.all_messages_json())

    explorer_out = result.output if result is not None else None
    steps = result.usage.requests if result is not None else deps.tool_calls

    # LAYER 3 — FINALIZE (layered-model design): the explorer's job was to GATHER (drive tools, record
    # endpoints + notes). Producing the structured VERDICT is a different task — one focused shot over
    # ALL the accumulated evidence, no tools — that a reasoning model does best (and is flaky at in the
    # tool loop). On a dedicated FINALIZE-tier model it synthesizes the report from the evidence even
    # when the explorer churned / died mid-loop, which is exactly when it matters most.
    # A session stopped by its time cap still gets its verdict synthesized: from here on only the
    # researcher's own cancel counts (the expired cap would abort the finalize at once).
    if getattr(deps.cancel, "why", ""):
        deps.cancel = getattr(deps.cancel, "inner", None)
    if finalize_model is not None:
        try:
            final_out = await _finalize(
                kb, deps, explorer_out, model=finalize_model, model_name=finalize_model_name
            )
            return _to_report(
                final_out, deps, steps=steps, model_name=f"{model_name}+{finalize_model_name}"
            )
        except (
            Exception
        ) as exc:  # finalize gateway/model failure → fall back to the explorer/partial
            _log.warning("finalize step failed (%s: %s) — falling back", type(exc).__name__, exc)

    if explorer_out is not None:  # no finalizer (or it failed) but the explorer produced a verdict
        return _to_report(explorer_out, deps, steps=steps, model_name=model_name)
    if explore_died:  # nothing to parse → graceful partial from the accumulated evidence
        reason = explore_died
    elif deps.force_finalize:
        reason = "churn — the model stopped making progress (repeated or non-actionable turns)"
    else:
        reason = "investigation ended without a result"
    report = _partial_report(deps, reason)
    if died_transient:
        report.grounding["died_transient"] = True
    return report
