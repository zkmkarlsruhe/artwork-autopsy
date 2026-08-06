"""The structural loop — run-graph-driven targeted analysis (STRUCTURAL_LOOP.md + DESIGN §3).

PURE domain logic: imports the model, the ports, the graph builder, and the static registry — NO
framework. It builds a RUN GRAPH of the artwork first, then reads deeply only the important nodes
(marc's "build a run diagram, then read the most important files").

The shape (STRUCTURAL_LOOP.md + agentic-investigation-design.md):
  1. static-1 (broad) — unpack + identify + parse over the bundle.
  2. quick-pass (fast tier) — cheap orientation over the TEXT members.
  3. build-graph (deterministic) — entry point + PE/ELF imports + cross-references + containment;
     deep-read (targeted) over the top-N important nodes.
  4. ANALYST SESSIONS — the agentic investigator (``Reasoner.investigate``) maps the crucial
     parts over the evidence workspace; a died/incomplete session is retried seeded with its
     partial report (thin deterministic session loop — no other gating).
  5. synthesis — project the graph into the manifest layers/suggestions/verdict + behavior map.

This module is now a THIN ORCHESTRATOR (module-split-review §P3): each phase lives in
``autopsy.domain.phases.*``; ``run_pipeline`` sequences them and threads the KB + limits/host between
them. Every name callers/tests historically imported from ``autopsy.domain.pipeline`` is re-exported
here (see the re-export block at the foot of the imports).

NO model/tier names appear anywhere in this file.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Callable
from pathlib import Path

# Importing the tools package triggers auto-registration of every static tool (charter plugin model).
import autopsy.static.tools  # noqa: F401  (side-effect import: self-registers tools)
from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.graph import deep_read_targets, project, remark_reachability
from autopsy.domain.model import (
    Dependency,
    IntakeReport,
    Job,
    JobStatus,
    Workspace,
    WorkspaceRoot,
)
from autopsy.domain.orchestration import (
    Phase,
    PhaseCtx,
    PipelineCancelled,
    run_plan,
    validate_plan,
)
from autopsy.domain.phases._shared import (
    _member_target,  # noqa: F401  (re-exported)
    _under_any_root,
    _unpacked_members,
    _unpacked_root,
)
from autopsy.domain.phases.causal import (
    _causal_phase,
    decompile_results,  # noqa: F401  (re-exported)
    record_decompile_results,  # noqa: F401  (re-exported)
)
from autopsy.domain.phases.codesem import (
    _SOURCE_EXTS,  # noqa: F401  (re-exported)
    _code_semantics_phase,
    _routes_to_deep_reader,
)
from autopsy.domain.phases.deepread import _deep_read_phase, _no_interaction_found
from autopsy.domain.phases.dispatch import (
    RuntimeDispatcher,
    _dispatch_phase,
    _ObservedTrace,
)
from autopsy.domain.phases.findings import (
    _DEFAULT_MAX_FINDINGS,  # noqa: F401  (re-exported; findings resolves the cap through this attr)
    _IDENTITY_CEIL_MULT,  # noqa: F401  (re-exported)
    _IDENTITY_KINDS,  # noqa: F401  (re-exported)
    _add_findings,
    _add_findings_priority,  # noqa: F401  (re-exported)
    _finding_index,  # noqa: F401  (re-exported)
    _finding_key,  # noqa: F401  (re-exported)
    _is_identity_finding,  # noqa: F401  (re-exported)
)
from autopsy.domain.phases.gates import (
    _commodity_scope_gate,
    _network_scope_gate,
    _network_scope_summary,  # noqa: F401  (re-exported)
    _researcher_stops,
    deterministic_done_gate,
    kb_unchanged,
)
from autopsy.domain.phases.graph import _build_graph_phase
from autopsy.domain.phases.orient import _orient_phase, orient_keep_members
from autopsy.domain.phases.quickpass import (
    _quick_pass_phase,
    _text_members,  # noqa: F401  (re-exported)
)
from autopsy.domain.phases.scope import (
    _member_scan_ticker,  # noqa: F401  (re-exported)
    _sample_members,  # noqa: F401  (re-exported)
    _scope_phase,
)
from autopsy.domain.phases.static import (
    _apply_entry_point,
    _apply_entry_point_finding,
    _recursively_unpack,  # noqa: F401  (re-exported)
    _static_workers,
    phase1_static,
)
from autopsy.domain.phases.urlhints import _commodity_endpoint_phase, _url_hint_phase
from autopsy.domain.ports import (
    DeepReader,
    Limits,
    NullSessionHost,
    Reasoner,
    SessionHost,
    Storage,
)
from autopsy.domain.preflight import preflight
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.scoping import BundleVerdict

# ---------------------------------------------------------------------------
# Orchestrator-local knobs (the analyst session loop; see run_pipeline)
# ---------------------------------------------------------------------------

#: HEADLESS-only convergence (marc): a churning analyst adds a marginal finding every session, so the
#: exact-zero ``kb_unchanged`` never trips and a run can grind for hours (the runaway-session case: 24 sessions
#: / 6 h). When NO researcher answers the circle-check, stop once net-new findings stay below
#: ``Limits.diminishing_min`` for ``Limits.diminishing_streak`` consecutive sessions. INTERACTIVE mode is
#: unaffected — a researcher who answers governs the stop; this never fires while they're engaged.
#: A 400 (bad request — the model can't handle our tool schema/request) or 401/403 (auth) is a
#: DETERMINISTIC failure for this model: the next session sends the identical request and gets the
#: identical error. Retrying up to ``max_sessions`` just burns them (observed: 3 sessions dying on the
#: same 400 in ~7s each). Detect it in the session's death reason and FAIL FAST — only transient deaths
#: (429-exhausted, 5xx, timeout) or a genuine incomplete picture are worth another session.
_PERMANENT_HTTP_RE = re.compile(r"status_code:\s*(400|401|403)\b")

#: Default analyst sessions per work (config: ``Settings.investigate.max_sessions``).
_DEFAULT_MAX_SESSIONS = 3


def _progress_summary(kb: IntakeReport, session: int) -> str:
    """A compact 'are we circling?' snapshot for the researcher circle-check."""
    inv = kb.investigation
    unknowns = len(inv.unknowns) if inv is not None else 0
    net = sum(1 for n in kb.run_graph.nodes if n.role is NodeRole.NETWORK)
    return (
        f"session {session}: {len(kb.findings)} finding(s), {len(kb.run_graph.nodes)} graph node(s) "
        f"({net} endpoint), {unknowns} open unknown(s)"
    )


def _evidence_workspace(workspace: Path, reports_dir: str | None) -> Workspace:
    """Assemble the investigator's labeled evidence roots from the Storage layout.

    ``unpacked`` = the job workspace (members + nested ``*.unpacked`` trees). ``analysis`` = the
    reports dir, where the deep readers persist decompiled output (``analysis/<runtime>/<key>/``
    on a drive — see ``reason._analysis_root``). On a local-storage layout the reports dir nests
    INSIDE the workspace; the duplicate root is skipped (the jail covers it either way).
    """
    ws = workspace.resolve()
    # Descend into the single ``*.unpacked/`` subtree exactly like ``build_run_graph`` (``_unpacked_root``)
    # so the analyst's node ids (workspace-relative) MATCH the deterministic graph's member ids. Without
    # this, the cartographer overlay builds a disconnected shadow graph (ids prefixed ``<bundle>.unpacked/``)
    # that never merges with the member nodes — every traced edge lands on a duplicate node and the real
    # members stay orphan. (Found by the Java-QuickTime blind test: 38/46 orphan despite a fully-traced flow.)
    member_root = _unpacked_root(ws) or ws
    roots = [WorkspaceRoot(label="unpacked", path=str(member_root))]
    if reports_dir:
        rp = Path(reports_dir).resolve()
        # analysis is a sibling of the .unpacked tree — add it as its own root (it is no longer covered
        # by the descended member root, so the jail must include it explicitly for decompiled output).
        if rp.is_dir() and rp != member_root and not rp.is_relative_to(member_root):
            roots.append(WorkspaceRoot(label="analysis", path=str(rp)))
    return Workspace(roots=roots)


# ---------------------------------------------------------------------------
# Phase bodies — each wraps one ``domain.phases.*`` step (or an internally-looping stage) behind the
# uniform ``(ctx) -> None`` shape the engine runs. Thin: they pull the args the phase already consumed
# out of ``ctx`` (kb / workspace / limits / members / ports) so the sequence is a declared plan.
# ---------------------------------------------------------------------------


def _activity_sink(ctx: PhaseCtx) -> Callable[[str], None]:
    """The analyst progress heartbeat (guarded — a broken sink never fails the analysis)."""

    def emit(msg: str) -> None:
        progress = ctx.progress
        if progress is not None:
            with contextlib.suppress(Exception):
                progress.emit("investigate", msg)

    return emit


async def _quick_pass(ctx: PhaseCtx) -> None:
    await _quick_pass_phase(
        ctx.kb, ctx.workspace, ctx.members, reasoner=ctx.reasoner, cap=ctx.limits.quick_pass_cap
    )


def _dispatch(ctx: PhaseCtx) -> None:
    assert ctx.job is not None
    _dispatch_phase(ctx.kb, ctx.job, ctx.workspace, ctx.members, dispatcher=ctx.dispatcher)


async def _code_semantics(ctx: PhaseCtx) -> None:
    await _code_semantics_phase(
        ctx.kb, ctx.workspace, ctx.members, deep_reader=ctx.deep_reader, limits=ctx.limits
    )


async def _deep_read_loop(ctx: PhaseCtx) -> None:
    """Phase 2 — build the run graph, then the deep-read CONVERGENCE (fixpoint) loop.

    Each round deep-reads the important + unread decompile-targets and re-graphs: a reader's
    ``file-reference`` findings promote newly-referenced casts to important/unread, so a cast that
    references ANOTHER cast is read the NEXT round (follow-the-path). RELOOPS until every target is
    drained AND the KB stops growing (a node is marked ``deep_read`` once, so ``targets_left`` shrinks
    monotonically → guaranteed termination). ``force`` keeps reading while an interactive-ish work still
    has unread compiled logic AND no behaviour was extracted. ``deep_read_rounds`` is a DEFENSIVE
    runaway backstop only. Generic: no per-format gating.
    """
    kb, workspace, limits = ctx.kb, ctx.workspace, ctx.limits
    _build_graph_phase(
        kb, workspace, node_budget=limits.node_budget, network_budget=limits.network_budget
    )
    prev_fp = kb.fingerprint()
    rnd = 0
    while True:
        ctx.check_cancel()  # cooperative stop between fixpoint rounds
        rnd += 1
        await _deep_read_phase(kb, workspace, deep_reader=ctx.deep_reader, limits=limits)
        _build_graph_phase(
            kb, workspace, node_budget=limits.node_budget, network_budget=limits.network_budget
        )
        new_fp = kb.fingerprint()
        targets_left = deep_read_targets(kb.run_graph)
        unread_casts = [
            n
            for n in kb.run_graph.nodes
            if not n.deep_read
            and n.role is not NodeRole.NETWORK
            and not n.id.startswith("__")
            and _routes_to_deep_reader(n.id, n.role)
        ]
        force = bool(unread_casts) and _no_interaction_found(kb)
        if not targets_left and not force and kb_unchanged(prev_fp, new_fp):
            kb.phase_trace.append(f"deep-read: converged after {rnd} round(s)")
            break
        if rnd >= max(1, limits.deep_read_rounds):  # defensive runaway backstop ONLY
            kb.phase_trace.append(
                f"deep-read: runaway backstop ({limits.deep_read_rounds} rounds) hit — "
                f"{len(unread_casts)} decompile-target(s) still unread"
            )
            break
        prev_fp = new_fp


async def _causal(ctx: PhaseCtx) -> None:
    await _causal_phase(
        ctx.kb, ctx.workspace, ctx.members, deep_reader=ctx.deep_reader, limits=ctx.limits
    )


def _project_layers(ctx: PhaseCtx) -> None:
    project(ctx.kb)  # first synthesis so the layers are populated even on a 0-AI fallback


async def _url_hints(ctx: PhaseCtx) -> None:
    await _url_hint_phase(ctx.kb, reasoner=ctx.reasoner)


def _commodity_endpoints(ctx: PhaseCtx) -> None:
    _commodity_endpoint_phase(ctx.kb)


async def _network_scope(ctx: PhaseCtx) -> None:
    # Off the event loop: the store-backed ``ask`` is a Postgres poll; a thinking researcher must not
    # freeze every other coroutine. Headless: ``ask`` is None and this returns immediately.
    await asyncio.to_thread(
        _network_scope_gate,
        ctx.kb,
        threshold=ctx.limits.auto_network_cap,
        ask=ctx.ask,
        recall_scope=ctx.recall_scope,
        remember_scope=ctx.remember_scope,
    )


async def _commodity_scope(ctx: PhaseCtx) -> None:
    await asyncio.to_thread(_commodity_scope_gate, ctx.kb, ask=ctx.ask)


async def _investigate_loop(ctx: PhaseCtx) -> None:
    """ANALYST SESSION LOOP (guarded): the investigator maps the work's crucial parts over the evidence
    workspace in ONE agentic session per iteration; endpoint findings merge into the KB, the report
    rides ``kb.investigation`` so the NEXT session extends instead of restarting blind. Runs until
    SOLVED / CONVERGED / a permanent-error fail-fast, with a researcher CIRCLE-CHECK every
    ``ask_interval_s`` and a headless diminishing-returns terminator. ``max_sessions`` is a high runaway
    ceiling. Like every LLM seam a raise degrades to a trace line — the deterministic evidence stands.
    """
    kb, workspace, limits = ctx.kb, ctx.workspace, ctx.limits
    assert ctx.job is not None
    ews = _evidence_workspace(workspace, ctx.storage.reports_path(ctx.job.job_id))
    activity = _activity_sink(ctx)
    cancel, ask, guidance = ctx.cancel, ctx.ask, ctx.guidance

    prev_fp = kb.fingerprint()
    last_ask = time.monotonic()
    low_yield = 0  # consecutive sessions with < diminishing_min net-new findings (headless stop)
    headless = ask is None  # no ask channel → headless from the start; else set at circle-check
    for session in range(1, max(1, limits.max_sessions) + 1):
        if cancel is not None and cancel():
            kb.phase_trace.append(f"investigate: cancelled by researcher before session {session}")
            break
        kb.budgets.rounds_used = session
        try:
            report = await ctx.reasoner.investigate(
                kb,
                ews,
                deep_reader=ctx.deep_reader,
                on_activity=activity,
                cancel=cancel,
                ask=ask,
                guidance=guidance,
            )
        except Exception as exc:  # belt-and-braces — the LLM path must never crash the pipeline
            kb.phase_trace.append(
                f"investigate: session {session} FAILED ({exc}) — degraded "
                "(deterministic evidence stands)"
            )
            continue
        kb.investigation = report
        _apply_entry_point(kb, report)
        _apply_entry_point_finding(kb)
        added = _add_findings(kb, report.findings)
        kb.phase_trace.append(report.note or f"investigate: session {session} — {added} finding(s)")
        # The session's extraction tools (unpack/deep_read) may have grown the tree; re-graph +
        # re-project so its endpoints/components reach the manifest layers + behavior map.
        _build_graph_phase(
            kb, workspace, node_budget=limits.node_budget, network_budget=limits.network_budget
        )
        project(kb)
        # SOLVED — the analyst declared the picture complete.
        if report.complete and not report.partial:
            kb.phase_trace.append(f"investigate: complete after {session} session(s)")
            break
        # FAIL FAST — the session died on a PERMANENT error (400/401/403: bad request / auth). Retrying
        # sends the identical request for the identical failure; stop now. Transient deaths fall through.
        died = str((report.grounding or {}).get("died", ""))
        if report.partial and _PERMANENT_HTTP_RE.search(died):
            kb.phase_trace.append(
                f"investigate: session {session} died on a permanent error — model unusable, "
                f"stopping without retry ({died[:80]})"
            )
            break
        # CONVERGED — a full session added no new knowledge (diminishing returns). The headless
        # terminator + the natural end of a genuine circle that stops producing.
        new_fp = kb.fingerprint()
        if kb_unchanged(prev_fp, new_fp):
            kb.phase_trace.append(
                f"investigate: converged after {session} session(s) — no new knowledge"
            )
            break
        prev_fp = new_fp
        # Diminishing-returns tracking: a churning session re-finds the same facts → few NET-NEW.
        low_yield = low_yield + 1 if added < limits.diminishing_min else 0
        # CIRCLE-CHECK — every ask interval, ask the researcher whether to keep going (never kill).
        if (
            ask is not None
            and limits.ask_interval_s
            and (time.monotonic() - last_ask) >= limits.ask_interval_s
        ):
            last_ask = time.monotonic()
            answer = None
            with contextlib.suppress(Exception):
                # Blocking store-backed ``ask`` — offload so the poll wait doesn't freeze the loop.
                answer = await asyncio.to_thread(
                    ask,
                    f"Still investigating — {_progress_summary(kb, session)}. It hasn't converged "
                    "yet. Keep going, or are we circling? (No cost — reply 'stop' to finalize now, "
                    "otherwise I keep going.)",
                )
            if answer and answer.strip():  # a researcher is engaged (interactive)
                headless = False
                if _researcher_stops(answer):
                    kb.phase_trace.append(
                        f"investigate: researcher stopped the circle-check after {session} session(s)"
                    )
                    break
                low_yield = 0  # they said keep going → don't auto-stop on diminishing returns
            else:
                headless = True  # unanswered circle-check → no researcher watching
        # HEADLESS diminishing-returns convergence — ONLY when no researcher is answering (marc). An
        # engaged researcher governs the stop; this catches the churn the exact-zero kb_unchanged misses.
        if headless and low_yield >= limits.diminishing_streak:
            kb.phase_trace.append(
                f"investigate: converged after {session} session(s) — diminishing returns "
                f"(< {limits.diminishing_min} net-new/session x{low_yield}, headless)"
            )
            break
    else:
        kb.phase_trace.append(
            f"investigate: session ceiling ({limits.max_sessions}) reached — stopping (runaway backstop)"
        )


async def _refine_graph(ctx: PhaseCtx) -> None:
    """STRUCTURAL CARTOGRAPHER — the end-of-investigation pass that turns the thin skeleton into the
    real RUN GRAPH (traced execution + data flow laid over containment). Guarded — a failure keeps the
    skeleton (the graph only ever gains grounded detail)."""
    kb, workspace = ctx.kb, ctx.workspace
    assert ctx.job is not None
    ews = _evidence_workspace(workspace, ctx.storage.reports_path(ctx.job.job_id))
    try:
        refined = await ctx.reasoner.refine_graph(
            kb, ews, on_activity=_activity_sink(ctx), cancel=ctx.cancel
        )
        before = len(kb.run_graph.edges) if kb.run_graph else 0
        # The overlay adds edges → recompute reachability so orphan flags reflect the merged graph.
        remark_reachability(refined)
        kb.run_graph = refined
        orphans = sum(1 for n in refined.nodes if n.detail.get("orphan"))
        kb.phase_trace.append(
            f"refine-graph: {len(refined.nodes)} node(s), {len(refined.edges)} edge(s) "
            f"(was {before} edge(s)), {orphans} orphan(s) after overlay"
        )
    except Exception as exc:  # belt-and-braces — the flow overlay must never crash the pipeline
        kb.phase_trace.append(f"refine-graph: FAILED ({exc}) — skeleton kept")


async def _eval_characterizations(ctx: PhaseCtx) -> None:
    """CHARACTERISATION EVAL — the independent reflexion grade over every revival contract the analyst
    recorded (a fresh grounded judge checks each characterisation against its OWN bundled source).
    Guarded: a failure leaves the characterisations standing (ungraded)."""
    kb = ctx.kb
    assert ctx.job is not None
    ews = _evidence_workspace(ctx.workspace, ctx.storage.reports_path(ctx.job.job_id))
    try:
        eval_findings = await ctx.reasoner.eval_characterizations(
            kb, ews, on_activity=_activity_sink(ctx)
        )
        graded = _add_findings(kb, eval_findings)
        if eval_findings:
            wrong = sum(1 for f in eval_findings if f.detail.get("verdict") == "wrong")
            unc = sum(1 for f in eval_findings if f.detail.get("verdict") == "uncertain")
            corr = sum(1 for f in eval_findings if f.detail.get("corrected"))
            esc = sum(
                1
                for f in eval_findings
                if str(f.detail.get("escalate", "none")).lower() not in ("none", "")
            )
            kb.phase_trace.append(
                f"eval: graded {len(eval_findings)} characterisation(s) — {wrong} wrong, "
                f"{unc} uncertain, {corr} corrected (re-read), {esc} to escalate ({graded} recorded)"
            )
    except Exception as exc:  # the grade must never crash the pipeline
        kb.phase_trace.append(f"eval: FAILED ({exc}) — characterisations ungraded")


async def _falsify_contracts(ctx: PhaseCtx) -> None:
    """FALSIFICATION (Tier B1) — test each recorded serve-from-archive recovery against the Internet
    Archive ORACLE: a recovery assuming a capture the archive never took is refuted; a dismissed
    capture is a revision. Deterministic, guarded."""
    kb = ctx.kb
    try:
        fals_findings = await ctx.reasoner.falsify_contracts(kb, on_activity=_activity_sink(ctx))
        recorded = _add_findings(kb, fals_findings)
        if fals_findings:
            refuted = sum(1 for f in fals_findings if f.detail.get("verdict") == "refuted")
            revised = sum(1 for f in fals_findings if f.detail.get("verdict") == "revised")
            kb.phase_trace.append(
                f"falsify: tested {len(fals_findings)} recovery claim(s) against the archive "
                f"oracle — {refuted} refuted, {revised} revised ({recorded} recorded)"
            )
    except Exception as exc:  # the oracle check must never crash the pipeline
        kb.phase_trace.append(f"falsify: FAILED ({exc}) — recovery claims un-falsified")


def _pipeline_plan() -> list[Phase]:
    """The post-preflight sequence as a declared, topo-checkable plan (was a hand-written call chain).

    Same phases, same order, same conditionals as before — ``reads``/``writes`` name the KB fields each
    step depends on / produces so :func:`validate_plan` proves the ordering (e.g. ``project`` after the
    graph, the scope gates after ``project`` populates ``layers``). The two internally-looping stages
    (``deep-read`` fixpoint, ``investigate`` sessions) are single phases whose body runs the whole loop.
    """
    _F = frozenset
    return [
        Phase("quick-pass", _quick_pass, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase("dispatch", _dispatch, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase("code-semantics", _code_semantics, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase(
            "deep-read",
            _deep_read_loop,
            reads=_F({"findings"}),
            writes=_F({"run_graph", "findings"}),
        ),
        Phase("causal", _causal, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase(
            "compose", _project_layers, reads=_F({"run_graph", "findings"}), writes=_F({"layers"})
        ),
        Phase("url-hints", _url_hints, reads=_F({"layers"}), writes=_F({"findings"})),
        Phase(
            "commodity-endpoints", _commodity_endpoints, reads=_F({"layers"}), writes=_F({"layers"})
        ),
        Phase("network-scope", _network_scope, reads=_F({"layers"}), writes=_F({"layers"})),
        Phase("commodity-scope", _commodity_scope, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase(
            "investigate",
            _investigate_loop,
            reads=_F({"run_graph", "layers"}),
            writes=_F({"investigation", "findings", "run_graph", "entry_point"}),
        ),
        Phase("refine-graph", _refine_graph, reads=_F({"run_graph"}), writes=_F({"run_graph"})),
        Phase("eval", _eval_characterizations, reads=_F({"findings"}), writes=_F({"findings"})),
        Phase("falsify", _falsify_contracts, reads=_F({"findings"}), writes=_F({"findings"})),
    ]


# ---------------------------------------------------------------------------
# The pipeline (agentic-investigation-design.md: static core → run graph → analyst sessions)
# ---------------------------------------------------------------------------


async def run_pipeline(
    job: Job,
    *,
    reasoner: Reasoner,
    storage: Storage,
    deep_reader: DeepReader | None = None,
    dispatcher: RuntimeDispatcher | None = None,
    limits: Limits | None = None,
    host: SessionHost | None = None,
    confirmed: bool = False,
) -> IntakeReport:
    """Run the pipeline and return the accumulated KB.

    Shape (agentic-investigation-design.md): intake → static core (incl. the quick-pass classify
    as cheap orientation) → run-graph build + deterministic deep-read → ANALYST SESSION LOOP →
    synthesis. The one-shot plan/reflect rounds, the ``opine_network`` keyhole judge and the
    separate graph-nav ``identify`` are retired — the investigator supersedes them.

    The analyst session loop is thin and DETERMINISTIC: run one investigation session; if the
    session died (partial) or self-reported an incomplete picture, AND wall-clock remains AND
    sessions < ``max_sessions``, start a new session seeded with the prior report (which rides
    ``kb.investigation`` into the next prompt). No other gating logic.

    The KB the loop accumulates IS the deliverable (DESIGN §3 continuity) — Phase 5 (artifact
    composition in ``autopsy.domain.kb`` / ``runbook``) promotes it, it is not re-derived here.

    ``deep_reader`` (optional) is the routed RE deep-reader; it also backs the investigator's
    ``deep_read`` tool. ``member_cap`` bounds the static-1 all-files pass (sampled + logged).
    ``ask_interval_s`` (optional) is the CIRCLE-CHECK interval: the loop runs until SOLVED/CONVERGED
    and, every interval, asks the researcher whether to keep going — it never time-caps or kills.
    """
    # ONE budget object + ONE human-in-the-loop/lifecycle port (P3): the plan phases read these off
    # ``ctx`` (ctx.limits / ctx.host). Headless callers pass neither → the null host + default limits
    # (no researcher, no store, convergence-only). The pre-plan head still needs a couple of locals.
    limits = limits or Limits()
    host = host or NullSessionHost()
    progress = host.progress

    kb = IntakeReport(job_id=job.job_id, source=job.source, status=JobStatus.RUNNING)
    if progress is not None:
        # Every existing phase_trace append becomes a live progress event (zero-diff observation).
        kb.phase_trace = _ObservedTrace(kb.phase_trace, progress)
    workspace = Path(storage.workspace_path(job.job_id))

    # Phase 1 — deterministic ground truth (real; targets ALL unpacked members, sampled if huge).
    # Off the event loop: on a multi-GB bundle this pass is CPU-bound for many minutes, and a
    # starved loop can't service the queue's Redis sockets — the broker read times out and taskiq
    # kills the worker mid-job (observed: death at exactly socket_timeout into the pass).
    kb = await asyncio.to_thread(
        phase1_static,
        job,
        kb,
        storage,
        member_cap=limits.member_cap,
        static_workers=_static_workers(limits.static_workers),
        progress=progress,
    )
    members = _unpacked_members(workspace)

    # STEP 1.5 — preflight checkpoint (domain/preflight.py): if the upload looks like it bundles a
    # runtime installer alongside the art, ASK the researcher before spending the expensive analysis.
    # It never decides (an installer CAN be the artwork). Two shapes of "ask":
    #   * SYNCHRONOUS (CLI) — ``confirm_installer`` is a blocking yes/no prompt, answered inline.
    #   * ASYNC (job/web/drive) — ``on_preflight`` persists the report and, when it needs a decision
    #     and ``confirmed`` is not yet set, the pipeline PAUSES: it returns early with status
    #     AWAITING_CONFIRMATION so the researcher can confirm out-of-band and the job resume
    #     (``confirmed=True``) reuses this already-unpacked workspace.
    # No callback of either kind → skip the checkpoint (back-compat: existing callers run unchanged).
    preflight_mode = host.preflight_mode()
    if preflight_mode != "off":
        pf = preflight(kb, members)
        if preflight_mode == "async":
            with contextlib.suppress(Exception):  # persistence must never fail the analysis
                host.on_preflight(pf)
        if pf.needs_confirmation and not confirmed:
            proceed = host.confirm_installer(pf) if preflight_mode == "sync" else False
            if not proceed:
                installer_note = (
                    f"{len(pf.installers)} installer item(s), "
                    f"{pf.installer_members}/{pf.total_members} members under installer subtrees"
                )
                if preflight_mode == "sync":
                    # Synchronous decline (CLI): a terminal stop with the note (unchanged behaviour).
                    kb.verdict = "preflight: analysis not run — awaiting confirmation (possible bundled runtime)"
                    kb.phase_trace.append(
                        f"preflight: STOPPED — {installer_note}; researcher did not confirm"
                    )
                    return kb
                # Async pause: rest at AWAITING_CONFIRMATION until confirm/cancel comes in.
                kb.status = JobStatus.AWAITING_CONFIRMATION
                kb.verdict = (
                    "preflight: awaiting researcher confirmation (possible bundled runtime)"
                )
                kb.phase_trace.append(
                    f"preflight: PAUSED — {installer_note}; awaiting researcher confirmation"
                )
                return kb

    # ORIENT — the entry-point / work-vs-commodity judgment on the deterministic bundle portrait,
    # AFTER preflight (so the expensive judge is not spent on a bundle the researcher declines, and
    # never re-runs on a resume that paused at preflight) and BEFORE the scope collapse (so an artwork
    # interleaved with its runtime — a Unity build: launcher + Assembly-CSharp.dll inside the runtime-
    # dense tree — is judged, not subtracted blind). Skipped on a cooperative cancel (no wasted model
    # call). Fills the entry point at LLM authority; the verdict feeds the anchor-aware collapse below.
    orient_verdict = BundleVerdict()
    if not host.cancelled():
        orient_verdict = await _orient_phase(kb, workspace, members, reasoner=reasoner)

    # SCOPING — resolve OPAQUE dependency subtrees (the scoping specialist judges; the deterministic
    # detector is the fallback) BEFORE the graph is built, so a bundled runtime never explodes it.
    # The resolved-opaque members are dropped from quick-pass + dispatch too (not artwork logic).
    await _scope_phase(kb, workspace, reasoner=reasoner, cancel=host.cancelled)
    opaque_roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    if opaque_roots:
        # ANCHOR-AWARE collapse (design note §3/§5): drop the commodity BULK, but NEVER the artwork's
        # own anchor — the entry point + the judged WORK members stay visible for dispatch/code-
        # semantics even inside an opaque runtime tree. Without this the Unity launcher +
        # Assembly-CSharp.dll are subtracted with the engine and the work reads as _fallback.
        keep = orient_keep_members(members, kb.entry_point, orient_verdict)
        members = [m for m in members if not _under_any_root(m, opaque_roots) or m in keep]
        if keep:
            kb.phase_trace.append(
                f"scope: kept {len(keep)} artwork anchor member(s) through the opaque collapse"
            )

    # POST-PREFLIGHT PLAN — the sequence that used to be a hand-written ``await _phase(...)`` chain is
    # now a declared, topo-checkable plan (domain/orchestration): same phases, same order, same
    # conditionals. The preflight pause + the opaque-subtree member filter stayed OUTSIDE the plan
    # (they early-return / seed ``ctx.members``); only the post-preflight sequence is the plan.
    ctx = PhaseCtx(
        kb=kb,
        workspace=workspace,
        limits=limits,
        host=host,
        reasoner=reasoner,
        storage=storage,
        deep_reader=deep_reader,
        dispatcher=dispatcher,
        confirmed=confirmed,
        job=job,
        members=members,
    )
    plan = _pipeline_plan()
    # ``inputs`` = the KB fields the pre-plan head (static-1 header + scope) already produced before the
    # first plan phase runs; ``validate_plan`` proves every phase's ``reads`` are met by an input or an
    # earlier phase — a reorder that breaks a data dep (e.g. compose before the graph) raises here.
    validate_plan(plan, inputs={"findings", "entry_point", "opaque_subtrees"})
    try:
        await run_plan(plan, ctx)
    except PipelineCancelled:
        # Cooperative stop mid-plan — the engine propagates rather than swallows. Compose the graceful
        # partial: the always-run tail below (artist-hand + final synthesis) still runs on the best KB
        # so far, exactly as the old hand-wired stop did (the remaining LLM passes are simply skipped).
        kb.phase_trace.append(
            "pipeline: cancelled by researcher — composing partial from evidence so far"
        )

    # THE ARTIST'S HAND — harvest comments / provenance from the (now-decompiled) source for the
    # art-historian layer. Deterministic, bounded, guarded (never crashes the pipeline).
    try:
        from autopsy.domain.artist_hand import harvest_artist_hand

        notes = harvest_artist_hand(workspace, [r.root for r in kb.opaque_subtrees if r.opaque])
        _add_findings(kb, notes)
        if notes:
            kb.phase_trace.append(
                f"artist-hand: harvested {len(notes)} note(s) (comments / author / contact)"
            )
    except Exception as exc:  # belt-and-braces — the harvest must never sink the pipeline
        kb.phase_trace.append(f"artist-hand: harvest FAILED ({exc}) — skipped")

    project(kb)  # final synthesis on the best KB we have
    kb.behavior_map = build_behavior_map(kb)  # final: lift findings+graph -> semantic map
    if deterministic_done_gate(kb):
        kb.status = JobStatus.DONE
        kb.phase_trace.append(
            "done: gate PASS (entry resolved, deps closed, important nodes read, network flagged)"
        )
    else:
        kb.status = JobStatus.DONE_PARTIAL
        kb.phase_trace.append("done-partial: open questions remain (see unknowns/flags)")
    # Coverage ledger — an AUDITABLE partial (prior art: forensics/Coverity report analyzed-vs-skipped
    # so a partial is never a silent truncation). What did this run cover?
    opaque = [r for r in kb.opaque_subtrees if r.opaque]
    collapsed = sum(r.member_count for r in opaque)
    # Surface the network-node cap here (no silent truncation): the graph bounds NETWORK nodes to
    # network_budget, but the network LAYER still records every mined endpoint — so a delta means the
    # graph was trimmed to its most-referenced endpoints while the findings kept them all.
    graphed_net = sum(1 for n in kb.run_graph.nodes if n.role is NodeRole.NETWORK)
    all_endpoints = len(kb.layers.network.endpoints)
    cap_note = ""
    if all_endpoints > graphed_net:
        cap_note = (
            f"; network graph capped to {graphed_net} most-referenced of {all_endpoints} "
            "endpoint(s) (all kept in the network layer/findings)"
        )
    kb.phase_trace.append(
        f"coverage: {len(kb.run_graph.nodes)} graph node(s), {len(kb.findings)} finding(s); "
        f"{len(opaque)} opaque dependency subtree(s) collapsed ({collapsed} member(s) not graphed); "
        f"status={kb.status.value}{cap_note}"
    )
    return kb


__all__ = [
    "Dependency",
    "deterministic_done_gate",
    "kb_unchanged",
    "phase1_static",
    "run_pipeline",
]
