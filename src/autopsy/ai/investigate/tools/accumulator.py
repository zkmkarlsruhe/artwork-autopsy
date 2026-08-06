"""The partial-results accumulator: the per-tool checkpoint, the researcher-guidance / within-session
self-check plumbing, the graceful-partial auto-capture, the KB finding-merge, and the three
accumulator tools (``think`` / ``note_finding`` / ``record_endpoint``).

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`) so this module stays framework-free
at import — only the tool ANNOTATIONS reference it (resolved lazily by pydantic-ai)."""

from __future__ import annotations

import contextlib
import logging
import re
import time
from typing import TYPE_CHECKING

from autopsy.ai.investigate.deps import (
    _MAX_ACTIVITY_CHARS,
    _MAX_ENDPOINTS,
    _MAX_NOTES,
    InvestigationAborted,
    InvestigationDeps,
    _scrub_text,
)
from autopsy.domain.model import (
    DEFAULT_MAX_FINDINGS,
    Finding,
    IntakeReport,
    finding_key,
)

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger("autopsy.ai.investigate")

#: WITHIN-SESSION self-eval: a single analyst session has no step cap (by design), so a thorough model
#: can run one 45-min+ session exhaustively ENUMERATING every endpoint — redundant, since the
#: deterministic layer already captured them all and the scope gate flagged them. Every
#: ``_SELF_EVAL_EVERY`` tool-steps, ride a self-check onto the tool result nudging the analyst to JUDGE
#: the crucial mechanics + FINALIZE rather than enumerate. When the last window added fewer than
#: ``_SELF_EVAL_MIN_NEW`` findings (re-treading), the nudge escalates to "finalize now".
_SELF_EVAL_EVERY = 40
_SELF_EVAL_MIN_NEW = 5
#: Convergence forcing (no human watching an autonomous run → a looping model would run forever). If
#: the analyst produces ~no new yield (findings + recorded endpoints) for this many CONSECUTIVE
#: self-check windows, it is stuck re-treading — force it to finalize (break the loop → the partial
#: doctrine composes the report from what it already captured). NOT a step budget: a productive run
#: adds yield every window (the counter resets), so it is never cut off — only a genuine stall is.
_STALL_FORCE_WINDOWS = 3
#: A3 plan-switch: before the stall breaker force-finalizes, try ONCE to SWITCH the plan (falsify the
#: stalled hypothesis against the oracle, or ask the human to redirect) rather than only ever giving up.
#: Bounded so a persistent stall with a chatty/absent redirect still terminates — after this many
#: reroutes the loop detector finalizes as before.
_MAX_STALL_REROUTES = 1

_SCHEME_URL = re.compile(r"[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>)\]\x00-\x1f]*", re.IGNORECASE)


# ---------------------------------------------------------------------------
# KB merge (the extraction tools fold findings in AS the session runs)
# ---------------------------------------------------------------------------


def _merge_findings(kb: IntakeReport, new: list[Finding]) -> int:
    """Content-deduped, CAPPED fold of ``new`` into ``kb.findings`` — the analyst-session twin of the
    pipeline's ``_add_findings``. Shares the dedup key (``finding_key``) AND the backstop
    (``DEFAULT_MAX_FINDINGS``) so an unpack/deep_read of a vendored-dependency decompile tree (the
    21,674-finding case) can't grow the KB unbounded mid-session. Drops beyond the cap and flags
    ONCE, exactly like the pipeline path (no silent truncation — coverage doctrine)."""
    seen = {finding_key(f) for f in kb.findings}
    added = 0
    dropped = 0
    for f in new:
        key = finding_key(f)
        if key in seen:
            continue
        if 0 < DEFAULT_MAX_FINDINGS <= len(kb.findings):
            dropped += 1
            continue
        seen.add(key)
        kb.findings.append(f)
        added += 1
    if dropped and not any(t.startswith("findings: capped at") for t in kb.phase_trace):
        kb.phase_trace.append(
            f"findings: capped at {DEFAULT_MAX_FINDINGS} (dropped {dropped}+ beyond the backstop)"
        )
        _log.warning("finding cap (analyst): dropped %d beyond %d", dropped, DEFAULT_MAX_FINDINGS)
    return added


# ---------------------------------------------------------------------------
# The per-tool checkpoint + guidance / self-check plumbing
# ---------------------------------------------------------------------------


def _auto_capture_endpoints(deps: InvestigationDeps, text: str, where: str) -> None:
    """SAFETY NET (graceful-partial): auto-record every network endpoint the agent OBSERVES in a
    tool result, so a cancel/death never loses what it saw — the models explore for dozens of steps
    without calling note_finding, and a missed endpoint is an unrestorable work. These are raw
    OBSERVED notes (origin unjudged); the agent still judges them in its final report. Deduped by
    value against the accumulator; bounded so a noisy file can't flood it."""
    if not text or len(deps.notes) >= _MAX_NOTES:
        return
    seen = {str(n.get("summary", "")) for n in deps.notes}
    for m in _SCHEME_URL.finditer(text):
        url = _scrub_text(m.group())
        if len(url) <= len("http://") or url in seen:
            continue
        seen.add(url)
        deps.notes.append(
            {"kind": "endpoint", "summary": url, "citation": where, "auto": "observed"}
        )
        if len(deps.notes) >= _MAX_NOTES:
            return


def _checkpoint(deps: InvestigationDeps, activity: str = "", *, progress: bool = True) -> None:
    """Called at every tool call — the loop's per-turn checkpoint. It does THREE things and no
    throttling of the work itself: (1) emit a progress heartbeat so the researcher sees churn,
    (2) honour a cooperative CANCEL (researcher stops it → compose the partial from notes), (3) only
    if a deadline was EXPLICITLY set (default None → never) enforce it. There is NO step cap and NO
    default time cap — the analysis runs until the picture is coherent or the researcher cancels.

    ``progress=False`` marks a NO-YIELD reflective tool (think / check_messages) that touches no
    evidence: it still counts as a step (``tool_calls``, for windows + reporting) but does NOT advance
    ``progress_calls``, so a loop made only of these trips the idle-node detector instead of masking it."""
    deps.tool_calls += 1
    if progress:
        deps.progress_calls += 1
    # DEV transcript: what the agent is doing, step by step (why it converges / loops / misses). On
    # at DEBUG for the investigate logger; the researcher's churn view is the ``on_activity`` line.
    if activity:
        _log.debug("investigate step %d: %s", deps.tool_calls, activity)
    if deps.on_activity is not None:
        with contextlib.suppress(Exception):  # telemetry never breaks the analysis
            deps.on_activity(
                activity or f"working… {deps.tool_calls} steps, {len(deps.notes)} findings noted"
            )
    # Drain the researcher's unsolicited guidance HERE (rides the existing per-turn poll, alongside
    # cancel) so it is fresh for _attach_guidance to surface on this same tool's result. The
    # researcher may know something the deterministic leads can't carry — a stray guidance note is
    # high-authority (a conservator who knows the work), so it is also recorded as a finding.
    if deps.guidance is not None:
        with contextlib.suppress(Exception):  # the chat channel never breaks the analysis
            for msg in deps.guidance():
                txt = _scrub_text(str(msg)).strip()
                if txt and txt not in deps.pending_guidance:
                    deps.pending_guidance.append(txt)
                    if len(deps.notes) < _MAX_NOTES:
                        deps.notes.append(
                            {
                                "kind": "note",
                                "summary": f"researcher guidance: {txt[:300]}",
                                "citation": "researcher",
                            }
                        )
    if deps.cancel is not None and deps.cancel():
        raise InvestigationAborted("cancelled by researcher")
    if deps.deadline is not None and time.monotonic() >= deps.deadline:
        raise InvestigationAborted("deadline reached")


def _stalled_hypothesis(deps: InvestigationDeps) -> str:
    """The claim the loop is stuck on — the latest recorded finding's summary (best available handle)."""
    for note in reversed(deps.notes):
        summary = str(note.get("summary") or "").strip()
        if summary:
            return summary[:300]
    return ""


def _route_stalled_plan(deps: InvestigationDeps) -> str | None:
    """A3 — when the loop detector trips, try to SWITCH the plan before force-finalizing, instead of
    only ever giving up. Order, each bounded by ``_MAX_STALL_REROUTES``:
      (1) FALSIFICATION (Tier B1 seam — ``deps.falsify``): hand the stalled hypothesis to a backend
          that designs+runs a refuting experiment against the running VM / archive replay and feeds the
          verdict back. NOT wired yet — the hook is here, the backend lands with B1.
      (2) HUMAN-IN-THE-LOOP (``deps.ask``): ask the conservator to redirect past the dead-end.
    Returns a short notice when a reroute happened (caller resets the loop detector + continues), or
    None → nothing to route to (or budget spent) → the caller finalizes exactly as before. Never raises
    (a dead falsify/ask channel must not break the analysis)."""
    if deps.stall_reroutes >= _MAX_STALL_REROUTES:
        return None
    hypothesis = _stalled_hypothesis(deps)
    # (1) Falsification against the oracle — the B1 seam (autopsy's unique running-VM ground truth).
    if deps.falsify is not None:
        with contextlib.suppress(Exception):
            verdict = deps.falsify(hypothesis)
            if verdict:
                deps.stall_reroutes += 1
                if len(deps.notes) < _MAX_NOTES:
                    deps.notes.append(
                        {
                            "kind": "note",
                            "summary": f"falsification: {verdict[:300]}",
                            "citation": "falsify",
                        }
                    )
                return "Routed the stalled hypothesis to a falsification check — continuing."
    # (2) Human redirect — a conservator who knows the work steers past the runtime dead-end.
    if deps.ask is not None:
        with contextlib.suppress(Exception):
            answer = deps.ask(
                "You seem to be re-treading. Is there a specific crucial mechanic or dead-end I should "
                "focus on before I finalize? (reply with the lead, or 'finalize' to stop)"
            )
            txt = _scrub_text(str(answer or "")).strip()
            if txt and txt.lower() != "finalize":
                deps.stall_reroutes += 1
                if txt not in deps.pending_guidance:
                    deps.pending_guidance.append(txt)
                if len(deps.notes) < _MAX_NOTES:
                    deps.notes.append(
                        {
                            "kind": "note",
                            "summary": f"researcher redirect: {txt[:300]}",
                            "citation": "researcher",
                        }
                    )
                return "Researcher redirected the investigation — continuing."
    return None


def _self_eval_notice(deps: InvestigationDeps) -> str | None:
    """A WITHIN-SESSION self-check, due every ``_SELF_EVAL_EVERY`` tool-steps (once per window). The
    deterministic layer already captured every endpoint/component, so the analyst should JUDGE the
    crucial mechanics and FINALIZE — not enumerate. Escalates to 'finalize now' when the last window
    added few findings (re-treading). Returns the notice text, or None when not due."""
    n = deps.tool_calls
    window = n // _SELF_EVAL_EVERY
    if window < 1 or window == deps.self_eval_window:
        return None
    deps.self_eval_window = window
    yield_now = len(deps.notes) + len(
        deps.recorded_endpoints
    )  # both note_finding + record_endpoint count as progress
    new_since = yield_now - deps.notes_at_self_eval
    deps.notes_at_self_eval = yield_now
    notice = (
        f"SELF-CHECK (step {n}, {len(deps.notes)} finding(s) noted): the deterministic layer has "
        "ALREADY recorded every endpoint + component — you do NOT need to enumerate them. Judge the "
        "crucial mechanics/dependencies and FINALIZE when the picture is coherent."
    )
    if new_since < _SELF_EVAL_MIN_NEW:
        deps.stall_windows += 1
        notice += (
            f" The last ~{_SELF_EVAL_EVERY} steps added only {new_since} new finding(s) — you are "
            "re-treading. FINALIZE NOW unless there is a specific crucial gap left to close."
        )
        if deps.stall_windows >= _STALL_FORCE_WINDOWS:
            # No progress for several windows running — a real loop. A3: before giving up, try to
            # SWITCH the plan (falsify the stalled hypothesis against the oracle, or ask the human to
            # redirect). A successful reroute resets the loop detector and continues; otherwise the
            # session finalizes from what it already captured (the researcher's stop, applied
            # automatically when nobody is watching).
            rerouted = _route_stalled_plan(deps)
            if rerouted is not None:
                deps.stall_windows = 0  # the plan switched — give the new direction a fresh window
                notice += " " + rerouted
            else:
                deps.force_finalize = True
                notice += " No progress across multiple checks — the session is finalizing from what you have."
    else:
        deps.stall_windows = (
            0  # a productive window resets the loop detector — long runs are never cut off
        )
    return notice


def _attach_guidance(deps: InvestigationDeps, result: dict) -> dict:
    """Surface drained-but-unseen researcher guidance AND the periodic within-session self-check ON
    this tool's result, so the analyst reads them next turn without polling (``check_messages`` is the
    explicit pull). Guidance persists until popped — a tool whose result we don't wrap defers it one
    call. The self-check rides here too (centralised) so every wrapped tool can carry it when due."""
    if deps.pending_guidance:
        result = {**result, "researcher_guidance": list(deps.pending_guidance)}
        deps.pending_guidance.clear()
    notice = _self_eval_notice(deps)
    if notice:
        result = {**result, "self_check": notice}
    return result


# ---------------------------------------------------------------------------
# The accumulator tools
# ---------------------------------------------------------------------------


def think(ctx: RunContext[InvestigationDeps], thought: str) -> str:
    """Think OUT LOUD — record your current reasoning so the human researcher watching can follow
    your investigation live. Call this liberally: before deciding what to explore next, when you
    form or discard a hypothesis, when you hit a wall, when you make a judgment call. This is your
    INNER VOICE to the researcher (it does not read files — use the other tools for that); a good
    run narrates a clear line of reasoning, not just a sequence of file reads. Returns 'ok'."""
    t = _scrub_text(str(thought)).strip()
    if not t:
        return "empty thought"
    # progress=False: a thought yields no evidence — a think-only loop must not look like progress.
    _checkpoint(ctx.deps, f"thinking: {t[:_MAX_ACTIVITY_CHARS]}", progress=False)
    ctx.deps.last_reasoning = t  # dedup vs any model-emitted narration of the same thought
    # Drive the per-window stall self-check on this path too (it otherwise fires only from
    # _attach_guidance): a model reasoning in circles then gets the FINALIZE nudge + stall count.
    notice = _self_eval_notice(ctx.deps)
    return f"ok — {notice}" if notice else "ok"


def note_finding(
    ctx: RunContext[InvestigationDeps],
    kind: str,
    summary: str,
    citation: str = "",
) -> str | dict:
    """Record ONE finding AS YOU GO (kind: component|endpoint|unknown|risk|note). If the
    session dies, the report is composed from these notes — note early, note often."""
    _checkpoint(ctx.deps, f"noting {kind}: {str(summary)[:120]}")
    if len(ctx.deps.notes) >= _MAX_NOTES:
        return "note limit reached"
    ctx.deps.notes.append(
        {"kind": str(kind)[:40], "summary": str(summary)[:400], "citation": str(citation)[:300]}
    )
    # Route through the notice attacher (the highest-frequency tool) so the periodic within-session
    # self-check reliably reaches the analyst. Plain "noted" unless a notice is due.
    wrapped = _attach_guidance(ctx.deps, {"status": "noted"})
    return wrapped if len(wrapped) > 1 else "noted"


def record_endpoint(
    ctx: RunContext[InvestigationDeps],
    value: str,
    origin: str = "unknown",
    purpose: str = "",
    trigger: str = "",
    method: str = "",
    request: str = "",
    response_use: str = "",
    expected_response: str = "",
    revival: str = "",
    constructed: bool = False,
    member: str = "",
    archived: bool = False,
    archive_snapshot: str = "",
    archive_mimetype: str = "",
    transport: str = "",
    target_date: str = "",
    target_date_source: str = "",
    wildcard_dns: bool = False,
    clean_content: bool = False,
) -> str | dict:
    """Record ONE network endpoint + its revival contract THE MOMENT you finalize it — do NOT save
    endpoints up for ``final_result``. A rich work has many endpoints, each with a full contract;
    cramming them all into the single final reply overflows capped models and truncates the JSON,
    killing the run. Call this once per endpoint instead, then leave ``final_result.endpoints``
    empty. ``origin`` = artwork|runtime|library|installer|placeholder|unknown. Fill
    ``archived``/``archive_*`` from your check_archive/resolve_archive results when you have them.

    The TRANSPORT contract (drives how the VM intercepts the fetch — set from the run mode, NOT
    the file extension): ``transport`` = ``raw_socket`` when the work opens its own TCP socket and
    ignores the system proxy (a Director/Flash PROJECTOR, custom Winsock — needs a transparent
    intercept), ``proxy_aware`` when it goes through WinInet / the host browser (a browser PLUGIN,
    ``URLDownloadToFile``, XHR — a WinInet proxy suffices). The net-call blocks you were handed
    carry a per-block ``transport`` HINT; you set the work-level verdict, evidence-cited.
    ``target_date`` = the era to serve (YYYYMMDD or YYYY) with ``target_date_source`` =
    archive|human|authoring-era (prefer an archive capture date > a year in the work > the
    authoring era). ``wildcard_dns`` = true ONLY when the host is user-typed/constructed (a dead
    name that needs a DNS wildcard to catch). ``clean_content`` = true when the work parses RAW
    bytes (getNetText into a parser) so an injected proxy header bar would corrupt it. Returns
    'recorded'."""
    v = _scrub_text(str(value)).strip()
    if not v:
        return "empty endpoint"
    _checkpoint(ctx.deps, f"recording endpoint: {v[:80]}")
    if len(ctx.deps.recorded_endpoints) >= _MAX_ENDPOINTS:
        return "endpoint limit reached"
    # Lazy import breaks the deps ← report ← tools cycle (report imports the tools' _citation_valid).
    from autopsy.ai.investigate.report import _EndpointOut

    ctx.deps.recorded_endpoints.append(
        _EndpointOut(
            value=v[:600],
            origin=str(origin)[:40],
            constructed=bool(constructed),
            purpose=str(purpose)[:400],
            member=str(member)[:300],
            trigger=str(trigger)[:300],
            method=str(method)[:60],
            request=str(request)[:600],
            response_use=str(response_use)[:600],
            expected_response=str(expected_response)[:600],
            archived=bool(archived),
            archive_mimetype=str(archive_mimetype)[:120],
            archive_snapshot=str(archive_snapshot)[:600],
            revival=str(revival)[:600],
            transport=str(transport)[:40],
            target_date=str(target_date)[:32],
            target_date_source=str(target_date_source)[:32],
            wildcard_dns=bool(wildcard_dns),
            clean_content=bool(clean_content),
        )
    )
    wrapped = _attach_guidance(ctx.deps, {"status": "recorded"})
    return wrapped if len(wrapped) > 1 else "recorded"
