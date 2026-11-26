"""The partial-results accumulator: the per-tool checkpoint, the researcher-guidance / within-session
self-check plumbing, the graceful-partial auto-capture, the KB finding-merge, and the three
accumulator tools (``think`` / ``note_finding`` / ``record_endpoint`` / ``record_unknown`` /
``resolve_unknown``).

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`) so this module stays framework-free
at import — only the tool ANNOTATIONS reference it (resolved lazily by pydantic-ai)."""

from __future__ import annotations

import contextlib
import difflib
import logging
import re
import time
from typing import TYPE_CHECKING, Any

from autopsy.ai.investigate.deps import (
    _MAX_ACTIVITY_CHARS,
    _MAX_ENDPOINTS,
    _MAX_NOTES,
    _MAX_REPEATS_IN_WINDOW,
    InvestigationAborted,
    InvestigationDeps,
    _scrub_text,
)
from autopsy.domain.model import (
    DEFAULT_MAX_FINDINGS,
    Authority,
    Finding,
    IntakeReport,
    Unknown,
    finding_key,
)
from autopsy.domain.own_records import from_own_record, is_own_record
from autopsy.domain.phases.findings import with_target_sha256
from autopsy.domain.phases.synthesis import copy_members
from autopsy.domain.url_hygiene import is_endpoint_address, member_file_ref, own_site_url
from autopsy.textutil import mask_personal_contacts_in

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger("autopsy.ai.investigate")

#: REMOVED 2026-09-09: the within-session self-check (a periodic "judge your own progress" notice
#: riding on tool results, plus the stall-window loop detector and the plan-switch hanging off it).
#: It was compensation for a weakly-agentic model, and it answered a weak model with a second
#: opinion from the same weak model — at the cost of a nudge on every wrapped tool result. What
#: bounds a pathological run is the churn detector in ``loop.py``, which COUNTS (no-progress nodes,
#: repeated calls) rather than judging, plus the session ceiling. Decision: marc, 2026-09-09.

_SCHEME_URL = re.compile(r"[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>)\]\x00-\x1f]*", re.IGNORECASE)


# ---------------------------------------------------------------------------
# KB merge (the extraction tools fold findings in AS the session runs)
# ---------------------------------------------------------------------------


def _merge_findings(kb: IntakeReport, new: list[Finding], *, phase: str = "investigate") -> int:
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
        if key in seen or from_own_record(f):
            continue
        # HUMAN authority folds PAST the cap. The cap exists to stop a decompile tree's bulk
        # output from growing the KB unbounded; a researcher's answer is neither bulk nor
        # re-derivable, and on a big work (14,240 findings measured) the cap is reached long
        # before the analyst gets around to asking. Losing the one irreplaceable input to a
        # backstop aimed at the most replaceable one inverts the priority.
        if (
            f.authority is not Authority.HUMAN
            and 0 < DEFAULT_MAX_FINDINGS <= kb.findings_by_phase.get(phase, 0)
        ):
            dropped += 1
            continue
        seen.add(key)
        kb.findings.append(with_target_sha256(kb, f))
        added += 1
        kb.findings_by_phase[phase] = kb.findings_by_phase.get(phase, 0) + 1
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
    if not text or len(deps.notes) >= _MAX_NOTES or is_own_record(where):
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
        # A REPEATED real call is not progress. The idle detector keys on ``progress_calls`` and
        # any evidence-touching tool used to advance it, so a model re-issuing the same call —
        # deep-reading one member over and over, or alternating between two — kept the detector
        # alive and the session could churn at full LLM cost while the loop believed it was
        # advancing. The call still RUNS and still returns its evidence; it just stops counting
        # as forward motion, which is what the detector is asking about.
        # ponytail: consecutive-plus-window, not a full call history — a model that cycles
        # through more than _PROGRESS_WINDOW distinct labels still evades it; widen the window
        # if that is ever observed.
        label = activity or "(unlabelled)"
        repeats = deps.recent_progress.count(label)
        deps.recent_progress.append(label)
        if repeats < _MAX_REPEATS_IN_WINDOW:
            deps.progress_calls += 1
        else:
            _log.warning(
                "investigate: repeated call not counted as progress (%dx in the last %d): %s",
                repeats + 1,
                deps.recent_progress.maxlen,
                label[:120],
            )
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
        # a capped session's probe names its own stop (``why``); otherwise the researcher stopped it
        raise InvestigationAborted(getattr(deps.cancel, "why", "") or "cancelled by researcher")
    if deps.deadline is not None and time.monotonic() >= deps.deadline:
        raise InvestigationAborted("deadline reached")


_PATH_KEYS = frozenset({"entries", "hits"})


def _attach_guidance(deps: InvestigationDeps, result: Any) -> Any:
    """Surface drained-but-unseen RESEARCHER guidance on this tool's result, so the analyst reads it
    next turn without polling (``check_messages`` is the explicit pull). Guidance persists until
    popped — a tool whose result we don't wrap defers it one call.

    A periodic self-check used to ride along here too. It is gone: see the note at the top of this
    module. A human's redirect still arrives this way; the machine no longer talks to itself."""
    # Not every tool result is a dict: the graph accessors ``top_by_rank`` / ``neighbors`` /
    # ``entry_candidates`` return LISTS. Treating one as a dict raised ``AttributeError: 'list'
    # object has no attribute 'items'`` and killed the whole analyst session (2026-10-07 regression).
    if not isinstance(result, dict):
        if not deps.pending_guidance:
            return mask_personal_contacts_in(result)
        result = {"result": result}
    if deps.pending_guidance:
        result = {**result, "researcher_guidance": list(deps.pending_guidance)}
        deps.pending_guidance.clear()
    # Every tool result passes here: a source slice / strings dump carrying a personal mail address
    # or phone number reaches the model masked (see ``textutil``). ``entries`` (tree listing) and
    # ``hits`` (grep, its text part masked where it is built) carry PATHS the analyst passes back.
    masked = mask_personal_contacts_in({k: v for k, v in result.items() if k not in _PATH_KEYS})
    return {**result, **masked}  # type: ignore[dict-item]


def _untrusted(result: Any) -> dict:
    """Mark a tool result that carries artwork bytes or third-party text: ``"untrusted": True`` as
    the FIRST key (the ``_untrusted`` prompt rule names it), so it survives ``_fit_history``, which
    clips a long result from the end. Apply after :func:`_attach_guidance`; a list is wrapped the
    way ``_attach_guidance`` wraps one."""
    return {"untrusted": True, **(result if isinstance(result, dict) else {"result": result})}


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
    ctx.deps.thoughts.append(t)
    return "ok"


def note_finding(
    ctx: RunContext[InvestigationDeps],
    kind: str,
    summary: str,
    citation: str = "",
) -> str | dict:
    """Record ONE finding AS YOU GO (kind: component|endpoint|unknown|risk|note). If the
    session dies, the report is composed from these notes — note early, note often."""
    _checkpoint(ctx.deps, f"noting {kind}: {str(summary)[:120]}")
    if str(kind).strip().lower() == "unknown":
        _add_unknown(ctx.deps, str(summary))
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
    # ``eatme.pl`` is a FILE of the copy (``.pl`` is also a ccTLD): a relative script reference
    # becomes its own-site URL when the copy is a web mirror, else it is no address at all.
    if ref := member_file_ref(v, copy_members(ctx.deps.kb)):
        if not (site := own_site_url(ref)):
            return (
                f"not recorded: {v[:60]!r} is the file {ref[:120]!r} in the copy, not a network "
                "address. Record the URL the work requests it by, or nothing."
            )
        v = site
    if not is_endpoint_address(v):
        return (
            f"not recorded: {v[:60]!r} is not a network address. Record only a URL, host or IP; "
            "when the work has no endpoint, record nothing."
        )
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


_QUESTION_WORD = re.compile(r"[a-z0-9][a-z0-9._/-]*[a-z0-9]|[a-z0-9]")
_IDENTIFIER = re.compile(r"[0-9._/]")
#: A question restated with a different head ("Platform conflict: …" vs "Platform execution path:
#: …", run 2 2026-10-15: word ratio 0.70, 22 shared words) is the same unknown. Short distinct
#: questions stay apart: under 10 shared words, or each names an identifier the other lacks
#: (``main.ls`` vs ``intro.ls``).
_TWIN_RATIO = 0.65
_TWIN_MIN_SHARED_WORDS = 10


def _twin_unknown(question: str, unknowns: list[Unknown]) -> Unknown | None:
    """The recorded unknown ``question`` restates (word-level difflib match), or None."""
    a = _QUESTION_WORD.findall(question.lower())
    ids_a = {w for w in a if _IDENTIFIER.search(w)}
    for u in unknowns:
        b = _QUESTION_WORD.findall(u.question.lower())
        ids_b = {w for w in b if _IDENTIFIER.search(w)}
        if ids_a - ids_b and ids_b - ids_a:
            continue
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        shared = sum(m.size for m in sm.get_matching_blocks())
        if shared >= _TWIN_MIN_SHARED_WORDS and sm.ratio() >= _TWIN_RATIO:
            return u
    return None


def _add_unknown(
    deps: InvestigationDeps, question: str, why_it_matters: str = "", next_lead: str = ""
) -> str | dict:
    q = _scrub_text(question).strip()[:400]
    if not q:
        return "empty question"
    if any(u.question.lower() == q.lower() for u in deps.unknowns):
        return "already recorded"
    if (twin := _twin_unknown(q, deps.unknowns)) is not None:
        # the twin may come from the prior report, which is artwork material (``_untrusted``)
        return _untrusted(
            {
                "status": "already recorded as a near-identical unknown, not added",
                "existing_question": twin.question,
                "existing_status": twin.status,
                "how_to_update": "resolve_unknown(question_prefix=<start of existing_question>, "
                "status=open|partial|answered, citations=[label:path:line, …])",
            }
        )
    if len(deps.unknowns) >= _MAX_NOTES:
        return "unknown limit reached"
    deps.unknowns.append(
        Unknown(
            question=q,
            why_it_matters=_scrub_text(why_it_matters).strip()[:400],
            next_lead=_scrub_text(next_lead).strip()[:400],
        )
    )
    return "recorded"


def record_unknown(
    ctx: RunContext[InvestigationDeps],
    question: str,
    why_it_matters: str = "",
    next_lead: str = "",
) -> str | dict:
    """Record ONE open question about the work the moment you hit it: what is unresolved, why it
    matters for running or restoring the work, and the next lead that could answer it. It carries
    into the next session until resolve_unknown sets it answered. Returns 'recorded'."""
    _checkpoint(ctx.deps, f"recording unknown: {str(question)[:120]}")
    status = _add_unknown(ctx.deps, str(question), str(why_it_matters), str(next_lead))
    if isinstance(status, dict):
        return _untrusted(_attach_guidance(ctx.deps, status))
    wrapped = _attach_guidance(ctx.deps, {"status": status})
    return wrapped if len(wrapped) > 1 else status


def resolve_unknown(
    ctx: RunContext[InvestigationDeps],
    question_prefix: str,
    status: str,
    citations: list[str] | None = None,
) -> str | dict:
    """Set the status of ONE recorded unknown, including those carried from a prior session.
    ``question_prefix`` = the start of its question; ``status`` = open|partial|answered;
    ``citations`` = label:path:line locators into files you read (e.g. ``unpacked:dir/a.ls:12-30``).
    answered needs at least one that checks out; anything else (a quote, a path without a line) is
    kept as an unverified note and the status drops to partial. Every unknown needs a status before
    final_result. Returns 'updated'."""
    # Lazy import breaks the deps ← report ← tools cycle (navigation is a sibling tool module).
    from autopsy.ai.investigate.tools.navigation import _answers_unknown, _cite_range

    deps = ctx.deps
    st = str(status).strip().lower()
    _checkpoint(deps, f"resolving unknown ({st}): {str(question_prefix)[:100]}")
    if st not in ("open", "partial", "answered"):
        return f"not updated: status must be open, partial or answered, not {st[:20]!r}"
    cites = [c for c in (str(x).strip()[:300] for x in (citations or [])[:12]) if c]
    if st == "answered" and not cites:
        return "not updated: an answered unknown needs at least one citation"
    prefix = _scrub_text(str(question_prefix)).strip().lower()
    hit = next(
        (
            i
            for i, u in enumerate(deps.unknowns)
            if prefix and u.question.lower().startswith(prefix)
        ),
        None,
    )
    if hit is None:
        # the questions may come from the prior report, which is artwork material (``_untrusted``)
        return _untrusted(
            {
                "status": "not found",
                "open_unknowns": [
                    u.question[:120] for u in deps.unknowns if u.status != "answered"
                ][:20],
            }
        )
    u = deps.unknowns[hit]
    # A locator stays in answered_by even when it fails here: the report's grounding drops and
    # counts it (hallucinated), so the confidence tally stays honest.
    locators = [c for c in cites if _cite_range(c) is not None]
    prose = [c for c in cites if _cite_range(c) is None]
    checked = [c for c in locators if _answers_unknown(deps, c, set())]
    # already answered (this session or carried) or backed by an earlier citation → stays answered
    downgraded = (
        st == "answered"
        and not checked
        and u.status != "answered"
        and not any(_answers_unknown(deps, c, set()) for c in u.answered_by)
    )
    deps.unknowns[hit] = u.model_copy(
        update={
            "status": "partial" if downgraded else st,
            "answered_by": list(dict.fromkeys([*u.answered_by, *locators])),
            "notes": list(dict.fromkeys([*u.notes, *prose]))[:12],
        }
    )
    if downgraded or len(checked) < len(locators):
        failed = [c for c in locators if c not in checked]
        reply: dict = {"status": "updated as partial" if downgraded else "updated"}
        if downgraded:
            reply["why"] = (
                "answered needs a label:path:line citation into a file you read; "
                "the rest is kept as an unverified note"
            )
        if failed:
            reply["citations_not_found"] = failed
        return _attach_guidance(deps, reply)
    wrapped = _attach_guidance(deps, {"status": "updated"})
    return wrapped if len(wrapped) > 1 else "updated"
