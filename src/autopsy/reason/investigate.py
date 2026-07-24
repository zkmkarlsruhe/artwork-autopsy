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
    (:func:`_checkpoint`, in every tool) emits a progress heartbeat so the researcher sees churn and
    honours the cooperative cancel. A deadline is optional runaway-insurance only, off by default.
  * GROUNDING — every citation is validated post-hoc against real workspace paths / run-graph
    node ids; hallucinations are dropped + counted and confidence is downgraded.

``pydantic_ai`` imports are LAZY (inside :func:`run_investigation`) and confined to ``reason/``
(the charter seam — enforced by ``scripts/check_import_ban.py``; the per-line ``noqa: TID251``
carries ruff's project-wide ban).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from autopsy.config import Settings
from autopsy.domain.model import (
    Authority,
    ComponentRecord,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    InvestigationReport,
    Layer,
    Workspace,
)
from autopsy.domain.ports import DeepReader
from autopsy.domain.scoping import is_library_artifact_name, is_vendored_artifact
from autopsy.reason.graph_nav import graph_accessors, match_citation, score_entry_candidates
from autopsy.reason.pydanticai import _bounded_digest, _load_playbook, _load_prompt

if TYPE_CHECKING:  # type-only — the module loads framework-free
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger(__name__)

# ── per-tool-result caps (a cap per TURN, not a cap on the loop — same as graph_nav) ─────────
_MAX_TOOL_RESULT = 6000  # chars of any one JSON-ish tool payload
# Context-budget (measured on a real 39-turn Groq transcript): tool-return payloads accumulate and
# get re-sent EVERY turn — a linear blow-up (~40k→48k tok/turn) that TPM-kills long runs at ~turn 50.
# Keep the last N turns' tool results verbatim; stub OLDER ones (the payload is still on disk, so the
# analyst re-reads if it needs it — lossless). N=8 caps context at a flat ~20k/turn (~2x tail
# throughput on a fixed TPM cap); the experiment found 6-8 the sweet spot, stub == drop >> summarize.
_KEEP_LAST_TOOL_TURNS = 8
_MAX_READ_BYTES = 8000  # hard ceiling on one read_slice
_MAX_GREP_HITS = 30
_MAX_GREP_FILE_BYTES = 512_000  # per-file read cap while grepping
_MAX_TREE_ENTRIES = 200
_MAX_NOTES = 400  # note_finding accumulator bound (a runaway model can't flood memory)
_MAX_ENDPOINTS = 200  # record_endpoint accumulator bound (structured endpoints + revival contracts)
#: Per-session cap on WAYBACK SPECIALIST spawns. Each ``resolve_archive`` is a ~180s sub-agent; a
#: work with a cluster of dead academic endpoints (5 host.example.ac.uk endpoints) would otherwise let the
#: analyst chain them until the job wall-clock is exhausted and it hard-fails. Past this, the tool
#: fast-returns and the analyst infers remaining endpoints from code.
_MAX_RESOLVE_ARCHIVE = 5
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
#: The tool-step stall detector above can't see a NO-TOOL churn — a weakly-agentic model emitting text
#: instead of tool calls loops with zero tool execution, so ``tool_calls`` never advances. Break the run
#: after this many consecutive iter-loop nodes with NO tool executed. High enough that a healthy turn
#: (model request → tool) never trips it; low vs the 200+ idle nodes a real churn produces.
_MAX_IDLE_NODES = 30
#: Per-tool retry budget for the analyst agent. pydantic-ai defaults to 1 → a single hallucinated /
#: malformed tool call (a flaky-model session case: ``read_bytes``, which is not a tool) kills the session. Give the model
#: a few chances to snap to a real tool before the run is declared dead (step cap is the real bound).
_TOOL_RETRIES = 4

# ── prompt-lead bounds (leads are seeds, not the corpus) ─────────────────────────────────────
_MAX_LEAD_BLOCKS = 12
_MAX_INDICATOR_LINES = 120  # one line per distinct net indicator (cheap; the literal is in the prompt)
_MAX_LEAD_BLOCK_CHARS = 400
_MAX_PRIOR_CHARS = 8_000
_MAX_TREE_PROMPT_LINES = 80

#: File suffixes read as TEXT by read_slice/grep (everything else → printable strings).
_TEXT_SUFFIXES = frozenset(
    {
        ".txt",
        ".md",
        ".html",
        ".htm",
        ".xml",
        ".json",
        ".ini",
        ".cfg",
        ".conf",
        ".bat",
        ".sh",
        ".command",
        ".plist",
        ".rdf",
        ".js",
        ".css",
        ".desktop",
        ".inf",
        ".log",
        ".csv",
        ".yaml",
        ".yml",
        ".toml",
        ".properties",
        ".ls",
        ".lasm",
        ".as",
        ".cs",
        ".java",
        ".j",
        ".py",
        ".lua",
        ".pl",
        ".tcl",
        ".c",
        ".cpp",
        ".h",
        ".rs",
    }
)


class InvestigationAborted(Exception):
    """Raised INSIDE a tool to cut the loop (wall-clock deadline) — caught by the partial path."""


# ---------------------------------------------------------------------------
# Deps — what the tools may touch (jail roots resolved ONCE, up front)
# ---------------------------------------------------------------------------


@dataclass
class InvestigationDeps:
    """Everything one analyst session's tools operate on."""

    kb: IntakeReport
    roots: list[tuple[str, Path]]  # (label, RESOLVED absolute dir) — the jail
    notes: list[dict[str, object]] = field(default_factory=list)
    # Endpoints recorded ONE-BY-ONE via ``record_endpoint`` as the analyst finalizes each revival
    # contract — so the big endpoint list never has to be crammed into the single ``final_result`` tool
    # call (which truncates + 400s on capped-completion models like qwen3.6-27b's 16k limit). Merged
    # with any endpoints the model still inlines in ``final_result`` (back-compat) in ``_to_report``.
    recorded_endpoints: list[_EndpointOut] = field(default_factory=list)
    deep_reader: DeepReader | None = None
    deadline: float | None = None  # time.monotonic() horizon; None = UNBOUNDED (default — no time cap)
    on_activity: Callable[[str], None] | None = None  # progress heartbeat (the researcher's churn view)
    cancel: Callable[[], bool] | None = None  # cooperative cancel — True → stop, compose partial
    # Human-in-the-loop chat (both optional — headless/CLI/tests run unchanged when absent):
    ask: Callable[[str], str | None] | None = None  # BLOCKING: post a question, wait for the answer (None = unavailable/skipped)
    guidance: Callable[[], list[str]] | None = None  # NON-blocking: drain the researcher's unsolicited notes
    # Spawn the WAYBACK SPECIALIST sub-agent (endpoint, era, response_use) → archive verdict dict.
    # None → no archive backend; the analyst falls back to code-inference for the revival contract.
    spawn_wayback: Callable[[str, str, str], Any] | None = None
    # Cheap archival TRIAGE (urls, era) → per-url {archivable, likelihood} via one CDX sweep. None →
    # no archive backend; the analyst resolves directly (bounded). Run before the expensive spawn.
    prognose_archives: Callable[[list[str], str], Any] | None = None
    pending_guidance: list[str] = field(default_factory=list)  # drained-but-not-yet-surfaced guidance
    last_reasoning: str = ""  # last emitted reasoning line (dedup — a restating model shouldn't spam)
    tool_calls: int = 0
    resolve_archive_calls: int = 0  # spent wayback-specialist spawns (bounded — each is a ~180s sub-agent)
    self_eval_window: int = 0  # which _SELF_EVAL_EVERY window last fired a self-check (dedup)
    notes_at_self_eval: int = 0  # yield (notes + recorded endpoints) at the last self-check
    stall_windows: int = 0  # CONSECUTIVE self-check windows with ~no new yield (loop detector)
    force_finalize: bool = False  # set when stalled too long → the loop breaks to compose the partial


def _resolved_roots(workspace: Workspace) -> list[tuple[str, Path]]:
    """Resolve every workspace root ONCE (symlinks flattened) — the jail boundaries."""
    out: list[tuple[str, Path]] = []
    for r in workspace.roots:
        p = Path(r.path).resolve()
        if p.is_dir():
            out.append((r.label, p))
    return out


class _JailDeps(Protocol):
    """The shared surface the jail/telemetry helpers touch — satisfied structurally by both
    ``InvestigationDeps`` (the analyst session) and ``graph_refine.GraphDeps`` (the cartographer),
    so those helpers work for either without a nominal-type mismatch."""

    roots: list[tuple[str, Path]]
    on_activity: Callable[[str], None] | None
    last_reasoning: str


def _resolve_jailed(deps: _JailDeps, path: str) -> Path | None:
    """Resolve ``path`` to a real file/dir INSIDE one of the jail roots, or ``None``.

    Accepts ``label:relative/path`` or a bare relative path (tried against every root, first hit
    wins). The candidate is fully resolved (symlinks followed) and must land inside its root —
    a ``../`` traversal or a symlink pointing outside the workspace resolves outside and is
    rejected. Absolute paths are re-anchored as relative (never trusted as-is).
    """
    raw = (path or "").strip()
    label = None
    if ":" in raw and not raw.startswith("/"):
        head, _, rest = raw.partition(":")
        if any(head == lbl for lbl, _ in deps.roots):
            label, raw = head, rest
    rel = raw.lstrip("/").strip()
    if not rel or rel in (".", ".."):
        return None
    for lbl, root in deps.roots:
        if label is not None and lbl != label:
            continue
        cand = (root / rel).resolve()
        if cand.exists() and cand.is_relative_to(root):
            return cand
    return None


_SURROGATES = re.compile(r"[\ud800-\udfff]")


def _scrub_text(s: str) -> str:
    """Model-bound text must be strict UTF-8. Filenames decoded with surrogateescape (classic-Mac
    archives: a ``[mac].sit`` StuffIt archive) carry lone surrogates that crash the
    transport encode and kill the session before turn 1 — replace them with U+FFFD."""
    return _SURROGATES.sub("�", s)


def _rel_label(deps: _JailDeps, p: Path) -> str:
    """Render an absolute jailed path back as ``label:relative/path`` (the citation frame)."""
    for lbl, root in deps.roots:
        if p.is_relative_to(root):
            return _scrub_text(f"{lbl}:{p.relative_to(root).as_posix()}")
    return _scrub_text(p.name)


_SCHEME_URL = re.compile(r"[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>)\]\x00-\x1f]*", re.IGNORECASE)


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


def _checkpoint(deps: InvestigationDeps, activity: str = "") -> None:
    """Called at every tool call — the loop's per-turn checkpoint. It does THREE things and no
    throttling of the work itself: (1) emit a progress heartbeat so the researcher sees churn,
    (2) honour a cooperative CANCEL (researcher stops it → compose the partial from notes), (3) only
    if a deadline was EXPLICITLY set (default None → never) enforce it. There is NO step cap and NO
    default time cap — the analysis runs until the picture is coherent or the researcher cancels."""
    deps.tool_calls += 1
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
    yield_now = len(deps.notes) + len(deps.recorded_endpoints)  # both note_finding + record_endpoint count as progress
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
            # No progress for several windows running — a real loop. Stop it: the session finalizes
            # from what it already captured (the researcher's stop, applied automatically when nobody
            # is watching). One last explicit chance to self-finalize before the loop breaks.
            deps.force_finalize = True
            notice += (
                " No progress across multiple checks — the session is finalizing from what you have."
            )
    else:
        deps.stall_windows = 0  # a productive window resets the loop detector — long runs are never cut off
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


#: Max chars of one reasoning/result line pushed to the researcher's live view (keep it a glance,
#: not a wall — the analyst's own text can run long).
_MAX_ACTIVITY_CHARS = 300


def _activity(deps: _JailDeps, msg: str) -> None:
    """Push ONE narration line to the researcher's live view — a pure emit (no step count, no cancel,
    no guidance-drain; that is ``_checkpoint``'s job). Used for the OUTCOME of a tool ('→ 8 hits') and
    for the analyst's own reasoning, so the researcher sees not just WHAT tool ran but what it found
    and why. Telemetry only: a broken sink never touches the analysis."""
    if deps.on_activity is None:
        return
    text = _scrub_text(str(msg or "")).strip()
    if not text:
        return
    with contextlib.suppress(Exception):
        deps.on_activity(text[:_MAX_ACTIVITY_CHARS])


def _emit_reasoning(deps: _JailDeps, node: Any) -> None:
    """Surface the analyst's own THINKING for a model-response node — its narration (``text``) and,
    on reasoning models, its explicit chain (``thinking``). This is the difference between the
    researcher seeing 'read_slice X' and seeing 'the .dcr is afterburned, I need ProjectorRays to
    reach the Lingo'. The structured final answer rides a tool call (output_type), not a TextPart, so
    it is never double-emitted here. Deduped against the last line so a model that restates doesn't
    spam. Best-effort: any shape mismatch is swallowed (never break the loop over telemetry)."""
    mr = getattr(node, "model_response", None)
    if mr is None:
        return
    for part in getattr(mr, "parts", []):
        kind = getattr(part, "part_kind", "")
        if kind not in ("text", "thinking"):
            continue
        txt = _scrub_text(str(getattr(part, "content", "") or "")).strip()
        if not txt or txt == deps.last_reasoning:
            continue
        deps.last_reasoning = txt
        _activity(deps, f"thinking: {txt}")


def _is_texty(p: Path, head: bytes) -> bool:
    return p.suffix.lower() in _TEXT_SUFFIXES or (bool(head) and b"\x00" not in head[:1024])


# ---------------------------------------------------------------------------
# Structured output schema (parsed HERE — charter rule #4; plain pydantic, framework-free)
# ---------------------------------------------------------------------------

from pydantic import BaseModel, Field  # noqa: E402  (kept near the schemas for readability)


class _EntryOut(BaseModel):
    """The artwork's OWN entry chain head, as evidenced (llm-fallback authority at parse time)."""

    path: str
    kind: str = "unknown"
    evidence: str = ""


class _ComponentOut(BaseModel):
    """One crucial component; ``evidence`` citations are 'label:path:line' or run-graph node ids."""

    name: str
    role: str = ""
    summary: str = ""
    evidence: list[str] = Field(default_factory=list)
    connections: list[str] = Field(default_factory=list)


class _EndpointOut(BaseModel):
    """One network endpoint, judged GENERICALLY (never set-fitting), with its REVIVAL CONTRACT — the
    request/response the artwork expects, so a conservator can serve a stand-in (runtime-agnostic)."""

    value: str
    #: artwork | runtime | library | installer | placeholder | unknown. ``placeholder`` = a
    #: documentation example / field-default (``example.com``, a help-doc URL) — a real-looking domain
    #: that is NOT an endpoint the work actually reaches; it is EXCLUDED from the revival tasks. This
    #: is the judgment that replaces the old hardcoded placeholder deny-list (tools extract, LLM judges).
    origin: str = "unknown"
    constructed: bool = False  # built at runtime from parts (report the template)
    purpose: str = ""
    member: str = ""  # the component it was evidenced in, if file-scoped
    # --- the revival contract (generic across runtimes; empty when not derivable) ---
    trigger: str = ""  # what initiates it: startup | user action | timer | event
    method: str = ""  # the verb: GET | POST | navigate | socket | stream (not the runtime API name)
    request: str = ""  # how the URL/request is built (+ payload) — the template + variable parts
    response_use: str = ""  # how the code CONSUMES the result (the evidence for expected_response)
    expected_response: str = ""  # WHAT THE ARTWORK WANTS BACK — inferred format+shape to serve
    archived: bool = False  # the Internet Archive has an era-matched capture (from resolve_archive)
    archive_mimetype: str = ""  # the archived response's content-type (ground truth)
    archive_snapshot: str = ""  # a fetchable web.archive.org replay of the chosen capture
    revival: str = ""  # concrete: serve the archived capture / a stub of the inferred format


class _InvestigationOutput(BaseModel):
    """The analyst session's final structured reply (the agent's ``output_type``)."""

    what_it_is: str = ""
    runtime: str = ""
    entry_point: _EntryOut | None = None
    bundled_runtime_excluded: str = ""
    components: list[_ComponentOut] = Field(default_factory=list)
    endpoints: list[_EndpointOut] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    unexplored: list[str] = Field(default_factory=list)
    fidelity_risks: list[str] = Field(default_factory=list)
    confidence: str = "low"
    complete: bool = True  # False = the analyst wants another session (picture not yet coherent)
    summary: str = ""


# ---------------------------------------------------------------------------
# KB merge (the extraction tools fold findings in AS the session runs)
# ---------------------------------------------------------------------------


def _produced_paths(new: list[Finding]) -> list[str]:
    """HOST paths the readers persisted (``detail.outdir``/``report_path``) — the tool-result
    manifest the analyst reads next turn via the nav tools."""
    out: set[str] = set()
    for f in new:
        for key in ("outdir", "report_path"):
            v = f.detail.get(key)
            if isinstance(v, str) and v:
                out.add(v)
    return sorted(out)


def _member_manifest(kb: IntakeReport, target: str) -> list[dict[str, object]]:
    """The produced-output records ALREADY in the KB for ``target`` (the repeat-call manifest).

    The KB findings themselves are the record: any finding for this member that names a persisted
    host path (``detail.outdir`` / ``report_path``) — decompile trees, exports, reports. Robust
    against direct reader calls that bypassed the run-graph flag (the findings still landed).
    """
    out: list[dict[str, object]] = []
    for f in kb.findings:
        if (f.target_path or "") != target:
            continue
        paths = {k: v for k in ("outdir", "report_path") if (v := f.detail.get(k))}
        if paths:
            out.append({"kind": f.kind, "summary": f.summary[:160], **paths})
    return out[:12]


def _merge_findings(kb: IntakeReport, new: list[Finding]) -> int:
    """Content-deduped fold of ``new`` into ``kb.findings`` (mirrors the pipeline's accretion key)."""
    seen = {(f.kind, f.layer.value, f.summary, f.target_path or "") for f in kb.findings}
    added = 0
    for f in new:
        key = (f.kind, f.layer.value, f.summary, f.target_path or "")
        if key in seen:
            continue
        seen.add(key)
        kb.findings.append(f)
        added += 1
    return added


# ---------------------------------------------------------------------------
# Prompt assembly — deterministic leads seed the session (doctrine intact)
# ---------------------------------------------------------------------------


def _tree_summary(deps: InvestigationDeps, limit: int = _MAX_TREE_PROMPT_LINES) -> str:
    lines: list[str] = []
    for lbl, root in deps.roots:
        lines.append(f"[{lbl}] {root.name}/")
        for p in sorted(root.rglob("*")):
            if len(lines) >= limit:
                lines.append("… (tree truncated — use list_tree)")
                return "\n".join(lines)
            if p.is_file():
                lines.append(f"  {lbl}:{p.relative_to(root).as_posix()} ({p.stat().st_size}B)")
    return "\n".join(lines)


def _unreached_members(kb: IntakeReport, cap: int = 15) -> list[str]:
    """Member nodes with NO edge path from the entry node (the design's residual-sweep flag:
    a config file nothing references, a second launcher, a stray payload). Empty when there is
    no graph or no entry node."""
    graph = kb.run_graph
    if graph is None or not graph.nodes:
        return []
    adj: dict[str, list[str]] = {}
    for e in graph.edges:
        adj.setdefault(e.src, []).append(e.dst)
        adj.setdefault(e.dst, []).append(e.src)  # undirected reach: "connected to the entry web"
    entry = next((n.id for n in graph.nodes if n.role.value == "entry"), None)
    if entry is None:
        ep = kb.entry_point.path if kb.entry_point is not None else None
        entry = next((n.id for n in graph.nodes if ep and n.id == ep), None)
    if entry is None:
        return []
    seen = {entry}
    stack = [entry]
    while stack:
        for m in adj.get(stack.pop(), []):
            if m not in seen:
                seen.add(m)
                stack.append(m)
    out = [
        f"{n.id} [{n.role.value}]"
        for n in graph.nodes
        if n.id not in seen
        and not n.id.startswith("__")
        and n.role.value not in ("network", "dll", "runtime")
    ]
    return out[:cap]


def _deterministic_leads(kb: IntakeReport) -> str:
    """The seed leads: entry point, ranked entry candidates, net-call blocks, capability +
    runtime findings (incl. the catalog's per-runtime ``investigation_hints``)."""
    parts: list[str] = []
    if kb.entry_point is not None:
        parts.append(
            f"Entry point ({kb.entry_point.authority.value}): {kb.entry_point.path} "
            f"[{kb.entry_point.kind}] — {kb.entry_point.evidence}"
        )
    if kb.run_graph is not None and kb.run_graph.nodes:
        cands = score_entry_candidates(kb.run_graph)
        if cands:
            parts.append("Ranked entry candidates (deterministic):\n" + json.dumps(cands)[:3000])
        top = sorted(
            (n for n in kb.run_graph.nodes if not n.id.startswith("__")),
            key=lambda n: getattr(n, "rank", 0.0) or 0.0,
            reverse=True,
        )[:10]
        if top:
            parts.append(
                "Top-ranked graph nodes (orientation — start here):\n"
                + "\n".join(f"- {n.id} [{n.role.value}]" for n in top)
            )
        unreached = _unreached_members(kb)
        if unreached:
            parts.append(
                "UNREACHED by the run graph (residual sweep — unvisited ≠ unimportant; decide "
                "whether each matters):\n" + "\n".join(f"- {u}" for u in unreached)
            )
        # ACTIONABLE unknowns to characterise inline. When the network-scope gate is active (too many
        # endpoints for the automated system → the researcher scopes them), EXCLUDE the external-link
        # kind so it does not flood the characterise lead — those endpoints go through the scope path
        # below. The SPECIFIC kinds (form-submit, backend-call, plugin-invocation) — few and high-value
        # — are always surfaced for inline characterisation.
        actionable = [
            an
            for an in kb.run_graph.nodes
            if an.detail.get("actionable")
            and not an.id.startswith("__")
            and not (kb.network_scope_required and an.detail.get("actionable") == "external-link")
        ]
        if actionable:
            arows: list[str] = []
            for an in actionable[:_MAX_INDICATOR_LINES]:
                d = an.detail
                tags = " ".join(
                    str(t)
                    for t in (d.get("actionable"), d.get("method"), d.get("backend_kind"))
                    if t
                )
                ref = f" from {d['referrer']}" if d.get("referrer") else ""
                site = f' @ {str(d["call_site"])[:120]}' if d.get("call_site") else ""
                arows.append(
                    f"- {an.id} [{tags}] source_in_bundle={bool(d.get('source_in_bundle'))}{ref}{site}"
                )
            parts.append(
                "ACTIONABLE UNKNOWNS — thing(s) that DO something / reach out: a form-submit, a backend "
                "call (XHR/fetch/getNetText/getURL), an external-link the work reaches, a plugin "
                "invocation, or a constructed target. CHARACTERISE each INLINE: read the source at its "
                "call_site (read_slice — the backend's own source is IN the bundle wherever "
                "source_in_bundle=True, e.g. a returned .pl/.cgi), decide WHAT it does and whether it is "
                "LOAD-BEARING (its fetch/response/load IS the artwork — a generative-input backend, the "
                "3D-object loader) or incidental (a hit counter, a guestbook, a plugin-download link), "
                "then record a REVIVAL CONTRACT via record_endpoint (trigger, method, what it "
                "returns/loads, how to revive: reimplement / serve-from-archive / stub). Judge "
                "GENERICALLY from the source + call_site — never from the name:\n" + "\n".join(arows)
            )
    # Network-scope gate: too many endpoints for the automated system to judge → the researcher
    # scopes. Replace the "judge every endpoint" mandate with the scoping instruction so the analyst
    # does NOT try to evaluate hundreds of URLs (they stay recorded in the network layer/findings).
    if kb.network_scope_required:
        n = len(kb.layers.network.endpoints)
        scope = ""
        for f in kb.findings:
            if f.detail.get("signal") == "network-scope" and f.detail.get("researcher_scope"):
                scope = f"\nRESEARCHER SCOPE: {f.detail['researcher_scope']}\nPursue ONLY these."
                break
        if kb.network_scoped and scope:
            parts.append(f"NETWORK SCOPE — {n} endpoint(s); the researcher has scoped them.{scope}")
        else:
            parts.append(
                f"‼ NETWORK SCOPE — {n} distinct endpoint(s): TOO MANY to auto-judge. They are already "
                "recorded in the network layer for the researcher. Do NOT try to judge them all and do "
                "NOT call resolve_archive on them — the researcher decides which are artwork-essential. "
                "Note this as an open item and move on to the rest of the work."
            )
    # MANDATORY network-endpoint review (conservation MUST): ONE line per DISTINCT network indicator
    # — the matched literal is IN the prompt (the agent sees every URL/net-op, incl. .dir seed URLs,
    # and read_slices ``source`` only for surrounding code). A missed endpoint = an unrestorable work.
    for f in kb.findings:
        if kb.network_scope_required:
            break  # scoping gate active — the per-indicator mandate is replaced by the message above
        mandate = f.detail.get("mandate")
        lines = f.detail.get("indicator_lines")
        if not (mandate and isinstance(lines, list) and lines):
            continue
        rows = "\n".join(
            f"  {r.get('source', '?')} @{r.get('offset', '?')}: {str(r.get('line', ''))[:_MAX_LEAD_BLOCK_CHARS]}"
            for r in lines[:_MAX_INDICATOR_LINES]
        )
        total = f.detail.get("indicator_total", "?")
        parts.append(
            f"‼ MANDATORY NETWORK REVIEW — {total} indicator site(s) → {len(lines)} distinct:\n"
            f"{mandate}\nEvery distinct network indicator (JUDGE each; read_slice <source> for code):\n"
            f"{rows}"
        )
    caps = [
        f"- {f.summary}"
        for f in kb.findings
        if f.detail.get("signal") == "capability" and not f.detail.get("net_call_blocks")
    ][:10]
    if caps:
        parts.append("Capability findings:\n" + "\n".join(caps))
    hints: list[str] = []
    for f in kb.findings:
        if f.kind == "runtime-suggestion":
            h = str(f.detail.get("investigation_hints") or "").strip()
            rt = str(f.detail.get("runtime") or f.detail.get("module_id") or "runtime")
            if h:
                hints.append(f"[{rt}] {h}")
    if hints:
        parts.append("Per-runtime investigation hints (catalog):\n" + "\n".join(hints[:5]))
    return "\n\n".join(parts) or "(no deterministic leads — start from list_tree + the graph)"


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


# ---------------------------------------------------------------------------
# Output → domain report (grounding validated post-hoc; parsing lives here)
# ---------------------------------------------------------------------------


def _coerce_conf(value: str, *, default: Confidence = Confidence.LOW) -> Confidence:
    try:
        return Confidence(value.strip().lower())
    except (ValueError, AttributeError):
        return default


_CITE_LINE_RE = re.compile(r":(\d+)(?:-\d+)?$")


def _citation_valid(deps: InvestigationDeps, citation: str, node_ids: set[str]) -> bool:
    """A citation is REAL when it anchors to a run-graph node (tolerant match) or resolves to a
    file inside the workspace jail (an optional ``:line[-range]`` suffix is stripped first)."""
    c = str(citation).strip()
    if not c:
        return False
    if node_ids and match_citation(c, node_ids) is not None:
        return True
    return _resolve_jailed(deps, _CITE_LINE_RE.sub("", c)) is not None


def _endpoint_finding(ep: _EndpointOut, conf: Confidence, source_tool: str) -> Finding:
    """One judged endpoint → the SAME Finding shape ``opine_network`` produced (downstream
    artifacts/web-report unchanged)."""
    origin = (ep.origin or "unknown").lower()
    member = ep.member or ""
    where = Path(member).name if member else "bundle"
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"{origin} endpoint in {where}: {ep.value}"[:400],
        detail={
            "url": ep.value,
            "origin": origin,  # the LLM's judgment (artwork/runtime/library/installer)
            "constructed": bool(ep.constructed),
            "purpose": ep.purpose,
            "status": "likely-dead",
            # the revival contract (generic): the request + what response the artwork wants back +
            # the archive ground truth. ``handling`` stays for back-compat; ``revival`` is specific.
            "trigger": ep.trigger,
            "method": ep.method,
            "request": ep.request,
            "response_use": ep.response_use,
            "expected_response": ep.expected_response,
            "archived": bool(ep.archived),
            "archive_mimetype": ep.archive_mimetype,
            "archive_snapshot": ep.archive_snapshot,
            "revival": ep.revival,
            "handling": "proxy/serve-from-archive",
            "via": "investigator",
        },
        evidence=f"agentic investigation over the evidence workspace ({source_tool})",
        source_tool=f"investigate/{source_tool}",
        # an artwork endpoint is a stronger conservation fact than runtime boilerplate
        confidence=conf if origin == "artwork" else Confidence.LOW,
        target_path=member or None,
    )


def _merged_endpoints(out: _InvestigationOutput, deps: InvestigationDeps) -> list[_EndpointOut]:
    """The endpoints the analyst recorded ONE-BY-ONE via ``record_endpoint`` (each a small tool call,
    so the final reply never has to carry them all) UNION any it still inlined in ``final_result``
    (back-compat), deduped by value — the recorded one wins (it carries the revival contract). This is
    the whole point: a rich work's endpoint list no longer has to fit in one output tool call."""
    seen: dict[str, _EndpointOut] = {}
    for e in list(deps.recorded_endpoints) + list(out.endpoints):
        v = e.value.strip()
        if v and v not in seen:
            seen[v] = e
    return list(seen.values())


def _to_report(
    out: _InvestigationOutput,
    deps: InvestigationDeps,
    *,
    steps: int,
    model_name: str,
) -> InvestigationReport:
    """Parse + GROUND the structured output into the domain report (charter rule #4)."""
    kb = deps.kb
    endpoints = _merged_endpoints(out, deps)
    node_ids = {n.id for n in kb.run_graph.nodes} if kb.run_graph is not None else set()

    # Ground every component citation; hallucinations are dropped + counted.
    hallucinated: list[str] = []
    components: list[ComponentRecord] = []
    for c in out.components[:40]:
        valid_cites = []
        for cite in c.evidence[:12]:
            if _citation_valid(deps, cite, node_ids):
                valid_cites.append(str(cite))
            else:
                hallucinated.append(str(cite))
        components.append(
            ComponentRecord(
                name=c.name[:200],
                role=c.role[:120],
                summary=c.summary[:400],
                evidence=valid_cites,
                connections=[str(x)[:200] for x in c.connections[:16]],
            )
        )

    self_conf = _coerce_conf(out.confidence)
    conf = (
        Confidence.HIGH
        if self_conf is Confidence.HIGH and not hallucinated
        else (
            Confidence.MEDIUM
            if not hallucinated and self_conf is Confidence.MEDIUM
            else Confidence.LOW
        )
    )

    # Entry point: promotable only when it resolves to a REAL member inside the jail, AND is not a
    # bundled third-party LIBRARY. A commodity lib (``byte-buddy-1.15.1.jar`` in a ``lib/`` classpath)
    # is never the artwork's entry — when no real launcher/Main-Class exists (a Gradle ``bin/``+``lib/``
    # distro), the analyst otherwise guesses a lib jar. Reject it here so the entry stays unresolved
    # (honest) rather than pointing a conservator at a dependency. (commodity gate, mirrors the
    # requires-gate in graph projection.)
    ep: EntryPoint | None = None
    entry_exists = False
    if out.entry_point is not None and out.entry_point.path:
        _ep_path = out.entry_point.path
        _is_commodity = is_vendored_artifact(_ep_path) or is_library_artifact_name(_ep_path)
        entry_exists = not _is_commodity and _resolve_jailed(deps, _ep_path) is not None
        if entry_exists:
            ep = EntryPoint(
                path=out.entry_point.path,
                kind=out.entry_point.kind or out.runtime or "unknown",
                authority=Authority.LLM_FALLBACK,  # never overrides a deterministic header
                evidence=f"investigator (grounded): {out.entry_point.evidence}"[:400],
                confidence=conf,
            )

    findings: list[Finding] = [
        _endpoint_finding(e, conf, model_name) for e in endpoints[:30] if e.value.strip()
    ]
    # MUST-capture reconciliation: fold in every endpoint the agent OBSERVED via its tools but did
    # not put in its final list (a missed endpoint = an unrestorable work). These ride as
    # unjudged-observed so a conservator verifies them; the guarantee holds even on a complete run.
    judged = {e.value.strip() for e in endpoints}
    for n in deps.notes:
        if n.get("auto") != "observed":
            continue
        val = str(n.get("summary", "")).strip()
        if val and val not in judged:
            judged.add(val)
            findings.append(
                _endpoint_finding(
                    _EndpointOut(
                        value=val,
                        origin="observed-unjudged",
                        member=str(n.get("citation", "")),
                    ),
                    Confidence.LOW,
                    f"{model_name}/observed",
                )
            )
    what = out.what_it_is.strip()
    if what:
        findings.append(
            Finding(
                kind="identification",
                layer=Layer.GUEST,
                summary=what[:400],
                detail={
                    "runtime": out.runtime,
                    "bundled_runtime_excluded": out.bundled_runtime_excluded,
                    "components": [c.name for c in components][:20],
                    "endpoints": [e.value for e in endpoints][:20],
                },
                evidence=f"agentic investigation ({steps} step(s))",
                source_tool=f"investigate/{model_name}",
                confidence=conf,
                target_path=(ep.path if ep else None),
            )
        )
    for risk in out.fidelity_risks[:12]:
        r = str(risk).strip()
        if r:
            findings.append(
                Finding(
                    kind="fidelity_risk",
                    layer=Layer.GUEST,
                    summary=r[:400],
                    detail={"risk": r, "layer": "guest", "via": "investigator"},
                    evidence="agentic investigation (flagged, verify in rvmc)",
                    source_tool=f"investigate/{model_name}",
                    confidence=Confidence.LOW,
                )
            )

    grounding = {
        "citations_valid": sum(len(c.evidence) for c in components),
        "citations_hallucinated": hallucinated,
        "entry_exists": entry_exists,
        "steps": steps,
        "tool_calls": deps.tool_calls,
    }
    note = (
        f"investigate: entry={out.entry_point.path if out.entry_point else '—'} "
        f"components={len(components)} endpoints={len(endpoints)} "
        f"unknowns={len(out.unknowns)} unexplored={len(out.unexplored)} conf={conf.value} "
        f"cites_ok={grounding['citations_valid']} hallucinated={len(hallucinated)} "
        f"steps={steps} complete={out.complete}"
    )
    return InvestigationReport(
        what_it_is=what,
        runtime=out.runtime,
        entry_point=ep,
        components=components,
        findings=findings,
        unknowns=[str(u)[:400] for u in out.unknowns[:40]],
        unexplored=[str(u)[:400] for u in out.unexplored[:40]],
        notes=list(deps.notes),
        confidence=conf,
        complete=bool(out.complete),
        partial=False,
        grounding=grounding,
        note=note,
    )


def _partial_report(deps: InvestigationDeps, reason: str) -> InvestigationReport:
    """The graceful-partial doctrine: compose the report from the ``note_finding`` accumulator
    when the session died (gateway/step-cap/wall-clock/tool failure). Never empty-handed."""
    kb = deps.kb
    node_ids = {n.id for n in kb.run_graph.nodes} if kb.run_graph is not None else set()
    components: list[ComponentRecord] = []
    unknowns: list[str] = []
    findings: list[Finding] = []
    hallucinated: list[str] = []
    # Endpoints recorded one-by-one via record_endpoint survive a death WITH their revival contracts
    # (richer than the value-only note-based ones below) — the whole reason recording is incremental.
    recorded_vals = {e.value.strip() for e in deps.recorded_endpoints if e.value.strip()}
    findings.extend(_endpoint_finding(e, Confidence.LOW, "partial") for e in deps.recorded_endpoints)
    for n in deps.notes:
        kind = str(n.get("kind", "note"))
        summary = str(n.get("summary", ""))[:400]
        citation = str(n.get("citation", "")).strip()
        cites: list[str] = []
        if citation:
            if _citation_valid(deps, citation, node_ids):
                cites = [citation]
            else:
                hallucinated.append(citation)
        if kind == "component" and summary:
            components.append(ComponentRecord(name=summary[:200], evidence=cites))
        elif kind == "unknown" and summary:
            unknowns.append(summary)
        elif kind == "endpoint" and summary and summary.strip() not in recorded_vals:
            findings.append(
                _endpoint_finding(
                    _EndpointOut(value=summary, origin="unknown", member=citation),
                    Confidence.LOW,
                    "partial",
                )
            )
    unknowns.append(f"session incomplete: {reason}"[:400])
    note = (
        f"investigate: PARTIAL ({reason}) — composed from {len(deps.notes)} note(s): "
        f"{len(components)} component(s), {len(findings)} endpoint(s), "
        f"{len(unknowns)} unknown(s), tool_calls={deps.tool_calls}"
    )
    return InvestigationReport(
        components=components,
        findings=findings,
        unknowns=unknowns,
        notes=list(deps.notes),
        confidence=Confidence.LOW,
        complete=False,
        partial=True,
        grounding={
            "citations_valid": sum(len(c.evidence) for c in components),
            "citations_hallucinated": hallucinated,
            "tool_calls": deps.tool_calls,
            "died": reason,
        },
        note=note,
    )


# ---------------------------------------------------------------------------
# The session
# ---------------------------------------------------------------------------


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
                    part.content = f"{_STUB_PREFIX}{getattr(part, 'tool_name', '?')} — re-call if needed]"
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
            parts.append("EXPLORER DRAFT VERDICT (a starting point — correct + complete it):\n" + draft)
    parts.append("Now synthesize the DEFINITIVE structured verdict from this evidence.")
    return _scrub_text("\n\n".join(parts))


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
    )
    if not deps.roots:
        return _partial_report(deps, "empty evidence workspace (no readable roots)")
    try:
        from pydantic_ai import Agent, RunContext  # noqa: TID251
        from pydantic_ai.capabilities import ProcessHistory  # noqa: TID251
        from pydantic_ai.usage import UsageLimits  # noqa: TID251
    except ImportError as exc:
        return _partial_report(deps, f"pydantic_ai unavailable: {exc}")
    # The tool functions below annotate ``ctx: RunContext[...]``; the lazy import means the name
    # is not a module global, so make the forward-ref resolvable (same move as reason.pydanticai).
    globals()["RunContext"] = RunContext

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
        system_prompt=_system_prompt(settings.investigate.prompt),
        toolsets=list(extra_toolsets or []),
        capabilities=[
            ProcessHistory(_repair_tool_names(_valid_tools)),
            # Bound the growing context: stub tool-return payloads older than the recent window so
            # long runs don't blow past the provider's per-minute token cap (see _KEEP_LAST_TOOL_TURNS).
            ProcessHistory(_trim_tool_history(_KEEP_LAST_TOOL_TURNS)),
        ],
        # A flaky model HALLUCINATES a tool name (a flaky-model session case: called ``read_bytes``, which does not exist) —
        # with pydantic-ai's default retries=1 a single bad call raises UnexpectedModelBehavior and
        # kills the whole session. Give the model room to self-correct to a real tool. The step cap +
        # request_limit remain the real runaway backstops.
        retries=_TOOL_RETRIES,
    )

    # -- read-only navigation tools (path-jailed) ---------------------------

    @agent.tool
    def list_tree(
        ctx: RunContext[InvestigationDeps], path: str = "", max_entries: int = 100
    ) -> dict:
        """List files under a workspace dir (or all roots when path=''). Paths are 'label:rel/path'."""
        _checkpoint(ctx.deps, f"listing files under {path or 'the workspace'}")
        cap = min(int(max_entries or 100), _MAX_TREE_ENTRIES)
        entries: list[str] = []
        if path:
            base = _resolve_jailed(ctx.deps, path)
            if base is None or not base.is_dir():
                _activity(ctx.deps, f"→ no such workspace dir: {path}")
                return {"error": f"no such workspace dir: {path}"}
            scopes = [base]
        else:
            scopes = [root for _, root in ctx.deps.roots]
        truncated = False
        for scope in scopes:
            for p in sorted(scope.rglob("*")):
                if len(entries) >= cap:
                    truncated = True
                    break
                if p.is_file():
                    entries.append(f"{_rel_label(ctx.deps, p)} ({p.stat().st_size}B)")
            if truncated:
                break
        _activity(ctx.deps, f"→ {len(entries)} file(s){' (truncated)' if truncated else ''}")
        return _attach_guidance(ctx.deps, {"entries": entries, "truncated": truncated})

    @agent.tool
    def grep_sources(ctx: RunContext[InvestigationDeps], pattern: str, max_hits: int = 20) -> dict:
        """Regex-search the workspace's TEXT files. Hits come back as 'label:path:line: text'."""
        _checkpoint(ctx.deps, f"searching for /{pattern}/")
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            _log.warning("investigate grep_sources: bad regex %r (%s)", pattern, exc)
            _activity(ctx.deps, f"→ bad pattern: {exc}")
            return {"error": f"bad pattern: {exc}"}
        cap = min(int(max_hits or 20), _MAX_GREP_HITS)
        hits: list[str] = []
        files_hit: set[str] = set()
        truncated = False
        for _, root in ctx.deps.roots:
            for p in sorted(root.rglob("*")):
                if len(hits) >= cap:
                    truncated = True
                    break
                if not p.is_file() or p.stat().st_size > _MAX_GREP_FILE_BYTES:
                    continue
                try:
                    head = p.open("rb").read(2048)
                    if not _is_texty(p, head):
                        continue
                    text = p.read_bytes()[:_MAX_GREP_FILE_BYTES].decode("utf-8", "replace")
                except OSError as exc:
                    _log.debug("investigate grep_sources: skipped unreadable %s (%s)", p, exc)
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if rx.search(line):
                        hit = f"{_rel_label(ctx.deps, p)}:{i}: {line.strip()[:200]}"
                        hits.append(hit)
                        files_hit.add(_rel_label(ctx.deps, p))
                        _auto_capture_endpoints(ctx.deps, line, f"{_rel_label(ctx.deps, p)}:{i}")
                        if len(hits) >= cap:
                            break
            if truncated:
                break
        _activity(
            ctx.deps,
            f"→ {len(hits)} match(es) in {len(files_hit)} file(s)"
            f"{' (capped)' if truncated else ''}",
        )
        return _attach_guidance(ctx.deps, {"hits": hits, "truncated": truncated})

    @agent.tool
    def read_slice(
        ctx: RunContext[InvestigationDeps], path: str, start_line: int = 1, max_bytes: int = 4000
    ) -> dict:
        """Read a bounded slice of one workspace file: text for text files, printable strings
        for binaries. The ONLY way to see file content."""
        _checkpoint(ctx.deps, f"reading {path}")
        f = _resolve_jailed(ctx.deps, path)
        if f is None or not f.is_file():
            _activity(ctx.deps, f"→ no such workspace file: {path}")
            return {"error": f"no such workspace file: {path}"}
        cap = min(int(max_bytes or 4000), _MAX_READ_BYTES)
        label = _rel_label(ctx.deps, f)
        try:
            head = f.open("rb").read(2048)
            if _is_texty(f, head):
                lines = f.read_bytes().decode("utf-8", "replace").splitlines()
                start = max(1, int(start_line or 1))
                out_lines: list[str] = []
                size = 0
                for i, line in enumerate(lines[start - 1 :], start):
                    entry = f"{i}: {line}"
                    size += len(entry) + 1
                    if size > cap:
                        break
                    out_lines.append(entry)
                body = "\n".join(out_lines)
                _auto_capture_endpoints(ctx.deps, body, label)
                urls = len(set(_SCHEME_URL.findall(body)))
                _activity(
                    ctx.deps,
                    f"→ {label}: {len(out_lines)} line(s)"
                    f"{f'; saw {urls} URL(s)' if urls else ''}",
                )
                return _attach_guidance(ctx.deps, {"path": label, "text": body})
            raw = f.open("rb").read(cap)
        except OSError as exc:
            _log.warning("investigate read_slice: could not read %s (%s)", path, exc)
            _activity(ctx.deps, f"→ could not read {label}: {exc}")
            return {"error": str(exc)}
        strings = [s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e]{5,}", raw)[:80]]
        joined = "\n".join(strings)
        _auto_capture_endpoints(ctx.deps, joined, label)
        urls = len(set(_SCHEME_URL.findall(joined)))
        _activity(
            ctx.deps,
            f"→ {label}: binary, {len(strings)} printable string(s)"
            f"{f'; saw {urls} URL(s)' if urls else ''}",
        )
        return _attach_guidance(ctx.deps, {"path": label, "strings": strings})

    # -- graph tools (the SHARED graph_nav accessors) -----------------------

    graph = kb.run_graph
    accessors = graph_accessors(graph, score_entry_candidates(graph)) if graph is not None else {}

    def _graph_call(name: str, **kwargs: Any) -> Any:
        fn = accessors.get(name)
        if fn is None:
            return {"error": "no run graph available"}
        result = fn(**kwargs)
        payload = _scrub_text(json.dumps(result, default=str))
        if len(payload) > _MAX_TOOL_RESULT:
            # A sliced JSON string no longer parses — hand the model the truncated TEXT, never
            # json.loads it (crashes on any big graph result).
            return {"truncated_json": payload[:_MAX_TOOL_RESULT]}
        return json.loads(payload)

    @agent.tool
    def entry_candidates(ctx: RunContext[InvestigationDeps]) -> Any:
        """Deterministically-scored ranked entry candidates with per-signal provenance."""
        _checkpoint(ctx.deps)
        result = accessors["entry_candidates"]() if accessors else {"error": "no run graph"}
        return _attach_guidance(ctx.deps, result) if isinstance(result, dict) else result

    @agent.tool
    def top_by_rank(ctx: RunContext[InvestigationDeps], k: int = 10) -> Any:
        """Top run-graph components by PageRank."""
        _checkpoint(ctx.deps)
        return _attach_guidance(ctx.deps, _graph_call("top_by_rank", k=min(int(k or 10), 25)))

    @agent.tool
    def get_node(ctx: RunContext[InvestigationDeps], id: str) -> Any:
        """Deterministic facts for one run-graph node id."""
        _checkpoint(ctx.deps)
        return _attach_guidance(ctx.deps, _graph_call("get_node", id=id))

    @agent.tool
    def neighbors(ctx: RunContext[InvestigationDeps], id: str, direction: str = "both") -> Any:
        """Graph edges in/out of a node (imports/reads/entry-of/connects)."""
        _checkpoint(ctx.deps)
        return _attach_guidance(ctx.deps, _graph_call("neighbors", id=id, direction=direction))

    # -- the partial-results accumulator ------------------------------------

    @agent.tool
    def think(ctx: RunContext[InvestigationDeps], thought: str) -> str:
        """Think OUT LOUD — record your current reasoning so the human researcher watching can follow
        your investigation live. Call this liberally: before deciding what to explore next, when you
        form or discard a hypothesis, when you hit a wall, when you make a judgment call. This is your
        INNER VOICE to the researcher (it does not read files — use the other tools for that); a good
        run narrates a clear line of reasoning, not just a sequence of file reads. Returns 'ok'."""
        t = _scrub_text(str(thought)).strip()
        if not t:
            return "empty thought"
        _checkpoint(ctx.deps, f"thinking: {t[:_MAX_ACTIVITY_CHARS]}")
        ctx.deps.last_reasoning = t  # dedup vs any model-emitted narration of the same thought
        return "ok"

    @agent.tool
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

    @agent.tool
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
    ) -> str | dict:
        """Record ONE network endpoint + its revival contract THE MOMENT you finalize it — do NOT save
        endpoints up for ``final_result``. A rich work has many endpoints, each with a full contract;
        cramming them all into the single final reply overflows capped models and truncates the JSON,
        killing the run. Call this once per endpoint instead, then leave ``final_result.endpoints``
        empty. ``origin`` = artwork|runtime|library|installer|placeholder|unknown. Fill
        ``archived``/``archive_*`` from your check_archive/resolve_archive results when you have them.
        Returns 'recorded'."""
        v = _scrub_text(str(value)).strip()
        if not v:
            return "empty endpoint"
        _checkpoint(ctx.deps, f"recording endpoint: {v[:80]}")
        if len(ctx.deps.recorded_endpoints) >= _MAX_ENDPOINTS:
            return "endpoint limit reached"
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
            )
        )
        wrapped = _attach_guidance(ctx.deps, {"status": "recorded"})
        return wrapped if len(wrapped) > 1 else "recorded"

    # -- human-in-the-loop chat (optional — no researcher attached → graceful) --------

    @agent.tool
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

    @agent.tool
    def check_messages(ctx: RunContext[InvestigationDeps]) -> dict:
        """Read any UNSOLICITED guidance the researcher has sent (they can chime in at any time,
        without you asking). Call this when you pause to decide what to explore next — the
        researcher may be steering you away from a runtime dead-end or toward the real artwork.
        Guidance also rides on other tool results, so this is just the explicit check."""
        _checkpoint(ctx.deps, "check_messages")
        msgs = list(ctx.deps.pending_guidance)
        ctx.deps.pending_guidance.clear()
        if not msgs:
            return {"guidance": [], "note": "no new researcher guidance"}
        return {"guidance": msgs}

    # ``era`` is ``str | int``: the model often emits a bare year (``2001``), and strict-validating
    # providers (Groq) 400 a number against a ``str``-only schema before our ``str(era)`` coercion can
    # run — killing the session. Accepting both lets the schema pass whichever type the model emits;
    # the body normalizes to ``str`` regardless. Lenient providers (GWDG) never exposed this.
    @agent.tool
    async def check_archive(
        ctx: RunContext[InvestigationDeps], urls: list[str], era: str | int = ""
    ) -> dict:
        """CHEAP triage — which of these dead endpoints did the Internet Archive actually capture, and
        roughly how well? ONE fast CDX sweep over the whole cluster, NOT the expensive per-URL resolve.

        Call this ONCE with a batch of artwork endpoints (ideally all on the same host) BEFORE
        ``resolve_archive``. Returns per-url ``{archivable, likelihood: high|medium|low|none,
        best_timestamp, best_variant, why}``. Then call ``resolve_archive`` ONLY on the ``high``/
        ``medium`` ones; ``none`` was never archived (skip it — infer the response from the code).
        It is cheap (~1s) — prefer it over guessing which URLs are worth resolving."""
        _checkpoint(ctx.deps, "check_archive")
        eps = [str(u).strip() for u in (urls or []) if str(u).strip()]
        if not eps:
            return {"ok": False, "error": "no urls given"}
        if ctx.deps.prognose_archives is None:
            return {"ok": False, "note": "no archive backend — infer expected responses from the code"}
        out = await ctx.deps.prognose_archives(eps, str(era))
        return _attach_guidance(ctx.deps, out if isinstance(out, dict) else {"ok": False})

    @agent.tool
    async def resolve_archive(
        ctx: RunContext[InvestigationDeps], endpoint: str, era: str | int = "", response_use: str = ""
    ) -> dict:
        """Ask the WAYBACK SPECIALIST what a dead ARTWORK endpoint originally served — the ground
        truth for revival. Call this for each artwork-essential endpoint once you know the era and
        how the work consumes the response (``response_use``). The specialist queries the Internet
        Archive (snapshots → closest → fetch the raw bytes) and returns whether it was archived, the
        content-type, a fetchable snapshot, and what a stand-in must serve. Returns
        {"archived": false, ...} if never archived / no backend — then rely on your code inference.
        Use SPARINGLY (once per real endpoint); it is a spawned sub-agent, not a cheap lookup."""
        ep = str(endpoint).strip()
        if not ep:
            return {"error": "empty endpoint"}
        _checkpoint(ctx.deps, f"resolve_archive: {ep[:70]}")
        if ctx.deps.kb.network_scope_required and not ctx.deps.kb.network_scoped:
            # Too many endpoints to auto-judge — the researcher must scope first (not an automated call).
            return {
                "archived": False,
                "note": (
                    "network scope requires the researcher to select artwork-essential endpoints — "
                    "this run does not auto-resolve them (they are recorded in the network layer)"
                ),
            }
        if ctx.deps.spawn_wayback is None:
            return {
                "archived": False,
                "note": "no archive backend — infer the expected response from how the code consumes it",
            }
        if ctx.deps.resolve_archive_calls >= _MAX_RESOLVE_ARCHIVE:
            # Budget spent — a URL cluster must not let the specialist eat the whole wall-clock.
            return {
                "archived": False,
                "note": (
                    f"resolve budget spent ({_MAX_RESOLVE_ARCHIVE} archive spawns) — "
                    "infer the remaining endpoints' responses from how the code consumes them"
                ),
            }
        ctx.deps.resolve_archive_calls += 1
        verdict = await ctx.deps.spawn_wayback(ep, str(era), str(response_use))
        # record the ground truth so a cancel/death keeps it (a resolved response = revival-critical)
        if isinstance(verdict, dict) and len(ctx.deps.notes) < _MAX_NOTES:
            ctx.deps.notes.append(
                {
                    "kind": "note",
                    "summary": f"archive[{ep[:80]}]: archived={verdict.get('archived')} "
                    f"mime={verdict.get('mimetype', '')} — {str(verdict.get('revival', ''))[:200]}",
                    "citation": str(verdict.get("snapshot_url", "") or "wayback"),
                }
            )
        return _attach_guidance(ctx.deps, dict(verdict) if isinstance(verdict, dict) else {"archived": False})

    # -- extraction tools (EXISTING deterministic code paths only) ----------

    @agent.tool
    async def unpack(ctx: RunContext[InvestigationDeps], member: str) -> dict:
        """Unpack ONE nested archive/installer/disk-image member (magic-gated, existing unpack
        bridge). New members land in the workspace; read them with list_tree/read_slice next."""
        _checkpoint(ctx.deps, f"unpacking {member}")
        f = _resolve_jailed(ctx.deps, member)
        if f is None or not f.is_file():
            _activity(ctx.deps, f"→ no such workspace file: {member}")
            return {"status": "error", "reason": f"no such workspace file: {member}"}
        try:
            from autopsy.static.tools.unpack import unpack as _unpack_tool
        except Exception as exc:  # pragma: no cover — slim build without the tool
            return {"status": "unavailable", "reason": f"unpack tool not importable: {exc}"}
        produced = f.parent / f"{f.name}.unpacked"
        pre_existed = produced.is_dir()  # a re-run extracts INTO the existing tree (merge)
        try:
            # The extractors are BLOCKING subprocess/stdlib work (up to 300-600 s) — run them off
            # the event loop so the agent session's loop (and its wall-clock ticks) stay live.
            new = await asyncio.to_thread(_unpack_tool, str(f), ctx.deps.kb)
        except Exception as exc:
            _log.warning("investigate unpack tool failed on %s: %s", member, exc)
            _activity(ctx.deps, f"→ unpack failed: {str(exc)[:120]}")
            return {"status": "error", "reason": str(exc)[:300]}
        added = _merge_findings(ctx.deps.kb, new)
        _activity(ctx.deps, f"→ unpacked {Path(member).name}: {added} new finding(s)")
        result: dict[str, object] = {
            "status": "ok",
            "new_findings": added,
            "produced": _rel_label(ctx.deps, produced) if produced.is_dir() else None,
            "summaries": [_scrub_text(fi.summary[:160]) for fi in new[:8]],
        }
        if pre_existed and produced.is_dir():
            result["note"] = "merged into existing .unpacked (dest dir pre-existed)"
        return _attach_guidance(ctx.deps, result)

    @agent.tool
    async def deep_read(
        ctx: RunContext[InvestigationDeps], member: str, force: bool = False
    ) -> dict:
        """Deep-read ONE member via the existing routed deep-readers (ProjectorRays/JADX/ilspycmd/
        FFDec/AssetRipper/Ghidra…). Decompiled output persists under the analysis root (the result
        lists the produced host paths — read them with list_tree/grep/read_slice next); findings
        fold into the KB. A member already deep-read returns its existing manifest instead of
        re-running, and a member whose routed side-car is missing returns a structured
        "unavailable" verdict — pass force=true to override either."""
        _checkpoint(ctx.deps, f"deep-reading {member} (decompile)")
        f = _resolve_jailed(ctx.deps, member)
        if f is None or not f.is_file():
            _activity(ctx.deps, f"→ no such workspace file: {member}")
            return {"status": "error", "reason": f"no such workspace file: {member}"}
        reader = ctx.deps.deep_reader
        if reader is None:
            _activity(ctx.deps, "→ no deep-reader configured")
            return {"status": "unavailable", "reason": "no deep-reader configured"}
        # -- repeat-call guard: run-graph node flag + KB-side manifest (either alone suffices;
        # the manifest also covers direct reader calls that bypassed the graph flag) ----------
        graph = ctx.deps.kb.run_graph
        node = None
        if graph is not None:
            rel = _rel_label(ctx.deps, f).partition(":")[2]
            nid = match_citation(rel, {n.id for n in graph.nodes}) if rel else None
            node = graph.get(nid) if nid else None
        manifest = _member_manifest(ctx.deps.kb, str(f))
        if not force and ((node is not None and node.deep_read) or manifest):
            _activity(ctx.deps, f"→ already deep-read {Path(member).name} — output on disk")
            return {
                "status": "already-read",
                "manifest": manifest,
                "hint": "output already on disk — grep/read it; pass force=true to re-run",
            }
        # -- per-runtime availability (the router's map): a routed runtime whose side-car is
        # absent gets a structured verdict up front; force=true still runs the always-on
        # pure-Python half of that reader ---------------------------------------------------
        avail_fn = getattr(reader, "availability", None)
        route_fn = getattr(reader, "route_runtime", None)
        if not force and callable(avail_fn) and callable(route_fn):
            try:
                rt = str(route_fn(str(f), ctx.deps.kb))
                ok, why = avail_fn().get(rt, (True, ""))
            except Exception:  # a probe failure must not block the read itself
                ok, rt, why = True, "", ""
            if not ok:
                _activity(ctx.deps, f"→ {rt} side-car unavailable ({why}) — deferred")
                return {
                    "status": "unavailable",
                    "reason": f"{rt}: {why}",
                    "hint": "force=true still runs the reader's always-on pure-Python half",
                }
        try:
            # The readers' pure-Python halves do BLOCKING multi-MiB reads/parses — run the whole
            # (async) reader on a worker thread with its own event loop so the agent session's
            # loop stays live (the side-car execs inside it are already async).
            new = await asyncio.to_thread(asyncio.run, reader.deep_read_binary(str(f), ctx.deps.kb))
        except Exception as exc:  # a side-car death must not sink the session
            _log.warning("investigate deep_read failed on %s: %s", member, exc)
            _activity(ctx.deps, f"→ deep-read failed: {str(exc)[:120]}")
            return {"status": "error", "reason": str(exc)[:300]}
        added = _merge_findings(ctx.deps.kb, new)
        if node is not None:
            node.deep_read = True  # the run-graph dedup flag (repeat guard above)
        first = _scrub_text(new[0].summary[:120]) if new else ""
        _activity(
            ctx.deps,
            f"→ deep-read {Path(member).name}: {added} finding(s)"
            f"{f' — {first}' if first else ''}",
        )
        return _attach_guidance(
            ctx.deps,
            {
                "status": "ok",
                "new_findings": added,
                "produced": [_scrub_text(p) for p in _produced_paths(new)],
                "summaries": [_scrub_text(fi.summary[:160]) for fi in new[:10]],
            },
        )

    # NO step cap by default — the wall-clock deadline (checked in every tool) is the honest bound,
    # so a work with any number of endpoints gets reviewed to completion or gracefully cut on time.
    # A positive max_steps is only a runaway backstop; None → request_limit unset (unlimited).
    cap = step_cap if step_cap is not None else settings.investigate.max_steps
    # ``UsageLimits()`` DEFAULTS request_limit to 50 — so "no cap" must pass request_limit=None
    # EXPLICITLY, else a hidden 50-step cap silently starves the mandate review (bit us live).
    # Now that every tool has registered, fill the valid-name set the history repair snaps to (best-
    # effort: a private attr, guarded — an empty set still leaves the strip fallback that fixes a space).
    with contextlib.suppress(Exception):
        _valid_tools.update(getattr(agent._function_toolset, "tools", {}))

    limits = UsageLimits(request_limit=cap)  # cap is None → unlimited; a positive int → runaway backstop
    # Drive the loop with ``agent.iter`` (not ``agent.run``) so we can surface the analyst's OWN
    # reasoning to the researcher between tool calls — the transparency win. Same result object at the
    # end (``run.result`` == what ``agent.run`` returns), same usage_limits, same partial doctrine.
    explore_died: str | None = None
    try:
        result = None
        # No-tool churn detector: a weakly-agentic model (qwen3.6-27b, gemini-flash) can emit its intent
        # as PLAIN TEXT instead of a tool call — pydantic-ai re-requests, the model repeats, and the run
        # churns LLM calls forever with ZERO tools executing (measured: gemini-flash ran 278 calls / $2.67
        # before a kill). That never advances ``tool_calls``, so the per-window stall detector (which keys
        # on tool-steps) can't see it. Count consecutive loop nodes with no tool execution; past
        # _MAX_IDLE_NODES it is churn → finalize from what we have.
        last_tc, idle_nodes = deps.tool_calls, 0
        async with agent.iter(_user_prompt(kb, deps), deps=deps, usage_limits=limits) as run:
            async for node in run:
                _emit_reasoning(deps, node)  # narration/thinking per model turn (guarded telemetry)
                if deps.tool_calls != last_tc:  # a tool ran → real progress, reset the idle counter
                    last_tc, idle_nodes = deps.tool_calls, 0
                else:
                    idle_nodes += 1
                if idle_nodes >= _MAX_IDLE_NODES and not deps.force_finalize:
                    _log.warning("investigate: no-tool churn (%d idle nodes) — forcing finalize", idle_nodes)
                    deps.force_finalize = True
                if deps.force_finalize:  # loop detector tripped — stop a non-converging model gracefully
                    _log.warning("investigate: stall detected (loop) — forcing finalize")
                    break
            result = run.result
    except Exception as exc:  # wall-clock / gateway / tool death → the partial doctrine
        _log.warning("investigate session died (%s: %s)", type(exc).__name__, exc)
        explore_died = f"{type(exc).__name__}: {exc}"[:300]
    with contextlib.suppress(Exception):  # env-gated transcript dump (context-budget experiment; no-op normally)
        if (_dump := os.getenv("AUTOPSY_DUMP_MESSAGES")) and result is not None:
            Path(_dump).write_bytes(result.all_messages_json())

    explorer_out = result.output if result is not None else None
    steps = result.usage.requests if result is not None else deps.tool_calls

    # LAYER 3 — FINALIZE (layered-model design): the explorer's job was to GATHER (drive tools, record
    # endpoints + notes). Producing the structured VERDICT is a different task — one focused shot over
    # ALL the accumulated evidence, no tools — that a reasoning model does best (and is flaky at in the
    # tool loop). On a dedicated FINALIZE-tier model it synthesizes the report from the evidence even
    # when the explorer churned / died mid-loop, which is exactly when it matters most.
    if finalize_model is not None:
        try:
            final_out = await _finalize(
                kb, deps, explorer_out, model=finalize_model, model_name=finalize_model_name
            )
            return _to_report(
                final_out, deps, steps=steps, model_name=f"{model_name}+{finalize_model_name}"
            )
        except Exception as exc:  # finalize gateway/model failure → fall back to the explorer/partial
            _log.warning("finalize step failed (%s: %s) — falling back", type(exc).__name__, exc)

    if explorer_out is not None:  # no finalizer (or it failed) but the explorer produced a verdict
        return _to_report(explorer_out, deps, steps=steps, model_name=model_name)
    if explore_died:  # nothing to parse → graceful partial from the accumulated evidence
        reason = explore_died
    elif deps.force_finalize:
        reason = (
            f"stalled — no new findings for {deps.stall_windows} self-check window(s) (loop detected)"
            if deps.stall_windows >= _STALL_FORCE_WINDOWS
            else "no-tool churn — the model emitted non-actionable turns without calling tools (loop detected)"
        )
    else:
        reason = "investigation ended without a result"
    return _partial_report(deps, reason)


__all__ = ["InvestigationDeps", "run_investigation"]
