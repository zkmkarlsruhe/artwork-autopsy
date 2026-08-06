"""Investigation context — the deps object one analyst session's tools operate on, the jail-root
resolution + path-jail helpers, the surrogate scrubber, and the pure telemetry emitters.

Split out of the former monolithic ``investigate.py`` (module-split P1). Framework-free: nothing
here imports ``pydantic_ai`` (the adapter seam lives in :mod:`autopsy.ai.investigate.loop` and
:mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

import contextlib
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from autopsy.domain.model import IntakeReport, Workspace
from autopsy.domain.ports import DeepReader

if TYPE_CHECKING:  # avoid an import cycle — only the annotation needs it
    from autopsy.ai.investigate.report import _EndpointOut

_log = logging.getLogger("autopsy.ai.investigate")

_MAX_NOTES = 400  # note_finding accumulator bound (a runaway model can't flood memory)
_MAX_ENDPOINTS = 200  # record_endpoint accumulator bound (structured endpoints + revival contracts)

#: Max chars of one reasoning/result line pushed to the researcher's live view (keep it a glance,
#: not a wall — the analyst's own text can run long).
_MAX_ACTIVITY_CHARS = 300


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
    deadline: float | None = (
        None  # time.monotonic() horizon; None = UNBOUNDED (default — no time cap)
    )
    on_activity: Callable[[str], None] | None = (
        None  # progress heartbeat (the researcher's churn view)
    )
    cancel: Callable[[], bool] | None = None  # cooperative cancel — True → stop, compose partial
    # Human-in-the-loop chat (both optional — headless/CLI/tests run unchanged when absent):
    ask: Callable[[str], str | None] | None = (
        None  # BLOCKING: post a question, wait for the answer (None = unavailable/skipped)
    )
    guidance: Callable[[], list[str]] | None = (
        None  # NON-blocking: drain the researcher's unsolicited notes
    )
    # Spawn the WAYBACK SPECIALIST sub-agent (endpoint, era, response_use) → archive verdict dict.
    # None → no archive backend; the analyst falls back to code-inference for the revival contract.
    spawn_wayback: Callable[[str, str, str], Any] | None = None
    # Cheap archival TRIAGE (urls, era) → per-url {archivable, likelihood} via one CDX sweep. None →
    # no archive backend; the analyst resolves directly (bounded). Run before the expensive spawn.
    prognose_archives: Callable[[list[str], str], Any] | None = None
    pending_guidance: list[str] = field(
        default_factory=list
    )  # drained-but-not-yet-surfaced guidance
    last_reasoning: str = (
        ""  # last emitted reasoning line (dedup — a restating model shouldn't spam)
    )
    tool_calls: int = 0
    # PROGRESS tool calls only — advances for every tool EXCEPT the no-yield reflective ones
    # (``think`` / ``check_messages``), which touch no evidence. The idle-node loop detector keys on
    # this (not ``tool_calls``) so a model churning purely on think/check_messages — which still bump
    # ``tool_calls`` — is recognised as non-progress and terminated instead of running forever.
    progress_calls: int = 0
    resolve_archive_calls: int = (
        0  # spent wayback-specialist spawns (bounded — each is a ~180s sub-agent)
    )
    self_eval_window: int = 0  # which _SELF_EVAL_EVERY window last fired a self-check (dedup)
    notes_at_self_eval: int = 0  # yield (notes + recorded endpoints) at the last self-check
    stall_windows: int = 0  # CONSECUTIVE self-check windows with ~no new yield (loop detector)
    force_finalize: bool = (
        False  # set when stalled too long → the loop breaks to compose the partial
    )
    # A3 plan-switch seam. ``falsify`` is the Tier-B1 hook (NOT wired yet): given a stalled hypothesis,
    # run a refuting experiment against the running VM / archive replay and return a verdict note. When
    # a stall trips, the loop tries to SWITCH the plan (falsify, else ask the human to redirect) before
    # finalizing — bounded by ``stall_reroutes`` ≤ ``_MAX_STALL_REROUTES``.
    falsify: Callable[[str], str | None] | None = None
    stall_reroutes: int = (
        0  # how many stalls we've already rerouted (bounded → a real stall still ends)
    )
    # Line ranges the analyst ACTUALLY read, keyed by resolved-file string → [(start, end), ...].
    # Populated by read_slice (the contiguous slice returned) and grep_sources (each hit line). A cited
    # ``path:line[-range]`` must overlap one of these; a range outside every read window is a
    # fabricated locator even when the file itself is real (A1 line-range grounding).
    reads_seen: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    # The SHARED graph_nav accessors (built once from ``kb.run_graph`` in ``run_investigation`` and
    # bound here) — the closure the graph tools formerly captured, moved onto the context so those
    # tools can live as plain module-level functions. Empty dict → no run graph.
    graph_accessors: dict[str, Any] = field(default_factory=dict)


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
