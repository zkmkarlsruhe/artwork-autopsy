"""SCOPING phase — resolve OPAQUE dependency subtrees + the static-1 member sampling/ticker helpers
(module-split-review §P3 ``scope.py``).

The scoping specialist (LLM) judges which candidate subtrees are opaque runtimes; the deterministic
detector is the no-LLM fallback. Runs after static-1, BEFORE the graph is built. The member sampler
and the scan ticker sit alongside because they gate the same static-1 breadth-vs-cost trade-off.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from pathlib import Path

from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    Layer,
    OpaqueSubtreeRecord,
)
from autopsy.domain.phases._shared import _under_any_root, _unpacked_members
from autopsy.domain.ports import Progress, Reasoner
from autopsy.domain.scoping import build_candidates, detect_opaque_subtrees
from autopsy.static.registry import REGISTRY


def _member_scan_ticker(progress: Progress | None, total_members: int) -> Callable[[], None] | None:
    """A throttled per-(toolxtarget) tick → ``members_done/members_total`` progress events.

    ``_run_static_tools`` iterates tool-outer x target-inner, so raw ticks overcount members by the
    tool count; the ticker normalizes back to member units and emits at ~1% steps (min every 25
    members) so a 3000-member bundle produces ~100 events, not 30 000.
    """
    if progress is None or total_members <= 0:
        return None
    tools = max(1, len(REGISTRY.for_phase(1)))
    total_ticks = tools * total_members
    step = max(25 * tools, total_ticks // 100)
    ticks = 0

    def tick() -> None:
        nonlocal ticks
        ticks += 1
        if ticks % step == 0 or ticks == total_ticks:
            with contextlib.suppress(Exception):  # best-effort telemetry
                progress.emit(
                    "static-1",
                    f"member scan {min(ticks // tools, total_members)}/{total_members}",
                    done=min(ticks // tools, total_members),
                    total=total_members,
                )

    return tick


_CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}


async def _scope_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    reasoner: Reasoner,
    on_activity: Callable[[str], None] | None = None,
    cancel: Callable[[], bool] | None = None,
) -> None:
    """Resolve which candidate subtrees are OPAQUE dependencies — the SCOPING SPECIALIST judges, the
    deterministic detector is the no-LLM fallback. Runs after static-1, BEFORE the graph is built, so
    a bundled runtime never explodes it. Writes ``kb.opaque_subtrees`` (read by build_run_graph),
    emits one runtime finding per opaque subtree, and flags an entry point that landed inside one.
    Never raises — the specialist returns [] on any failure and the auto flags decide."""
    members = _unpacked_members(workspace)
    candidates = build_candidates(members)
    if not candidates:
        return
    auto_roots = {s.root for s in detect_opaque_subtrees(members) if s.auto}
    verdicts = []
    if cancel is None or not cancel():
        verdicts = await reasoner.scope_subtrees(candidates, kb, on_activity=on_activity)
    vmap = {v.root: v for v in verdicts}
    records: list[OpaqueSubtreeRecord] = []
    for c in candidates:
        v = vmap.get(c.root)
        if v is not None:
            records.append(
                OpaqueSubtreeRecord(
                    root=c.root,
                    kind=v.kind,
                    label=Path(c.root).name or c.root,
                    member_count=c.member_count,
                    opaque=v.opaque,
                    confidence=_CONF.get(v.confidence, Confidence.MEDIUM),
                    reason=v.reason,
                    judged_by="specialist",
                )
            )
        else:  # no verdict → the deterministic auto flag decides (fallback / --no-llm)
            records.append(
                OpaqueSubtreeRecord(
                    root=c.root,
                    kind=c.kind_guess,
                    label=Path(c.root).name or c.root,
                    member_count=c.member_count,
                    opaque=c.root in auto_roots,
                    confidence=Confidence.MEDIUM,
                    reason=f"{c.kind_guess}: {c.member_count}/{c.total_members} member(s)",
                    judged_by="deterministic",
                )
            )
    kb.opaque_subtrees = records
    opaque = [r for r in records if r.opaque]
    for r in opaque:
        kb.findings.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=(
                    f"opaque dependency ({r.kind}): {r.label} — {r.member_count} file(s); provision "
                    "in the VM, not analysed as artwork"
                ),
                detail={
                    "opaque_subtree": r.root,
                    "kind": r.kind,
                    "member_count": r.member_count,
                    "judged_by": r.judged_by,
                    "reason": r.reason,
                },
                evidence=r.reason or f"scoping ({r.judged_by})",
                source_tool=f"scoping ({r.judged_by})",
                target_path=r.root,
            )
        )
    if opaque:
        by = "specialist" if any(r.judged_by == "specialist" for r in opaque) else "deterministic"
        kb.phase_trace.append(
            f"scoping: {len(opaque)} opaque subtree(s) collapsed [{by}] "
            f"({', '.join(r.root for r in opaque)})"
        )
    if kb.entry_point is not None and _under_any_root(
        kb.entry_point.path, [r.root for r in opaque]
    ):
        kb.phase_trace.append(
            f"scoping: WARNING entry point '{kb.entry_point.path}' is inside an opaque dependency "
            "(likely a bundled demo/sample, not the artwork) — flag for researcher review"
        )


def _sample_members(members: list[str], cap: int) -> tuple[list[str], int]:
    """Cap the static-1 member list, returning (kept, skipped_count).

    The cheap deterministic pass runs over EVERY member (DESIGN §3.1: "Siegfried over every file")
    — but a pathological huge tree is sampled to ``cap`` so cost stays bounded. We keep a
    deterministic, evenly-strided sample (so the breadth is preserved across the tree, not just the
    first N) and LOG what was skipped — never a silent truncation (STRUCTURAL_LOOP.md §3).
    """
    if cap <= 0 or len(members) <= cap:
        return members, 0
    ordered = sorted(members)
    stride = len(ordered) / cap
    kept = [ordered[int(i * stride)] for i in range(cap)]
    return kept, len(ordered) - len(kept)
