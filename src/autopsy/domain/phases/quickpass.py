"""QUICK-PASS phase — type-routed cheap orientation over TEXT members (module-split-review §P3).

Routes by the DETERMINISTIC format-ID (magika text vs binary): TEXT/readable members go to a
FAST-tier LLM quick-read; binaries were already parsed in static-1. Degrades gracefully — any
Reasoner failure is isolated per-member and logged; the ``--no-llm`` StubReasoner returns nothing.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport
from autopsy.domain.orchestration.context import cancel_requested
from autopsy.domain.phases._shared import _member_target
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.ports import Reasoner
from autopsy.domain.scoping import is_generated_file
from autopsy.domain.workspace import read_prefix

#: Fast-tier classify calls in flight at once (the process-wide LLM throttle's default allowance).
_QUICK_PASS_CONCURRENCY = 4

#: The quick-pass fast-tier cap now lives on ``Limits.quick_pass_cap`` (H7 — one budget object); the
#: orchestrator passes it in as ``cap=`` and this phase keeps taking ``cap`` explicitly (tests pass it).


def _member_is_text(kb: IntakeReport, rel: str) -> bool | None:
    """Whether member ``rel`` is TEXT per the deterministic format-ID (magika ``is_text``).

    Routing key for the type-routed quick pass (STRUCTURAL_LOOP.md §4): magika labels text vs
    binary deterministically. Returns ``True``/``False`` when a ``content-type`` finding carries
    ``is_text``, else ``None`` (unknown — no magika finding for this member).
    """
    for f in kb.findings:
        if f.kind != "content-type" or f.target_path is None:
            continue
        if Path(f.target_path).name == Path(rel).name or f.target_path.endswith(rel):
            val = f.detail.get("is_text")
            if isinstance(val, bool):
                return val
    return None


def _text_members(kb: IntakeReport, members: list[str]) -> list[str]:
    """The subset of ``members`` the deterministic format-ID marks TEXT/readable (magika is_text)."""
    return [m for m in members if _member_is_text(kb, m) is True]


async def _quick_pass_phase(
    kb: IntakeReport, workspace: Path, members: list[str], *, reasoner: Reasoner, cap: int
) -> int:
    """Type-routed quick pass over ALL members (STRUCTURAL_LOOP.md §4).

    Routes by the DETERMINISTIC format-ID (magika text vs binary):
      * TEXT/readable members  -> a FAST-tier LLM quick-read (``Reasoner.classify``) extracting
        semantics/references/URLs/runtime+intent hints -> Findings;
      * BINARY members          -> already handled by the cheap ``binary_parse`` in static-1; NOT
        sent to the LLM.

    Degrades GRACEFULLY: any Reasoner failure (no model, side-car down) is isolated per-member and
    logged — the deterministic pipeline NEVER crashes, and the ``--no-llm`` StubReasoner simply
    returns nothing here (the all-files static pass already carried the broad deterministic facts).
    """
    text = _text_members(kb, members)
    # Skip machine-GENERATED / minified files (Linguist generated.rb heuristics) — a shipped minified
    # lib / transpiled bundle / lockfile is not the artist's hand, so classifying it wastes the fast
    # tier and pollutes the KB. A per-file signal (domain.scoping.is_generated_file), read-bounded.
    kept: list[str] = []
    skipped_generated = 0
    for rel in text:
        try:
            sample = read_prefix(_member_target(workspace, rel), 4096)
        except OSError:
            sample = b""
        if is_generated_file(rel, sample):
            skipped_generated += 1
        else:
            kept.append(rel)
    text = kept
    if skipped_generated:
        kb.phase_trace.append(
            f"quick-pass: skipped {skipped_generated} generated/minified file(s) (Linguist heuristics)"
        )
    if cap > 0:
        text = sorted(text)[:cap]
    if not text:
        kb.phase_trace.append("quick-pass: 0 text member(s) routed to the fast tier")
        return 0
    # The calls are independent one-shots: run them side by side (the process-wide LLM throttle
    # still bounds what reaches the gateway). One after another they took 4-18 min per work.
    gate = asyncio.Semaphore(_QUICK_PASS_CONCURRENCY)

    async def _one(rel: str) -> list[Finding] | Exception | None:
        async with gate:
            if cancel_requested():
                return None
            try:
                return await reasoner.classify(_member_target(workspace, rel), kb)
            except Exception as exc:  # graceful degradation — never crash the pipeline
                return exc

    added = 0
    failures = 0
    for rel, got in zip(text, await asyncio.gather(*(_one(r) for r in text)), strict=True):
        if isinstance(got, Exception):
            failures += 1
            kb.phase_trace.append(f"quick-pass: classify failed on {rel}: {got}")
        elif got is not None:
            added += _add_findings(kb, got, phase="quick-pass")
    kb.phase_trace.append(
        f"quick-pass: {len(text)} text member(s) -> fast tier, {added} new finding(s)"
        + (f", {failures} failed (degraded)" if failures else "")
    )
    return added
