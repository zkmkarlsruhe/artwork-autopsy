"""P2 ENRICHMENT — consumer 2 of the one engine (DESIGN §1.1 / §3.5 / §6.4 / §8 P2).

Fleet tools-box enrichment runs the SAME engine over a KNOWN catalog binary to PROPOSE its
metadata (``category``, ``tool_class``, ``handles_mime[]``, ``handles_ext[]``,
``browser_integration``, …). It reuses Phase 1 (deterministic static characterization) plus a
SINGLE ``analysis/think`` pass — no deep reflection loop, because the binary is known and bounded
(DESIGN §3.5). The model proposes; a human promotes ``draft -> reviewed -> published``.

PURE domain logic (charter): this calls only the PORTS (``Reasoner``, ``Storage``) and the static
``REGISTRY``. It imports NO framework — no fastapi, no pydantic_ai, no taskiq. The concrete reasoner
(``PydanticAIReasoner``) is injected by the API adapter; here we only know the ``Reasoner`` port.

This is the lower-risk consumer (known in-catalog binaries) and is the FIRST AI value the service
ships over safe inputs (DESIGN §8: build enrichment before the artwork-intake loop).
"""

from __future__ import annotations

from pathlib import Path

# Importing the tools package triggers auto-registration of every static tool (charter plugin model).
import autopsy.static.tools  # noqa: F401  (side-effect import: self-registers tools)
from autopsy.domain.context import seed_context
from autopsy.domain.model import (
    Confidence,
    EnrichmentProposal,
    Finding,
    IntakeReport,
    Job,
    JobStatus,
    SourceInfo,
    Workspace,
    WorkspaceRoot,
)
from autopsy.domain.ports import Reasoner, Storage
from autopsy.static.registry import REGISTRY

# ---------------------------------------------------------------------------
# Phase 1 over a single known binary (deterministic — NO LLM)
# ---------------------------------------------------------------------------


def _phase1_over_binary(kb: IntakeReport, target: str, workspace: Path) -> None:
    """Run every Phase-1 static tool over the single ``target`` binary, folding Findings into ``kb``.

    Mirrors the intake pipeline's static round (parse-only, never executed — DESIGN §4), but scoped
    to ONE member: the known catalog binary we are enriching. Failures are isolated so one bad tool
    never aborts the proposal (graceful degradation, DESIGN §3.3).
    """
    # `target` is job.source.filename — the caller-supplied tool_id, straight off the /enrich
    # form. The route already sanitises it to a basename before writing the upload ("the tool_id
    # must never act as a path"), but the value kept on the Job stayed raw, and here an absolute
    # one was used verbatim: `tool_id=/state/jobs/<other>/bundle.zip` pointed every Phase-1 tool
    # at another job's artifact and folded what they found into a report handed back to the
    # caller. Confine it to this job's workspace, the same way the route confines the upload.
    tpath = Path(target)
    name = tpath.name
    if not name or name in (".", ".."):
        raise ValueError(f"enrich target must be a file name, got {target!r}")
    resolved = str(workspace / name)
    for spec in REGISTRY.for_phase(1):
        if spec.handles_ext and tpath.suffix.lower() not in spec.handles_ext:
            continue
        try:
            kb.findings.extend(spec(resolved, kb))
        except Exception as exc:  # isolate one tool's failure — DESIGN §3.3
            kb.phase_trace.append(f"enrich/static: tool {spec.name} failed on {target}: {exc}")


# ---------------------------------------------------------------------------
# Map the model's Findings -> the catalog-field EnrichmentProposal (DESIGN §6.4)
# ---------------------------------------------------------------------------

#: Finding ``kind`` (or detail key) -> the catalog field it proposes. The think pass emits Findings;
#: enrichment folds those into the flat ``proposed`` map of catalog fields (research 65 / DESIGN §6.4).
_CATALOG_FIELDS: tuple[str, ...] = (
    "category",
    "tool_class",
    "handles_mime",
    "handles_ext",
    "browser_integration",
    "implements_spec",
    "completeness",
    "os_compat",
)


def _fold_findings_into_proposal(
    findings: list[Finding],
    proposed: dict[str, object],
    confidence: dict[str, Confidence],
) -> None:
    """Fold reasoning Findings into the flat catalog-field maps (DESIGN §6.4 shape).

    A Finding whose ``kind`` names a catalog field (or whose ``detail`` carries catalog keys)
    contributes that field + its confidence. Deterministic-backed Findings outrank later ones for
    the same field (charter: deterministic owns ground truth; the model annotates).
    """
    for f in findings:
        # A finding can carry catalog fields either as its kind or inside its detail payload.
        candidates: dict[str, object] = {}
        if f.kind in _CATALOG_FIELDS:
            candidates[f.kind] = f.detail.get(f.kind, f.summary)
        for key in _CATALOG_FIELDS:
            if key in f.detail:
                candidates[key] = f.detail[key]
        for field_name, value in candidates.items():
            # First writer wins unless the newcomer is higher-confidence (deterministic beats guess).
            if field_name in proposed and _rank(confidence.get(field_name)) >= _rank(f.confidence):
                continue
            proposed[field_name] = value
            confidence[field_name] = f.confidence


def _rank(c: Confidence | None) -> int:
    if c is None:
        return 0
    return {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}.get(c, 0)


# ---------------------------------------------------------------------------
# The P2 enrichment entry point (DESIGN §3.5 / §6.4)
# ---------------------------------------------------------------------------


async def enrich(
    job: Job,
    *,
    reasoner: Reasoner,
    storage: Storage,
) -> EnrichmentProposal:
    """Enrich ONE known catalog binary: Phase-1 static + a SINGLE analyst pass -> EnrichmentProposal.

    Steps (DESIGN §3.5):
      1. Build a fresh ``IntakeReport`` working state for the known binary.
      2. Run the Phase-1 deterministic static tools over it (parse-only) — the ground truth.
      3. ONE ``Reasoner.investigate`` analyst pass proposes/disambiguates intent; its Findings +
         the static Findings are folded into the flat catalog-field ``proposed`` map (DESIGN §6.4).
      4. Emit an ``EnrichmentProposal`` (``enrichment_status_suggestion='draft'`` — a human promotes
         draft -> reviewed -> published; research 65 ``history[]`` event model).

    No deep reflection loop (the binary is known and bounded — DESIGN §3.5), so this is cheap and is
    the FIRST AI value the service ships (DESIGN §8 P2). Calls only the ports — no framework import.
    """
    tool_id = job.source.filename
    kb = IntakeReport(
        job_id=job.job_id,
        source=SourceInfo(key=job.source.key, filename=tool_id),
        status=JobStatus.RUNNING,
    )

    # Conservator intake context -> HUMAN-authority priors (DESIGN §9.1), seeded before static-1.
    seed_context(kb, job.context)

    # Phase 1 — deterministic ground truth over the single known binary (NO LLM).
    workspace = Path(storage.workspace_path(job.job_id))
    _phase1_over_binary(kb, tool_id, workspace)
    kb.phase_trace.append(f"enrich/static-1: {len(kb.findings)} finding(s) over {tool_id}")

    # A SINGLE analyst pass (no session loop — the binary is known and bounded, DESIGN §3.5):
    # the investigator proposes/disambiguates intent; its findings join the fold below. One route
    # for every work (agentic-investigation-design.md) — the retired one-shot ``plan`` seam is
    # superseded here too.
    static_findings = list(kb.findings)
    ews = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(workspace.resolve()))])
    report = await reasoner.investigate(kb, ews)
    if report.entry_point is not None:
        kb.entry_point = report.entry_point
    kb.findings.extend(report.findings)
    kb.phase_trace.append("enrich/investigate: single analyst pass complete")

    # Fold static + reasoning Findings into the flat catalog-field maps (deterministic outranks).
    proposed: dict[str, object] = {}
    confidence: dict[str, Confidence] = {}
    _fold_findings_into_proposal(static_findings, proposed, confidence)
    _fold_findings_into_proposal(
        [f for f in kb.findings if f not in static_findings], proposed, confidence
    )

    evidence = (
        "; ".join(f"{f.source_tool}: {f.evidence}" for f in kb.findings if f.evidence)
        or "no deterministic evidence gathered"
    )

    return EnrichmentProposal(
        tool_id=tool_id,
        proposed=proposed,
        confidence=confidence,
        evidence=evidence,
        enrichment_status_suggestion="draft",  # human promotes draft -> reviewed -> published
    )


__all__ = ["enrich"]
