"""Typed domain data model — the stable contract the whole service is built around.

PURE pydantic, dumb data. NO framework imports (no fastapi, no pydantic_ai, no taskiq).
NO LLM-output parsing here — the domain is handed a *finished* ``Finding`` (charter rule #4);
parsing of model output lives in ``autopsy.ai``.

Grounded in DESIGN.md:
  - §1B  host / guest / network conservation model (the organizing axis)
  - §3    the static<->AI pipeline (phase trace, budgets, guardrails)
  - §6.1  the manifest / IntakeReport schema
  - §6.2  the Runbook structure
  - §6.3  the Suggestions structure
  - §6.4  the EnrichmentProposal

The "possible KB" the pipeline accumulates IS the deliverable KB (DESIGN §3 continuity):
``IntakeReport`` is both the working state carried across rounds and the Phase-5 artifact.

This is a thematic PACKAGE (module-split P6): the flat namespace is preserved verbatim — every
name that was ``from autopsy.domain.model import X`` before the split still resolves here.
Import ORDER is load-bearing: ``enums`` is imported FIRST so ``Layer`` / ``Confidence`` are bound
on this package BEFORE ``report`` is imported, because ``report`` imports
``autopsy.domain.behavior_map`` which does ``from autopsy.domain.model import Confidence, Layer`` —
the enums must already be present to break what would otherwise be a circular import.
"""

from __future__ import annotations

from autopsy.domain.model.enums import (
    _AUTHORITY_RANK as _AUTHORITY_RANK,
)

# --- enums FIRST (leaf; binds Layer/Confidence on the package to break the behavior_map cycle) ---
from autopsy.domain.model.enums import (
    AnswerStatus as AnswerStatus,
)
from autopsy.domain.model.enums import (
    Authority as Authority,
)
from autopsy.domain.model.enums import (
    Confidence as Confidence,
)
from autopsy.domain.model.enums import (
    CopyRole as CopyRole,
)
from autopsy.domain.model.enums import (
    JobStatus as JobStatus,
)
from autopsy.domain.model.enums import (
    Layer as Layer,
)
from autopsy.domain.model.enums import (
    authority_rank as authority_rank,
)

# --- findings / entry-point / file-tree / provenance value objects ---
from autopsy.domain.model.findings import (
    DEFAULT_MAX_FINDINGS as DEFAULT_MAX_FINDINGS,
)
from autopsy.domain.model.findings import (
    ContentCopies as ContentCopies,
)
from autopsy.domain.model.findings import (
    DecompileResult as DecompileResult,
)
from autopsy.domain.model.findings import (
    EntryPoint as EntryPoint,
)
from autopsy.domain.model.findings import (
    FileNode as FileNode,
)
from autopsy.domain.model.findings import (
    Finding as Finding,
)
from autopsy.domain.model.findings import (
    FormatCount as FormatCount,
)
from autopsy.domain.model.findings import (
    Guess as Guess,
)
from autopsy.domain.model.findings import (
    Note as Note,
)
from autopsy.domain.model.findings import (
    SourceInfo as SourceInfo,
)
from autopsy.domain.model.findings import (
    Structure as Structure,
)
from autopsy.domain.model.findings import (
    finding_key as finding_key,
)

# --- the three conservation layers + fidelity risk ---
from autopsy.domain.model.layers import (
    Dependency as Dependency,
)
from autopsy.domain.model.layers import (
    FidelityRisk as FidelityRisk,
)
from autopsy.domain.model.layers import (
    GuestLayer as GuestLayer,
)
from autopsy.domain.model.layers import (
    HostLayer as HostLayer,
)
from autopsy.domain.model.layers import (
    HostRequirement as HostRequirement,
)
from autopsy.domain.model.layers import (
    Layers as Layers,
)
from autopsy.domain.model.layers import (
    NetworkEndpoint as NetworkEndpoint,
)
from autopsy.domain.model.layers import (
    NetworkLayer as NetworkLayer,
)
from autopsy.domain.model.layers import (
    NetworkUse as NetworkUse,
)

# --- report / artifacts / job (imports behavior_map late; MUST come after enums above) ---
# ``BehaviorMap`` is re-exported THROUGH ``report`` (which imports it) rather than directly from
# ``autopsy.domain.behavior_map`` so isort can't hoist it ABOVE the enums block — a direct import
# sorts alphabetically first and would trigger ``behavior_map`` (→ ``from autopsy.domain.model
# import Confidence, Layer``) before the enums are bound on the package, re-introducing the cycle.
from autopsy.domain.model.report import (
    SYNTHESIS_QUESTIONS as SYNTHESIS_QUESTIONS,
)
from autopsy.domain.model.report import (
    Artifacts as Artifacts,
)
from autopsy.domain.model.report import (
    BaseVMSuggestion as BaseVMSuggestion,
)
from autopsy.domain.model.report import (
    BehaviorMap as BehaviorMap,
)
from autopsy.domain.model.report import (
    Budgets as Budgets,
)
from autopsy.domain.model.report import (
    ComponentRecord as ComponentRecord,
)
from autopsy.domain.model.report import (
    Contradiction as Contradiction,
)
from autopsy.domain.model.report import (
    EnrichmentProposal as EnrichmentProposal,
)
from autopsy.domain.model.report import (
    IdentityResearchRecord as IdentityResearchRecord,
)
from autopsy.domain.model.report import (
    IntakeReport as IntakeReport,
)
from autopsy.domain.model.report import (
    InvestigationReport as InvestigationReport,
)
from autopsy.domain.model.report import (
    Job as Job,
)
from autopsy.domain.model.report import (
    JobContext as JobContext,
)
from autopsy.domain.model.report import (
    KBBundle as KBBundle,
)
from autopsy.domain.model.report import (
    KBDoc as KBDoc,
)
from autopsy.domain.model.report import (
    Manifest as Manifest,
)
from autopsy.domain.model.report import (
    OpaqueSubtreeRecord as OpaqueSubtreeRecord,
)
from autopsy.domain.model.report import (
    Rerender as Rerender,
)
from autopsy.domain.model.report import (
    Runbook as Runbook,
)
from autopsy.domain.model.report import (
    RunbookFlag as RunbookFlag,
)
from autopsy.domain.model.report import (
    RunbookStep as RunbookStep,
)
from autopsy.domain.model.report import (
    Suggestions as Suggestions,
)
from autopsy.domain.model.report import (
    SynthesisAnswer as SynthesisAnswer,
)
from autopsy.domain.model.report import (
    SynthesisDoc as SynthesisDoc,
)
from autopsy.domain.model.report import (
    ToolSuggestion as ToolSuggestion,
)
from autopsy.domain.model.report import (
    UnderstandDoc as UnderstandDoc,
)
from autopsy.domain.model.report import (
    Unknown as Unknown,
)
from autopsy.domain.model.report import (
    VerifyCheck as VerifyCheck,
)
from autopsy.domain.model.report import (
    Workspace as Workspace,
)
from autopsy.domain.model.report import (
    WorkspaceRoot as WorkspaceRoot,
)
from autopsy.domain.model.report import (
    blank_text as blank_text,
)
from autopsy.domain.runtime_graph import RunGraph as RunGraph

__all__ = [
    "DEFAULT_MAX_FINDINGS",
    "Artifacts",
    "Authority",
    "BaseVMSuggestion",
    "BehaviorMap",
    "Budgets",
    "ComponentRecord",
    "Confidence",
    "ContentCopies",
    "CopyRole",
    "DecompileResult",
    "Dependency",
    "EnrichmentProposal",
    "EntryPoint",
    "FidelityRisk",
    "FileNode",
    "Finding",
    "FormatCount",
    "Guess",
    "GuestLayer",
    "HostLayer",
    "HostRequirement",
    "IdentityResearchRecord",
    "IntakeReport",
    "InvestigationReport",
    "Job",
    "JobContext",
    "JobStatus",
    "KBBundle",
    "KBDoc",
    "Layer",
    "Layers",
    "Manifest",
    "NetworkEndpoint",
    "NetworkLayer",
    "NetworkUse",
    "Note",
    "OpaqueSubtreeRecord",
    "Rerender",
    "RunGraph",
    "Runbook",
    "RunbookFlag",
    "RunbookStep",
    "SourceInfo",
    "Structure",
    "Suggestions",
    "ToolSuggestion",
    "UnderstandDoc",
    "Unknown",
    "VerifyCheck",
    "Workspace",
    "WorkspaceRoot",
    "authority_rank",
    "blank_text",
    "finding_key",
]
