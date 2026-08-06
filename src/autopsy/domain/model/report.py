"""The IntakeReport / Manifest — the deliverable KB AND the working state — plus the evidence
workspace, the investigation report, the three artifacts (runbook / suggestions / KB bundle), the
understand doc, the enrichment proposal, and the ``Job`` payload.

PURE pydantic, dumb data. NO framework imports (charter rule #4). Depends on the shared enums and
the finding/layer value objects, plus the two structural/behavioural sub-models
(``runtime_graph.RunGraph`` and ``behavior_map.BehaviorMap``) that ride the manifest.

The "possible KB" the pipeline accumulates IS the deliverable KB (DESIGN §3 continuity):
``IntakeReport`` is both the working state carried across rounds and the Phase-5 artifact.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, PrivateAttr

# ``behavior_map`` reuses the ``Layer`` / ``Confidence`` enums (imported into the package namespace
# by ``model/__init__`` BEFORE this module is imported), and ``IntakeReport`` (below) carries a
# ``BehaviorMap`` — so importing it here, from the module that defines ``IntakeReport``, is safe:
# by the time the package init reaches ``report``, the enums are already bound on
# ``autopsy.domain.model``, so ``behavior_map``'s ``from autopsy.domain.model import Confidence,
# Layer`` resolves without a circular-import failure. (``runtime_graph`` has no such cycle.)
from autopsy.domain.behavior_map import BehaviorMap
from autopsy.domain.model.enums import Confidence, JobStatus, Layer
from autopsy.domain.model.findings import (
    DecompileResult,
    EntryPoint,
    Finding,
    Guess,
    Note,
    SourceInfo,
    Structure,
)
from autopsy.domain.model.layers import FidelityRisk, Layers
from autopsy.domain.runtime_graph import RunGraph

# ---------------------------------------------------------------------------
# Provenance / budgets (DESIGN §6.1 footer + §3.3)
# ---------------------------------------------------------------------------


class Budgets(BaseModel):
    """Loop accounting (DESIGN §3.3 guardrails)."""

    rounds_used: int = 0
    max_rounds: int = 3
    tokens: int | None = None
    wall_clock_s: float | None = None


# ---------------------------------------------------------------------------
# The evidence workspace + the investigation report (agentic-investigation-design.md)
# ---------------------------------------------------------------------------


class WorkspaceRoot(BaseModel):
    """One labeled directory root of the evidence workspace (a jail boundary).

    The investigator's read tools resolve every path INSIDE one of these roots and reject
    anything that escapes (symlinks included) — the artwork is read, never left.
    """

    label: str = Field(
        description="Root label, e.g. 'unpacked' (members) or 'analysis' (deep-reader output)."
    )
    path: str = Field(description="Absolute directory path of this root.")


class Workspace(BaseModel):
    """The read-only evidence workspace handed to ``Reasoner.investigate``.

    A small value object: the labeled roots the analyst session may navigate — the unpacked
    member tree plus the drive's persisted deep-reader output (decompiled ``.ls``/``.java``/
    reports under ``analysis/<runtime>/<artifact>/``). Assembled by the pipeline from the
    ``Storage`` paths; the domain never hardcodes a layout.
    """

    roots: list[WorkspaceRoot] = Field(default_factory=list)


class ComponentRecord(BaseModel):
    """One CRUCIAL part of the artwork in the investigator's component map.

    The mandate is a MAP, not an inventory (agentic-investigation-design.md §4): the defining
    components + how they connect, each grounded by citations (``path:line`` inside the evidence
    workspace or a run-graph node id) that are validated post-hoc — a citation that anchors to
    nothing is dropped and counted as a hallucination.
    """

    name: str
    role: str = Field(default="", description="e.g. 'entry point', 'config', 'network client'.")
    summary: str = ""
    evidence: list[str] = Field(
        default_factory=list, description="Citations: 'path:line-range' or a run-graph node id."
    )
    connections: list[str] = Field(
        default_factory=list, description="Names/paths of components this one loads/reads/calls."
    )


class InvestigationReport(BaseModel):
    """The analyst session's deliverable: the artwork's crucial-parts map + identification.

    Supersedes the one-shot ``opine_network`` judge AND the graph-nav ``identify`` verdict
    (agentic-investigation-design.md): identification (what it is, runtime, entry chain),
    the component map, every network endpoint judged generically (artwork-essential vs runtime
    noise vs constructed-at-runtime — carried as ``Finding``s in exactly the shape the old judge
    produced so downstream artifacts are unchanged), flagged unknowns, and what was DELIBERATELY
    left unexplored (unvisited ≠ unimportant). ``notes`` is the raw ``note_finding`` accumulator —
    the graceful-partial mechanism: a session that dies mid-flight composes its report from these.
    """

    what_it_is: str = ""
    runtime: str = ""
    entry_point: EntryPoint | None = Field(
        default=None, description="llm-fallback authority — NEVER overrides a deterministic header."
    )
    components: list[ComponentRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(
        default_factory=list,
        description="Finished findings to merge into the KB: network endpoints (the opine_network "
        "shape), the identification fact, fidelity risks.",
    )
    unknowns: list[str] = Field(
        default_factory=list, description="Flagged, honestly-unresolved questions."
    )
    unexplored: list[str] = Field(
        default_factory=list, description="What the analyst DELIBERATELY left unexplored (and why)."
    )
    notes: list[dict[str, object]] = Field(
        default_factory=list, description="Raw note_finding accumulator (partial-report source)."
    )
    confidence: Confidence = Confidence.LOW
    complete: bool = Field(
        default=False, description="The analyst judged the picture coherent (session loop stops)."
    )
    partial: bool = Field(
        default=False, description="Composed from accumulated notes after a mid-session death."
    )
    grounding: dict[str, object] = Field(
        default_factory=dict, description="Post-hoc citation tally: valid / hallucinated / steps."
    )
    note: str = Field(default="", description="One phase_trace line summarizing the session.")


# ---------------------------------------------------------------------------
# The IntakeReport / Manifest — the deliverable KB AND the working state (DESIGN §6.1)
# ---------------------------------------------------------------------------


class OpaqueSubtreeRecord(BaseModel):
    """A subtree the scoping phase RESOLVED as an opaque dependency (collapsed to one graph node) —
    or judged to be artwork content and kept. The deterministic detector (``domain.scoping``)
    proposes candidates; the scoping SPECIALIST judges each (runtime/installer/vendored-libs vs the
    work's own code/assets), generically. ``build_run_graph`` reads the ``opaque`` ones."""

    root: str
    kind: str = ""  # runtime | installer | vendored-libs | web-archive | artwork | assets | …
    label: str = ""
    member_count: int = 0
    opaque: bool = True  # the RESOLVED decision — collapse this subtree to one node?
    confidence: Confidence = Confidence.MEDIUM
    reason: str = ""
    judged_by: str = "deterministic"  # deterministic | specialist


class IntakeReport(BaseModel):
    """The structured KB manifest (DESIGN §6.1 ``manifest.json``).

    This is BOTH the working "possible KB" carried across pipeline rounds AND the Phase-5
    deliverable (DESIGN §3 continuity — promotion, not re-derivation). The markdown KB docs
    (00-overview, 10-file-tree, 20/30/40-layer-*, 50-fidelity-risks, 60-provenance) are
    rendered FROM this object by ``autopsy.domain.kb``.

    ``Manifest`` is provided as an alias name for this same structure (the §6 schema is titled
    ``manifest.json``); the running data model is ``IntakeReport``.
    """

    job_id: str
    source: SourceInfo
    status: JobStatus = JobStatus.RUNNING
    confidence: Confidence = Confidence.MEDIUM
    verdict: str = ""
    work_kind: str = ""

    entry_point: EntryPoint | None = None  # authority = deterministic (Part B #2)
    structure: Structure = Field(default_factory=Structure)
    layers: Layers = Field(default_factory=Layers)
    run_graph: RunGraph = Field(
        default_factory=RunGraph,
        description="The structural run graph (STRUCTURAL_LOOP.md): nodes + typed edges; the "
        "manifest layers are PROJECTED from it. Findings attach to nodes by id (dedup).",
    )
    behavior_map: BehaviorMap = Field(
        default_factory=BehaviorMap,
        description="The SEMANTIC behavior map (understand-layer): what the work DOES, lifted "
        "deterministically from findings + run_graph. Rides manifest.json; the understand doc "
        "narrates OVER it. Empty until the final build step (never affects the loop fingerprint).",
    )

    investigation: InvestigationReport | None = Field(
        default=None,
        description="The analyst session's report (component map + identification + unknowns). "
        "ADDITIVE: rides the manifest so understand/narration can consume the component map, and "
        "is part of the KB digest so a later session sees the prior map, flagged unknowns and "
        "deliberately-unexplored leads (the session-to-session feedback edge).",
    )

    findings: list[Finding] = Field(
        default_factory=list, description="Raw evidence-linked facts accumulated across rounds."
    )
    decompile_results: list[DecompileResult] = Field(
        default_factory=list,
        description="Reader-driven typed decompile→causal channel: one DecompileResult per persisted "
        "decompiled-source tree, appended by each deep reader as it emits its decompile/disasm Finding "
        "(domain.phases.causal.record_decompile_results). The causal pass consumes THIS instead of "
        "scanning findings, so a reader can't be silently invisible to it even at emit time (#35/P4).",
    )
    notes: list[Note] = Field(default_factory=list)
    fidelity_risks: list[FidelityRisk] = Field(default_factory=list)
    guesses: list[Guess] = Field(default_factory=list)

    opaque_subtrees: list[OpaqueSubtreeRecord] = Field(
        default_factory=list,
        description="Subtrees the scoping phase resolved as opaque dependencies (a bundled runtime / "
        "installer / vendored libs collapsed to one run-graph node) or judged to be artwork. Written "
        "by the deterministic detector + the scoping specialist; read by build_run_graph.",
    )

    phase_trace: list[str] = Field(default_factory=list)
    budgets: Budgets = Field(default_factory=Budgets)
    #: The mined network-endpoint count exceeded ``budgets.max_auto_network_endpoints`` — too many for
    #: the automated system to judge; the RESEARCHER must scope which are artwork-essential. Set by the
    #: pipeline's network-scope gate; read by the analyst (no auto-resolve until scoped).
    network_scope_required: bool = False
    #: A researcher has answered the scoping ask (the run may proceed to evaluate the endpoints they
    #: named). Stays False headless → the endpoints are recorded but left unevaluated (honest partial).
    network_scoped: bool = False

    #: Persistent content-dedup index over :attr:`findings` (the ``finding_key`` set), maintained by the
    #: pipeline's ``_add_findings`` so each fold is O(len(new)) instead of rebuilding the seen-set from
    #: ALL findings every call — that rebuild was O(n²) across the run and made a high-volume work (21k+
    #: decompiled findings) spin for minutes. PrivateAttr: NOT serialized, NOT in the fingerprint; lazily
    #: (re)built from ``findings`` on first use or if it drifts (a direct append). Never a source of truth
    #: — ``findings`` is; this is a cache.
    _finding_key_index: set[tuple[str, str, str, str]] | None = PrivateAttr(default=None)
    #: ``len(findings)`` when the index above was last (re)built — drift detector. If ``findings`` grew
    #: via a path that didn't update the index (a direct/external append), this differs from the live
    #: length and the index is rebuilt. Length-based (not key-count) so a physical duplicate can never
    #: pin it into a rebuild-every-call O(n²) loop.
    _finding_index_len: int = PrivateAttr(default=-1)

    def fingerprint(self) -> int:
        """A cheap content hash of the KB state, for the ``kb.unchanged()`` no-progress breaker
        (DESIGN §3.3). Two reports with identical knowledge yield the same fingerprint.
        """
        payload = self.model_dump(
            mode="json",
            exclude={"phase_trace", "budgets", "status"},
        )
        return hash(repr(sorted(payload.items())))


# Alias: DESIGN §6 titles the schema "manifest.json"; the live data class is IntakeReport.
Manifest = IntakeReport


# ---------------------------------------------------------------------------
# Artifact (2): the Runbook (DESIGN §6.2) — env-construction, never art-patching
# ---------------------------------------------------------------------------


class RunbookStep(BaseModel):
    """One ordered environment-construction step (DESIGN §6.2). Ordered host -> guest -> network."""

    layer: Layer
    text: str
    note: str | None = None


class RunbookFlag(BaseModel):
    """An item static analysis CANNOT resolve — requires EXECUTION in rvmc (DESIGN §6.2 FLAGS).

    ``patch_art`` is the LAST-RESORT deviation: explicit, with rationale, NEVER the default (DESIGN §1A).
    """

    layer: Layer
    text: str
    requires_execution: bool = True
    patch_art: bool = Field(
        default=False, description="Last-resort art-patching deviation (DESIGN §1A)."
    )
    rationale: str | None = None


class VerifyCheck(BaseModel):
    """A run-and-observe check the rvmc operator performs (DESIGN §6.2 Verify section)."""

    layer: Layer
    text: str
    fidelity: bool = False


class Runbook(BaseModel):
    """The env-construction runbook (DESIGN §6.2). Rendered to markdown by ``autopsy.domain.runbook``."""

    title: str
    steps: list[RunbookStep] = Field(default_factory=list)
    verify: list[VerifyCheck] = Field(default_factory=list)
    flags: list[RunbookFlag] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Artifact (3): the Suggestions (DESIGN §6.3) — base-VM + tool set
# ---------------------------------------------------------------------------


class BaseVMSuggestion(BaseModel):
    """The base-VM pick + alternatives (DESIGN §6.3)."""

    pick: str
    alternatives: list[str] = Field(default_factory=list)
    rationale: str = ""


class ToolSuggestion(BaseModel):
    """A suggested runtime/tool. Fleet: resolved to catalog rows; standalone: generic names (DESIGN §6.3)."""

    tool_id: str
    why: str = ""
    match: str = Field(default="", description="e.g. 'handles_mime', 'dependency'.")


class Suggestions(BaseModel):
    """Artifact (3): base-VM + tool set (DESIGN §6.3)."""

    suggested_base_vm: BaseVMSuggestion
    suggested_tools: list[ToolSuggestion] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# KB document bundle (DESIGN §6.1 — the markdown docs)
# ---------------------------------------------------------------------------


class KBDoc(BaseModel):
    """One rendered markdown KB doc (e.g. '20-layer-host.md'), RAG-ingestible (DESIGN §6.1)."""

    name: str = Field(description="Filename, e.g. '00-overview.md'.")
    title: str
    body: str = Field(description="Markdown content.")
    layer: Layer | None = None


class KBBundle(BaseModel):
    """The full Artifact (1): markdown docs + the JSON manifest (DESIGN §6.1)."""

    docs: list[KBDoc] = Field(default_factory=list)
    manifest: IntakeReport


# ---------------------------------------------------------------------------
# The understand doc (understand-layer design) — conservator-facing narration over the behavior map
# ---------------------------------------------------------------------------


class UnderstandDoc(BaseModel):
    """The conservator-facing "what IS this work" narration (understand-layer design).

    Narrated by the ``Understander`` port OVER ``IntakeReport.behavior_map`` — the map is the
    retrieval context, so narration NEVER touches artwork bytes (parse-never-execute holds). Every
    claim should cite a behavior-node id. Rendered to ``understand.md`` / ``kb/70-understand.md``.
    A deterministic template fallback fills the same sections when no LLM is available.
    """

    job_id: str = ""
    identity: str = Field(default="", description="What the work IS — kind, entry point, era.")
    what_it_does: str = Field(default="", description="Its behaviours in plain English.")
    how_it_behaves: str = Field(default="", description="Inputs/outputs/timing/network at runtime.")
    what_it_needs_to_run: str = Field(default="", description="Runtimes, deps, base VM.")
    risks: list[str] = Field(default_factory=list, description="Identity-defining fidelity risks.")
    open_questions: list[str] = Field(
        default_factory=list, description="Unresolved deps / dead links / execution-only unknowns."
    )


# ---------------------------------------------------------------------------
# The three artifacts, bundled (DESIGN §6 — what /jobs/{id}/artifacts serves)
# ---------------------------------------------------------------------------


class Artifacts(BaseModel):
    """The exactly-three deliverables of an artwork-intake job (DESIGN §6)."""

    kb: KBBundle
    runbook: Runbook
    suggestions: Suggestions


# ---------------------------------------------------------------------------
# EnrichmentProposal (DESIGN §6.4) — consumer 2 output (one known catalog binary)
# ---------------------------------------------------------------------------


class EnrichmentProposal(BaseModel):
    """Proposed catalog fields for ONE known binary, each with confidence + source (DESIGN §6.4).

    Maps onto rvmc's history[] event model: action 'enrich', status 'draft' until a human promotes
    draft -> reviewed -> published.
    """

    tool_id: str
    proposed: dict[str, object] = Field(default_factory=dict)
    confidence: dict[str, Confidence] = Field(default_factory=dict)
    evidence: str = ""
    enrichment_status_suggestion: str = "draft"


# ---------------------------------------------------------------------------
# Intake context — HUMAN-authority priors captured at drop time (DESIGN §9.1)
# ---------------------------------------------------------------------------


class JobContext(BaseModel):
    """Conservator-supplied intake context — the Variable-Media intent capture (DESIGN §9.1).

    Free text + a few structured fields the bytes can't reveal (intent, hardware/CRT, a dead-server
    address, peripherals). Seeded as HUMAN-authority Findings across host/guest/network BEFORE
    static-1 and carried into the think model's priors (the kb digest the Reasoner reads). A
    contradicting deterministic fact (a PE header) still wins — HUMAN owns only what bytes can't.
    """

    text: str | None = Field(
        default=None, description="Free-text intake notes from the conservator."
    )
    host_os: str | None = Field(default=None, description="Intended OS, e.g. 'windows-xp'. (host)")
    runtime: str | None = Field(
        default=None, description="Intended runtime, e.g. 'Director'. (guest)"
    )
    year: str | None = Field(default=None, description="Year of the work, e.g. '1999'. (guest)")
    artist: str | None = None
    title: str | None = None
    peripherals: list[str] = Field(
        default_factory=list, description="Required peripherals/hardware. (host)"
    )
    network_notes: str | None = Field(
        default=None,
        description="Dead-server addresses / network behaviour bytes can't show. (network)",
    )
    intended_behaviour: str | None = Field(
        default=None, description="What 'correct' looks like — fidelity intent. (guest)"
    )

    def is_empty(self) -> bool:
        """True when no field carries information (no HUMAN findings to seed)."""
        return not any(
            v
            for v in (
                self.text,
                self.host_os,
                self.runtime,
                self.year,
                self.artist,
                self.title,
                self.peripherals,
                self.network_notes,
                self.intended_behaviour,
            )
        )


# ---------------------------------------------------------------------------
# Job — the unit the queue/worker carries (NOT a queue contract; just the payload shape)
# ---------------------------------------------------------------------------


class Job(BaseModel):
    """An analysis job: a stored bundle + the mode to run it in.

    The queue is a deployment seam (a thin ``enqueue()``), NOT a port (charter). This is just the
    typed payload the worker hands to ``run_pipeline``.
    """

    job_id: str
    source: SourceInfo
    mode: str = Field(default="intake", description="'intake' (3 artifacts) | 'enrich' (proposal).")
    workspace: str = Field(description="Storage key/path of the unpacked working tree.")
    status: JobStatus = JobStatus.QUEUED
    context: JobContext = Field(
        default_factory=JobContext,
        description="Conservator intake context — HUMAN-authority priors (DESIGN §9.1).",
    )
    llm_api_key: str | None = Field(
        default=None,
        description=(
            "Bring-your-own-AI: a per-run LiteLLM key that overrides the server default "
            "(``AUTOPSY_LLM__API_KEY``) for THIS job only — the gateway base_url and model aliases "
            "are unchanged, only the key swaps. Set by the dispatcher (rvmc maps the project's group "
            "to it); None = server default. Never logged (only present/absent/sentinel is)."
        ),
    )
