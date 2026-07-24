"""Typed domain data model — the stable contract the whole service is built around.

PURE pydantic, dumb data. NO framework imports (no fastapi, no pydantic_ai, no taskiq).
NO LLM-output parsing here — the domain is handed a *finished* ``Finding`` (charter rule #4);
parsing of model output lives in ``autopsy.reason``.

Grounded in DESIGN.md:
  - §1B  host / guest / network conservation model (the organizing axis)
  - §3    the static<->AI pipeline (phase trace, budgets, guardrails)
  - §6.1  the manifest / IntakeReport schema
  - §6.2  the Runbook structure
  - §6.3  the Suggestions structure
  - §6.4  the EnrichmentProposal

The "possible KB" the pipeline accumulates IS the deliverable KB (DESIGN §3 continuity):
``IntakeReport`` is both the working state carried across rounds and the Phase-5 artifact.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from autopsy.domain.runtime_graph import RunGraph

# ---------------------------------------------------------------------------
# Shared vocabulary
# ---------------------------------------------------------------------------


class Layer(StrEnum):
    """The 3-layer host/guest/network conservation model (DESIGN §1B).

    Every finding, dependency, and runbook step is tagged with its layer; the runbook is
    ordered host -> guest -> network, the same order rvmc intervenes downstream.
    """

    HOST = "host"  # what does it run *on*?     base OS/arch, hardware, display (CRT vs LCD)
    GUEST = "guest"  # what *is* the work + launch? runtime, deps, the entry point
    NETWORK = "network"  # what does it reach out to?   backends/URLs (likely dead), protocols


class Confidence(StrEnum):
    """Coarse confidence band carried on every claim (DESIGN §1A: flag every guess)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Authority(StrEnum):
    """Who owns a fact (DESIGN §3 + §9.1 human Variable-Media intent capture).

    Precedence DETERMINISTIC > HUMAN > LLM_FALLBACK:
      * DETERMINISTIC (parsed from bytes — a header/manifest) owns byte-derivable ground truth and
        HARD-OVERRIDES everything (a PE header beats a conservator's hint about the entry point);
      * HUMAN (a conservator's intake context) owns what bytes CAN'T reveal — artist intent,
        hardware/CRT/peripherals, a dead-server address — and is a STRONG PRIOR elsewhere, beaten
        only by a contradicting deterministic fact;
      * LLM_FALLBACK (an LLM hypothesis) is lowest — used only when nothing better exists.
    """

    DETERMINISTIC = "deterministic"  # parsed from bytes (header/manifest) — owns ground truth
    HUMAN = "human"  # a conservator's intake context — owns what bytes can't reveal (DESIGN §9.1)
    LLM_FALLBACK = "llm-fallback"  # an LLM hypothesis — only when deterministic/human found nothing


#: Authority precedence (higher wins). DETERMINISTIC > HUMAN > LLM_FALLBACK (DESIGN §3 / §9.1).
_AUTHORITY_RANK: dict[Authority, int] = {
    Authority.DETERMINISTIC: 2,
    Authority.HUMAN: 1,
    Authority.LLM_FALLBACK: 0,
}


def authority_rank(authority: Authority) -> int:
    """Precedence of an authority (higher wins) — the single ordering used across the pipeline."""
    return _AUTHORITY_RANK.get(authority, 0)


class JobStatus(StrEnum):
    """Lifecycle of an analysis job."""

    QUEUED = "queued"
    RUNNING = "running"
    #: STEP 1.5 preflight PAUSE — the upload looks like it bundles a runtime installer and the
    #: analysis is holding for the researcher's confirm/cancel (domain/preflight.py). Non-terminal,
    #: non-claimable: the job rests here until POST /jobs/{id}/confirm requeues it (or cancel ends it).
    AWAITING_CONFIRMATION = "awaiting-confirmation"
    DONE = "done"
    DONE_PARTIAL = (
        "done-partial"  # budget/time/no-progress exhaustion — graceful partial (DESIGN §3.3)
    )
    FAILED = "failed"


class CopyRole(StrEnum):
    """Access-copy vs preservation-master is ALWAYS stated (DESIGN §6 field rule)."""

    ACCESS_COPY = "access-copy"
    PRESERVATION_MASTER = "preservation-master"


# Imported HERE (not at module top) on purpose: ``behavior_map`` reuses the ``Layer`` / ``Confidence``
# enums defined above, and ``IntakeReport`` (below) carries a ``BehaviorMap`` — so the import must run
# AFTER those two enums exist to break what would otherwise be a circular import. (``runtime_graph``
# has no such cycle, so it is imported at the top.)
from autopsy.domain.behavior_map import BehaviorMap  # noqa: E402, I001


# ---------------------------------------------------------------------------
# The atomic unit of knowledge: a Finding
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """One evidence-linked fact produced by a tool or a reasoning step.

    The FITS lesson (DESIGN §4): many tools -> one normalized model -> conflicts SURFACED,
    not silently resolved. Every Finding therefore names the tool that produced it and the
    evidence behind it, and carries a confidence + layer so the KB can be organized and audited.

    Tools return ``Finding`` objects directly (charter rule #2); the domain never re-derives them.
    """

    model_config = ConfigDict(frozen=True)

    kind: str = Field(
        description="Finding type, e.g. 'format', 'dependency', 'dead-link', 'fidelity_risk'."
    )
    layer: Layer = Field(description="Which conservation layer this fact belongs to (DESIGN §1B).")
    summary: str = Field(description="Human-readable one-line statement of the fact.")
    detail: dict[str, object] = Field(
        default_factory=dict,
        description="Structured payload — normalized tool output (DESIGN §4).",
    )
    evidence: str = Field(description="What backs the claim (e.g. 'PE imports: qtmlclient.dll').")
    source_tool: str = Field(description="Tool + version that produced it, e.g. 'siegfried 1.11'.")
    confidence: Confidence = Field(default=Confidence.HIGH)
    target_path: str | None = Field(
        default=None, description="Member path the finding is about, if file-scoped."
    )


# ---------------------------------------------------------------------------
# Entry point — authority is INVERTED: deterministic owns it (DESIGN §3, Part B #2)
# ---------------------------------------------------------------------------


class EntryPoint(BaseModel):
    """The launch file that determines runtime + base-VM (DESIGN §3).

    Authority is the crux: a deterministic header/manifest parse (PE AddressOfEntryPoint, ELF
    e_entry, JAR Main-Class, autorun.inf ``open=``, package.json ``main``, .desktop ``Exec=``)
    OWNS the entry point. The LLM is a fallback + intent-disambiguator only; a contradicting
    header is a HARD override of any LLM guess.
    """

    path: str = Field(description="Path of the launch file inside the bundle, e.g. 'PLAY.exe'.")
    kind: str = Field(description="Launcher kind, e.g. 'director-projector', 'jar', 'html'.")
    authority: Authority = Field(
        description="deterministic (header/manifest) wins; llm-fallback only when none found."
    )
    evidence: str = Field(description="e.g. 'PE subsystem GUI; autorun.inf open=PLAY.exe'.")
    confidence: Confidence = Field(default=Confidence.HIGH)


# ---------------------------------------------------------------------------
# File tree / structure
# ---------------------------------------------------------------------------


class FileNode(BaseModel):
    """One member of the unpacked tree (DESIGN §4 ``unpack``)."""

    path: str
    size: int = 0
    is_dir: bool = False
    exec_bit: bool = False
    has_resource_fork: bool = Field(
        default=False,
        description="AppleDouble/HFS resource fork present — DO NOT flatten (DESIGN §9.1).",
    )
    is_nested_archive: bool = False
    sha256: str | None = None


class FormatCount(BaseModel):
    """Per-format roll-up for the file-tree KB doc (DESIGN §6.1 ``structure.formats``)."""

    puid: str | None = None
    format: str
    mime: str | None = None
    count: int = 1
    validity: str = "n/a"
    evidence: str = ""
    source_tool: str = ""


class Structure(BaseModel):
    """The unpacked tree + format roll-up (DESIGN §6.1 ``structure``)."""

    tree_summary: str = ""
    nodes: list[FileNode] = Field(default_factory=list)
    formats: list[FormatCount] = Field(default_factory=list)
    unknown: list[str] = Field(
        default_factory=list, description="Members with no PUID / 'data' magic."
    )
    fork_carriers: list[str] = Field(
        default_factory=list, description="Resource-fork-bearing members (Mac OS 9 etc.)."
    )


# ---------------------------------------------------------------------------
# The three conservation layers (DESIGN §6.1 ``layers``)
# ---------------------------------------------------------------------------


class Dependency(BaseModel):
    """One edge of the dependency graph (DESIGN §6.1 guest.dependency_graph)."""

    from_: str = Field(alias="from", description="The depending member, e.g. 'PLAY.exe'.")
    needs: list[str] = Field(default_factory=list, description="Required libs/runtimes.")
    status: str = Field(
        default="open",
        description="'closed' = all resolved; 'open' = unresolved; 'requires-execution'.",
    )
    evidence: str = ""

    model_config = ConfigDict(populate_by_name=True)


class HostLayer(BaseModel):
    """Layer 1 — what it runs *on* (DESIGN §1B / §6.1)."""

    base_os: str | None = None
    arch: str | None = None
    display: str | None = Field(default=None, description="e.g. 'CRT-intended', 'LCD'.")
    resolution: str | None = None
    peripherals: list[str] = Field(default_factory=list)
    base_vm_rationale: str | None = Field(
        default=None,
        description="Why this base-VM class (projected from runtime/host evidence — DESIGN §6.3).",
    )


class GuestLayer(BaseModel):
    """Layer 2 — what the work *is* + how it launches (DESIGN §1B / §6.1)."""

    runtime: list[str] = Field(default_factory=list)
    entry_point: str | None = Field(default=None, description="Path mirror of the EntryPoint.")
    dependency_graph: list[Dependency] = Field(default_factory=list)


class NetworkEndpoint(BaseModel):
    """One backend/URL the work reaches out to — likely dead (DESIGN §6.1 network.endpoints)."""

    url: str
    status: str = Field(default="likely-dead", description="e.g. 'likely-dead', 'live'.")
    handling: str = Field(
        default="proxy/serve-from-archive",
        description="Conservation move: proxy / stub / serve-from-archive.",
    )
    origin: str = Field(
        default="",
        description="Judged origin: artwork / runtime / library / installer / constructed / ''.",
    )


class NetworkLayer(BaseModel):
    """Layer 3 — what it reaches out to (DESIGN §1B / §6.1)."""

    endpoints: list[NetworkEndpoint] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)


class Layers(BaseModel):
    """The host/guest/network bundle (DESIGN §1B — the organizing axis)."""

    host: HostLayer = Field(default_factory=HostLayer)
    guest: GuestLayer = Field(default_factory=GuestLayer)
    network: NetworkLayer = Field(default_factory=NetworkLayer)


# ---------------------------------------------------------------------------
# Notes / risks / guesses (DESIGN §6.1 ``notes`` / ``guesses``)
# ---------------------------------------------------------------------------


class Note(BaseModel):
    """A tagged KB note (DESIGN §6.1 ``notes``), e.g. no-emulator / dead-link."""

    kind: str
    layer: Layer
    note: str
    evidence: str = ""


class FidelityRisk(BaseModel):
    """First-class (DESIGN §6.1, Part B #1): an EXPERIENTIAL property that, if reproduced wrong,
    makes it a *different work* — timing/frame-rate (guest), CRT-vs-LCD look (host), latency,
    network behavior. Each gets a runbook check; ``verify_in_rvmc`` is run-and-observe downstream.
    """

    layer: Layer
    property: str = Field(description="e.g. 'frame-rate/timing', 'display (CRT vs LCD)'.")
    note: str
    verify_in_rvmc: bool = True
    evidence: str = ""


class Guess(BaseModel):
    """An LLM claim explicitly flagged as a guess (DESIGN §6.1 ``guesses`` field rule)."""

    claim: str
    confidence: Confidence = Confidence.LOW
    basis: str = ""
    verify_in_rvmc: bool = True


# ---------------------------------------------------------------------------
# Provenance / budgets (DESIGN §6.1 footer + §3.3)
# ---------------------------------------------------------------------------


class SourceInfo(BaseModel):
    """Where the bundle came from (DESIGN §6.1 ``source``)."""

    key: str = Field(description="'s3://.../artwork.zip' or 'local'.")
    filename: str
    sha256: str | None = None
    members: int = 0
    copy_role: CopyRole = CopyRole.ACCESS_COPY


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
