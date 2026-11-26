"""Ports — the stable Protocol seams the domain depends on (charter: ports & adapters).

The domain core depends ONLY on these Protocols; concrete frameworks (PydanticAI, LiteLLM,
boto3, local fs) live in adapter packages and are injected. Swapping a framework = swapping one
adapter; nothing in ``domain/`` moves.

Capability-named, never model/tier-named (charter rule): ``Reasoner`` exposes plan/classify/
reflect, NEVER ``analysis/fast`` or ``analysis/think``. Tier routing is an adapter concern that
lives in ``autopsy.ai.tiers``.

NOTE: there is deliberately NO ``Queue`` protocol. The queue is a DEPLOYMENT seam, not a port
(charter): the API enqueues via a thin ``enqueue()`` function and the worker calls
``run_pipeline(job)`` — ``domain/`` never knows a queue exists.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from autopsy.domain.model import (
    Finding,
    IntakeReport,
    InvestigationReport,
    KBDoc,
    SynthesisDoc,
    UnderstandDoc,
    Workspace,
)
from autopsy.domain.preflight import PreflightReport
from autopsy.domain.runtime_graph import RunGraph
from autopsy.domain.scoping import (
    BundlePortrait,
    BundleVerdict,
    ScopeCandidate,
    ScopeVerdict,
)

# ---------------------------------------------------------------------------
# Tool — a deterministic static analyzer (charter rule #2)
# ---------------------------------------------------------------------------


@runtime_checkable
class Tool(Protocol):
    """A plain in-process callable: (a file/context) -> Findings.

    Tools are NEVER written as ``@agent.tool`` functions (charter rule #2 — the highest-value
    isolation rule). They return plain pydantic ``Finding`` objects. Only
    ``autopsy.ai.pydanticai`` may wrap a *subset* of them as agent tools for the LLM loop.

    A tool is identified by ``name`` and self-registers via ``@register_tool`` in
    ``autopsy.static.registry`` — adding a tool = dropping ONE file, zero shared-file edits.
    """

    @property
    def name(self) -> str:
        """Stable, unique tool identity (read-only — a tool never renames itself)."""
        ...

    def __call__(self, target: str, context: IntakeReport) -> list[Finding]:
        """Analyze ``target`` (a path inside the workspace), reading prior facts from ``context``.

        MUST be pure-ish and side-effect-free w.r.t. the artwork (parse, never execute — DESIGN §4).
        Returns evidence-linked findings; never mutates ``context``.
        """
        ...


# ---------------------------------------------------------------------------
# LLM — the lowest-level inference seam (charter: best-isolated seam, LiteLLM today)
# ---------------------------------------------------------------------------


@runtime_checkable
class LLM(Protocol):
    """An OpenAI-compatible text-completion seam, addressed by capability alias only.

    The ``alias`` is a capability name the adapter maps to a LiteLLM model (e.g. the adapter
    knows 'fast'/'think' route to ``analysis/fast`` / ``analysis/think``). The domain never names
    a model id; a model swap is one LiteLLM config line.
    """

    async def complete(self, alias: str, prompt: str) -> str:
        """Return the model's text completion for ``prompt`` using capability ``alias``."""
        ...


# ---------------------------------------------------------------------------
# Reasoner — the agent-loop seam (charter: PydanticAI today, the ONLY pydantic_ai consumer)
# ---------------------------------------------------------------------------


@runtime_checkable
class Reasoner(Protocol):
    """The LLM analysis seam — capability-named (classify / investigate), never a tier.

    Implemented by ``autopsy.ai.pydanticai`` (the LLM-framework adapter). The domain pipeline
    calls these and is handed *finished* domain objects — all LLM-output parsing happens inside
    the adapter (charter rule #4).

    Retired seams (agentic-investigation-design.md): the one-shot ``plan`` / ``reflect`` rounds,
    the keyhole network judge ``opine_network``, and the separate graph-nav ``identify`` are all
    superseded by ``investigate`` — one agentic analyst session that navigates the evidence
    workspace, judges the network endpoints, and identifies the work in one grounded report.
    """

    async def classify(self, target: str, kb: IntakeReport) -> list[Finding]:
        """Quick-pass light-AI: classify/summarize ONE member, returning finished Findings.

        Cheap orientation over the text members (fast tier) — stays alongside the investigator.
        """
        ...

    async def investigate(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        deep_reader: DeepReader | None = None,
        on_activity: Callable[[str], None] | None = None,
        cancel: Callable[[], bool] | None = None,
        ask: Callable[[str], str | None] | None = None,
        guidance: Callable[[], list[str]] | None = None,
    ) -> InvestigationReport:
        """ONE analyst session over the evidence workspace (agentic-investigation-design.md).

        A tool-loop agent maps the artwork's CRUCIAL parts: the boot/entry chain, the defining
        components + how they connect, every network endpoint judged generically (artwork vs
        runtime noise vs constructed-at-runtime), dependencies, fidelity risks — and lists what
        it deliberately left unexplored. Read-only navigation tools are path-jailed to the
        ``workspace`` roots; the extraction tools (``unpack`` / ``deep_read``) invoke ONLY the
        existing deterministic module code paths. ``deep_reader`` is the routed side-car reader
        the ``deep_read`` tool dispatches through (absent → the tool reports 'unavailable').

        ``ask``/``guidance`` are the human-in-the-loop chat (both optional; absent → the analyst
        runs autonomously): ``ask`` posts a question and BLOCKS for the researcher's answer;
        ``guidance`` drains the researcher's unsolicited notes each turn. The transport (in-process
        stdin for the CLI, the pg job store for the web/job path) is the adapter's concern.

        MUST NOT raise and MUST NOT return ``None``: any failure (gateway down, step cap, tool
        death) composes a PARTIAL report from the accumulated ``note_finding`` entries (the
        graceful-partial doctrine). The report's ``entry_point`` is ``llm-fallback`` authority —
        it NEVER overrides a deterministic header (DESIGN §3, Part B #2)."""
        ...

    async def refine_graph(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> RunGraph:
        """The structural-cartographer pass: build the RUN GRAPH (the flow) from the investigation's
        context. Runs AFTER ``investigate`` has converged, so the analyst knows the whole picture,
        then lays the real execution + data flow (what launches/loads/reads/calls/reaches what) over
        the thin deterministic skeleton — which for a decompiled work is just archive containment.

        Graph-authoring tools accrete grounded nodes/edges one at a time (no caps, detail preserved);
        every node id is path-jailed to a REAL workspace file, so the model JUDGES the flow but never
        invents a node. Runtime-agnostic. MUST NOT raise: any failure returns the best graph accreted
        so far (the skeleton at worst — the graph only ever gains grounded detail)."""
        ...

    async def eval_characterizations(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        """The EVAL pass of the actionable-unknown loop: INDEPENDENTLY grade each revival contract the
        analyst produced (the ``investigate/`` endpoint findings in ``kb.findings``) against its OWN
        bundled source —
        convergence/divergence/absence + a cheapest-first escalation recommendation. It does NOT mark
        its own homework: a fresh grounded judge sees only the contract + the source, never the
        analyst's reasoning. Returns one ``characterization_eval`` finding per contract (confidence
        tracks the verdict). Runs AFTER investigate converges. MUST NOT raise: a degraded judge yields
        an ``ungraded`` finding and the characterisation stands."""
        ...

    async def synthesize(
        self,
        kb: IntakeReport,
        fact_table: str,
        questions: tuple[str, ...],
        *,
        prior: SynthesisDoc | None = None,
        alias: str | None = None,
        on_activity: Callable[[str], None] | None = None,
    ) -> SynthesisDoc:
        """Answer the four questions over the ASSEMBLED report, and name what does not hold up.

        ``fact_table`` is the deterministic pairing produced by ``domain.phases.synthesis`` —
        statements from parts of the report that never otherwise meet. The judgement is the model's:
        which claims contradict each other, which rest on an assumption worth stating, which cannot
        be answered at all. An OPEN answer must carry the question to put to a researcher; that is
        the whole point of the status existing.

        ``prior`` is the previous round's document when the researcher has since answered — so a
        second pass revises rather than starts over. ``alias`` picks one configured model for this
        pass; the caller varies it across the panel because model family, not pass count, is what
        widens which contradictions get seen.
        """
        ...

    def synthesis_panel(self) -> list[str]:
        """The configured aliases for the synthesis passes, in order (at least one)."""
        ...

    async def falsify_contracts(
        self,
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        """The FALSIFICATION pass (Tier B1): make each revival claim REFUTABLE against an external
        ORACLE, not just the bundled source. Independently prognose every network revival contract the
        analyst recorded against the Internet Archive — a ``serve-from-archive`` recovery that assumes a
        capture the archive never took is REFUTED; a capture the analyst dismissed is a REVISION.
        Deterministic (a CDX sweep + rules — no LLM). Returns one ``falsification`` finding per contract
        the oracle could speak to. MUST NOT raise; with no archive backend it returns ``[]`` (the claim
        stays needs-runtime). The running-VM oracle is a future sibling behind the same seam."""
        ...

    async def scope_subtrees(
        self,
        candidates: list[ScopeCandidate],
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[ScopeVerdict]:
        """The SCOPING SPECIALIST: judge which candidate subtrees are OPAQUE dependencies (a bundled
        runtime/installer/SDK/vendored libs — provision-in-VM, not artwork logic) vs the work's own
        code/assets/data (kept, graphed). The deterministic detector EXTRACTS the candidates + their
        structural evidence (member counts, density, a spread of sample paths); this seam JUDGES them
        GENERICALLY from that evidence — no hardcoded runtime list (autopsy doctrine: extract signals,
        the model judges; never set-fit to one artwork). Runs BEFORE the graph is built, so a bundled
        runtime never explodes it. MUST NOT raise and returns one verdict per candidate it decided;
        an empty return (no LLM / failure) means 'fall back to the deterministic auto flags'."""
        ...

    async def orient_bundle(
        self, portrait: BundlePortrait, kb: IntakeReport, guidance: str = ""
    ) -> BundleVerdict:
        """The ORIENTATION judge: from the deterministic bundle portrait (file tree + per-executable
        metadata) declare the entry point(s) and the WORK-vs-COMMODITY partition — the automated
        stand-in for the curator declaration the preservation field defers to (design note §5b). One
        focused FINALIZE-tier shot, no tools; the deterministic layer EXTRACTS the portrait, this
        seam JUDGES it generically (never a hardcoded runtime list). Returns a PROPOSAL, never a
        destructive command: the phase keeps the anchor + summarises commodity, and asks the
        researcher when ``need_researcher``. MUST NOT raise — a failure/no-LLM returns a low-
        confidence ``need_researcher`` verdict so the pipeline falls back to the deterministic path.

        ``guidance`` is the researcher's answer to the judge's own question, on a SECOND pass: the
        human supplies the evidence the bytes could not, and the judge re-reads the portrait with it
        rather than the phase overwriting the verdict by hand. That keeps the division intact —
        deterministic extracts, the judge judges, the human contributes knowledge, not a patch."""
        ...

    async def hint_endpoints(self, urls: list[str]) -> dict[str, str]:
        """ADVISORY per-URL identity hints — a cheap CLASSIFY-tier PRIOR for the analyst, not a verdict.

        Given the mined endpoint URLs, return ``{url: 'category — note'}`` describing what each URL most
        likely is (a namespace/spec URI, a CDN/library host, an update/telemetry endpoint, a plausible
        artwork backend …). Seeds the analyst's per-endpoint judgement so the expensive model does not
        burn tool-calls re-deriving well-known legacy URIs. STRICTLY advisory: it never sets ``origin``,
        never discounts the network-scope gate, never subtracts. Cheapest tier; MUST NOT raise — a
        failure returns ``{}`` and the endpoints stay unhinted."""
        ...


# ---------------------------------------------------------------------------
# Understander — the narrate-over-the-behavior-map seam (understand-layer; LLM today, stub fallback)
# ---------------------------------------------------------------------------


@runtime_checkable
class Understander(Protocol):
    """The understand/docs synthesizer seam — capability-named (``narrate``), never a tier.

    Narrates a conservator-facing ``UnderstandDoc`` OVER ``kb.behavior_map`` (understand-layer
    design): the behavior map IS the retrieval context, so narration NEVER touches artwork bytes —
    parse-never-execute holds. LLM-assisted in the real adapter (``autopsy.ai.understand``), with
    a DETERMINISTIC template fallback so ``--no-llm`` still emits ``understand.md``. All LLM-output
    parsing lives in the adapter (charter rule #4); the domain is handed a finished ``UnderstandDoc``.
    """

    async def narrate(self, kb: IntakeReport) -> UnderstandDoc:
        """Narrate the understand doc over ``kb.behavior_map`` (cites node ids; never reads bytes)."""
        ...


# ---------------------------------------------------------------------------
# DeepReader — the RE/MCP binary deep-read seam (charter: pyghidra-mcp side-car, flagged if absent)
# ---------------------------------------------------------------------------


@runtime_checkable
class DeepReader(Protocol):
    """Decompile/inspect ONE of the artwork's OWN binaries via an RE side-car (DESIGN §4 ``decompile``).

    Implemented by an adapter over the configured ``pyghidra_mcp_url`` (the McpClient). Invoked at
    the deep-read seam on top-ranked ``binary``/``entry`` nodes — the artwork's own binaries, NOT
    system DLLs (the graph distinguishes them). Returns finished ``Finding`` objects
    (strings/imports/referenced-resources/pseudocode) that re-enter the next build-graph as
    imports/reads/connects edges.

    GUARD (charter / STRUCTURAL_LOOP.md): if the side-car is unset or unreachable the adapter MUST
    degrade to a single flagged note Finding — it MUST NOT crash the deterministic pipeline.
    """

    @property
    def available(self) -> bool:
        """Whether a deep-read side-car is configured + reachable (else the caller flags + skips)."""
        ...

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        """Decompile/inspect ``target`` (an OWN binary) -> Findings. Degrades to a flagged note."""
        ...


# ---------------------------------------------------------------------------
# Storage — input/artifact bytes seam (charter: local fs / drive today, S3 planned, flip in config)
# ---------------------------------------------------------------------------


@runtime_checkable
class Storage(Protocol):
    """Where inputs, the unpacked workspace, and artifacts live (DESIGN §2.1 object-storage seam).

    Local disk by default, or a vmctl artwork drive; an S3/MinIO adapter is not implemented yet. The domain
    composes artifacts as bytes/objects and writes them THROUGH this port — it never touches a
    filesystem or boto3 directly.
    """

    async def put(self, key: str, data: bytes) -> str:
        """Store ``data`` at ``key``; return the canonical stored key/URI."""
        ...

    async def get(self, key: str) -> bytes:
        """Read the bytes stored at ``key``."""
        ...

    async def exists(self, key: str) -> bool:
        """Whether ``key`` exists."""
        ...

    def workspace_path(self, job_id: str) -> str:
        """The local filesystem path of the unpacked working tree for ``job_id``.

        Tools need real paths to shell out to characterization binaries; a future S3 backend
        would materialize to a local scratch dir and return that path.
        """
        ...

    def reports_path(self, job_id: str) -> str:
        """The local filesystem dir the job's deliverables are persisted into
        (manifest.json, kb/*.md, runbook.json, suggestions.json) — ``analysis/``
        on an artwork drive, ``jobs/<id>/analysis/`` under a local root."""
        ...


# ---------------------------------------------------------------------------
# KBSink — export target seam (charter: files today, OWUI/RAG sink later)
# ---------------------------------------------------------------------------


@runtime_checkable
class KBSink(Protocol):
    """Where the rendered KB docs land (DESIGN §6.1).

    Today: markdown + JSON files via ``Storage``. Later: an OWUI/RAG ingestion sink — added as a
    new adapter, the domain unchanged.
    """

    async def emit(self, job_id: str, docs: list[KBDoc], manifest: IntakeReport) -> None:
        """Persist the KB doc bundle + manifest for ``job_id``."""
        ...


# ---------------------------------------------------------------------------
# Progress — live job telemetry seam (job-orchestration-design.md §5)
# ---------------------------------------------------------------------------


@runtime_checkable
class Progress(Protocol):
    """Live progress of a running job — phase transitions + throttled per-member counts.

    The pipeline emits through this as it works; an adapter persists events to the job store for
    the UI to poll. Progress is best-effort TELEMETRY, never control flow: adapters must swallow
    their own IO failures, and the pipeline guards every emit — a broken progress sink can never
    fail an analysis. The no-op default keeps the CLI and tests engine-free.
    """

    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        """Record one progress event. ``done``/``total`` carry member-scan counts when known."""
        ...


# ---------------------------------------------------------------------------
# Limits — the ONE frozen budget object (runtime-architecture-review.md P3/H7)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Limits:
    """The run-level budgets, as ONE frozen value object instead of loose scalar ``run_pipeline``
    kwargs. Built at an entry point from ``settings.budgets`` (see ``Limits.from_budgets``); the
    defaults here are the canonical fallbacks used by tests and any caller that doesn't override.

    Holds BOTH the top-level run budgets (member/graph/network/session) AND the deeper per-phase
    caps (deep-read/decompile/quick-pass/code-semantics/causal/diminishing/identity-ceiling) that
    used to live as module constants in ``domain/phases/*`` — so all run tuning lives in one place
    (runtime-architecture-review.md H7: no caps in two places). The per-phase defaults below are the
    exact former constant values, so a default run is byte-identical."""

    member_cap: int = 2000  # static-1 all-files pass cap (sampled + logged beyond)
    identity_research: bool = True  # config switch: may the analyst query external catalogues?
    static_workers: int = 0  # 0 = auto (min(32, cpu*2))
    node_budget: int = 4000  # run-graph member-node cap (after sidecar folding)
    network_budget: int = 15  # mined network-node cap
    auto_network_cap: int = 10  # >this many endpoints → researcher scoping, no auto-resolve
    max_sessions: int = 3  # analyst re-seed ceiling
    ask_interval_s: int | None = None  # researcher circle-check interval (None = never ask)
    #: ONE cumulative unpack allowance for the whole JOB (uncompressed bytes / extracted entries).
    #: The unpack tool's bomb guard is per-archive and re-arms on every call, so nothing bounded a
    #: job whose bundle holds many nested archives (breadth x rounds multiplied the per-archive cap).
    #: Copied onto ``kb.budgets`` by ``phase1_static``; every extraction draws it down. Defaults are
    #: the per-archive caps, so a normal single-bundle job is unchanged.
    unpack_bytes: int = 32 * 1024**3
    unpack_entries: int = 500_000
    # --- per-phase caps (formerly module constants in domain/phases/*) ---
    decompile_target_cap: int = 40  # carved runtime casts deep-read UNCONDITIONALLY
    #: DEFENSIVE runaway backstop for the deep-read FIXPOINT loop — NOT a coverage cap. Each round now
    #: reads EVERY pending important node and reloops only for the references a read surfaced, so the
    #: loop converges in a handful of rounds (≈ the reference-chain depth); this just bounds a
    #: pathological graph that regenerates nodes forever. The read-once dedup already guarantees
    #: termination. (Was a hard 5-round ceiling + a top-N-per-round slice that starved coverage.)
    deep_read_rounds: int = 40
    quick_pass_cap: int = 15  # TEXT members routed to the fast tier per quick pass (cost cap)
    code_semantics_cap: int = 600  # imperative-source members the code-semantics pass reads per run
    #: Causal-pass ORIGINAL source members read per run. Skips are recorded as a coverage-gap finding.
    causal_cap: int = 1200
    #: Causal-pass source files read PER decompiled tree — a RUNAWAY guard, not a coverage limit
    #: (causal findings fold past the finding budget). Measured: one authored Director movie carried
    #: 1,484 distinct Lingo scripts; the vendored-jar explosion it guards against was 21,674 files.
    causal_tree_cap: int = 5000
    diminishing_min: int = (
        5  # headless: min net-new findings/session before a session counts low-yield
    )
    diminishing_streak: int = 2  # headless: consecutive low-yield sessions that trip convergence
    identity_ceil_mult: int = 2  # identity fold-past ceiling as a multiple of the finding cap
    #: How many independent synthesis passes to union before putting the result to a researcher.
    #: Contradiction-finding turned out to be SAMPLING-limited, not capability-limited: four runs
    #: of one model over one unchanged fact table returned 2-4 contradictions each, always the same
    #: two, and six distinct ones across the set. A single pass therefore reports a draw, not a
    #: finding. Passes are independent and deduped, so this trades a few cheap calls (~23 s each)
    #: for coverage the prompt cannot buy.
    synthesis_passes: int = 3
    #: PER-PHASE finding budget. The cap exists to stop one phase following a path forever, so it
    #: has to bind per phase — measured, a global cap does not: on two real bundles ``static-1``
    #: alone folded 8001 and 8002 findings into an 8000 cap, and every later phase then lived off
    #: the identity exemption. First past the post took the whole budget.
    phase_max_findings: int = 8000

    @classmethod
    def from_budgets(
        cls,
        *,
        budgets: Any,
        max_sessions: int,
        ask_interval_s: int | None,
        identity_research: bool = True,
    ) -> Limits:
        """Map a ``config.BudgetSettings`` (+ the investigate loop's ``max_sessions``) to ``Limits``.
        Kept out of ``domain`` purity's way by taking the settings duck-typed — the entry point owns
        the config import, the domain only sees this flat value object."""
        return cls(
            member_cap=budgets.max_static1_members,
            static_workers=budgets.max_static_workers,
            node_budget=budgets.max_graph_nodes,
            network_budget=budgets.max_network_nodes,
            auto_network_cap=budgets.max_auto_network_endpoints,
            max_sessions=max_sessions,
            ask_interval_s=budgets.ask_interval_s,
            unpack_bytes=budgets.max_unpack_bytes,
            unpack_entries=budgets.max_unpack_entries,
            identity_research=identity_research,
        )


# ---------------------------------------------------------------------------
# SessionHost — the ONE human-in-the-loop + lifecycle port (P3/H4/H5)
# ---------------------------------------------------------------------------


@runtime_checkable
class SessionHost(Protocol):
    """The single seam carrying every human-in-the-loop + lifecycle interaction the pipeline needs,
    so ``run_pipeline`` takes ONE ``host`` instead of nine loose callbacks (``cancel``/``ask``/
    ``guidance``/``recall_scope``/``remember_scope``/``confirm_installer``/``on_preflight``/
    ``on_terminal`` + ``progress``). Two implementations: a TTY/stdin ``CliSessionHost`` and a
    Postgres-backed ``StoreSessionHost`` wrapping the ``JobStore``. A new entry path (a future HTTP
    engine, a test harness) implements ONE port, not nine callbacks. See ``NullSessionHost`` for the
    headless no-op defaults every method may fall back to (all interaction is optional)."""

    @property
    def progress(self) -> Progress:
        """The live telemetry sink (never control flow — see :class:`Progress`)."""
        ...

    def interactive(self) -> bool:
        """Whether a researcher channel is wired at all. False → headless: the pipeline never blocks
        on an ``ask`` and relies on convergence. (True even for a CLI on a non-TTY, where ``ask``
        simply returns ``None`` per call — matching the historical 'callback present but no answer'.)"""
        ...

    def preflight_mode(self) -> str:
        """``"off"`` (no preflight — tests/headless), ``"sync"`` (CLI blocking confirm), or ``"async"``
        (store-backed persist + pause). Replaces the old ``confirm_installer``/``on_preflight`` is-None
        gating with one explicit mode."""
        ...

    def cancelled(self) -> bool:
        """True if the researcher requested a cooperative stop (→ analyst composes a PARTIAL)."""
        ...

    def ask(self, question: str) -> str | None:
        """Put the analyst's question to the researcher and block for an answer; ``None`` = no answer
        (headless / timed out / non-TTY) → the analyst proceeds and flags an unknown."""
        ...

    def drain_guidance(self) -> list[str]:
        """Return + clear any unsolicited researcher notes injected since the last drain."""
        ...

    def recall_scope(self) -> str | None:
        """The durable per-job network-scope decision, if the researcher already made one."""
        ...

    def remember_scope(self, scope: str) -> None:
        """Persist the researcher's network-scope decision so later attempts reuse it."""
        ...

    def confirm_installer(self, report: PreflightReport) -> bool:
        """SYNCHRONOUS preflight gate (CLI): block for a yes/no before the expensive analysis."""
        ...

    def on_preflight(self, report: PreflightReport) -> None:
        """ASYNC preflight (job/web): persist the report; the pipeline may then PAUSE for out-of-band
        confirmation (see :attr:`confirmed`)."""
        ...

    def on_terminal(self, summary: dict[str, Any]) -> None:
        """Early-commit the terminal result BEFORE the slow narration/artifact write, so a late
        SIGKILL keeps the done-partial (store path); a no-op on the CLI."""
        ...

    def member_prevalence(self, work: str, keys: set[str]) -> dict[str, int]:
        """Cross-corpus member index: for each key (a content digest or a ``name@version`` key), in
        how many works OTHER than ``work`` it occurs. Missing key = 0. ``{}`` with no index."""
        ...

    def record_members(self, work: str, rows: list[tuple[str, str]]) -> None:
        """Feed the member index with this work's ``(digest, name_key)`` rows (replaces any earlier
        rows of the same work — a re-run never counts twice). A no-op with no index."""
        ...


class NullSessionHost:
    """Headless no-op :class:`SessionHost` — no researcher, no store. Every interaction degrades
    safely: no cancel, no answer (analyst proceeds + flags unknowns), no scope memory, preflight
    NOT auto-confirmed. Concrete hosts (CLI, store) subclass and override only what they add."""

    def __init__(self, progress: Progress | None = None) -> None:
        self._progress = progress or _NullProgress()

    @property
    def progress(self) -> Progress:
        return self._progress

    def interactive(self) -> bool:
        return False

    def preflight_mode(self) -> str:
        return "off"

    def cancelled(self) -> bool:
        return False

    def ask(self, question: str) -> str | None:
        return None

    def drain_guidance(self) -> list[str]:
        return []

    def recall_scope(self) -> str | None:
        return None

    def remember_scope(self, scope: str) -> None:
        return None

    def confirm_installer(self, report: PreflightReport) -> bool:
        return False

    def on_preflight(self, report: PreflightReport) -> None:
        return None

    def on_terminal(self, summary: dict[str, Any]) -> None:
        return None

    def member_prevalence(self, work: str, keys: set[str]) -> dict[str, int]:
        return {}

    def record_members(self, work: str, rows: list[tuple[str, str]]) -> None:
        return None


class _NullProgress:
    """The no-op progress sink backing a :class:`NullSessionHost` (CLI/tests stay engine-free)."""

    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        return None
