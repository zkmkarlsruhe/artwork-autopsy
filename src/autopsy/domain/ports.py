"""Ports — the stable Protocol seams the domain depends on (charter: ports & adapters).

The domain core depends ONLY on these Protocols; concrete frameworks (PydanticAI, LiteLLM,
boto3, local fs) live in adapter packages and are injected. Swapping a framework = swapping one
adapter; nothing in ``domain/`` moves.

Capability-named, never model/tier-named (charter rule): ``Reasoner`` exposes plan/classify/
reflect, NEVER ``analysis/fast`` or ``analysis/think``. Tier routing is an adapter concern that
lives in ``autopsy.reason.tiers``.

NOTE: there is deliberately NO ``Queue`` protocol. The queue is a DEPLOYMENT seam, not a port
(charter): the API enqueues via a thin ``enqueue()`` function and the worker calls
``run_pipeline(job)`` — ``domain/`` never knows a queue exists.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol, runtime_checkable

from autopsy.domain.model import (
    Finding,
    IntakeReport,
    InvestigationReport,
    KBDoc,
    UnderstandDoc,
    Workspace,
)
from autopsy.domain.runtime_graph import RunGraph
from autopsy.domain.scoping import ScopeCandidate, ScopeVerdict

# ---------------------------------------------------------------------------
# Tool — a deterministic static analyzer (charter rule #2)
# ---------------------------------------------------------------------------


@runtime_checkable
class Tool(Protocol):
    """A plain in-process callable: (a file/context) -> Findings.

    Tools are NEVER written as ``@agent.tool`` functions (charter rule #2 — the highest-value
    isolation rule). They return plain pydantic ``Finding`` objects. Only
    ``autopsy.reason.pydanticai`` may wrap a *subset* of them as agent tools for the LLM loop.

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

    Implemented by ``autopsy.reason.pydanticai`` (the LLM-framework adapter). The domain pipeline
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


# ---------------------------------------------------------------------------
# Understander — the narrate-over-the-behavior-map seam (understand-layer; LLM today, stub fallback)
# ---------------------------------------------------------------------------


@runtime_checkable
class Understander(Protocol):
    """The understand/docs synthesizer seam — capability-named (``narrate``), never a tier.

    Narrates a conservator-facing ``UnderstandDoc`` OVER ``kb.behavior_map`` (understand-layer
    design): the behavior map IS the retrieval context, so narration NEVER touches artwork bytes —
    parse-never-execute holds. LLM-assisted in the real adapter (``autopsy.reason.understand``), with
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
# Storage — input/artifact bytes seam (charter: local fs / S3, flip in config)
# ---------------------------------------------------------------------------


@runtime_checkable
class Storage(Protocol):
    """Where inputs, the unpacked workspace, and artifacts live (DESIGN §2.1 object-storage seam).

    Local disk by default; S3/MinIO when configured (degrade to disk gracefully). The domain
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

        Tools need real paths to shell out to characterization binaries; an S3 backend
        materializes to a local scratch dir and returns that path.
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
