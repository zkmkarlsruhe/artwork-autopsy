"""The PydanticAI ``Reasoner`` adapter — the framework seam (charter rule #1).

``pydantic_ai`` may be imported ONLY here and in ``reason.investigate`` (the analyst-session
loop this adapter drives). Two enforcers keep the rule honest: ruff's flake8-tidy-imports
banned-api (every ``pydantic_ai`` import carries a ``# noqa: TID251`` because the ban is
project-wide) and the CI grep ``scripts/check_import_ban.py`` (which scopes the allowance to
``src/autopsy/ai/``). Nothing framework-specific escapes the ``ai`` package.

All ``pydantic_ai`` imports are **lazy** (inside methods/helpers), so importing this module never
requires the framework to be installed — the domain pipeline can run with the ``StubReasoner`` and a
slim image. The framework is only touched when ``PydanticAIReasoner`` actually runs a phase.

Shape (MODELS.md §3.3, agentic-investigation-design.md):
  - ONE ``LiteLLMProvider`` (base_url + key from ``Settings.llm``) backs the tier models.
  - ``OpenAIChatModel``s named by **alias only** — aliases come from ``reason.tiers``, never a
    hardcoded model id (``analysis/fast`` backs classify AND the investigator's tool loop).
  - MCP servers from ``autopsy.mcp.configured_servers`` are passed as PydanticAI **native toolsets**
    (charter rule #3 — the relaxed rule: idiomatic native MCP) — attached to the investigator agent.
  - Structured output: all LLM-output parsing lives in ``reason/`` (charter rule #4: the domain is
    handed finished ``Finding`` / ``InvestigationReport`` objects).

Retired seams (superseded by ``Reasoner.investigate`` — agentic-investigation-design.md): the
one-shot ``plan``/``reflect`` rounds, the ``opine_network`` keyhole judge (``reason.llm_judge``
stays on disk as a standalone primitive), and the separate graph-nav ``identify`` call
(``reason.graph_nav`` stays on disk; its accessors are reused by the investigator).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autopsy.ai.tiers import Capability, alias_for
from autopsy.config import Settings
from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    InvestigationReport,
    Layer,
    Workspace,
)
from autopsy.domain.ports import DeepReader, Reasoner
from autopsy.domain.runtime_graph import RunGraph
from autopsy.domain.scoping import (
    BundlePortrait,
    BundleVerdict,
    EntryCandidate,
    ScopeCandidate,
    ScopeVerdict,
)
from autopsy.mcp import MCPServer, configured_servers, local_host_client, streamable_http_url

_log = logging.getLogger(__name__)

if TYPE_CHECKING:  # type-only — never imported at runtime, so the module loads framework-free
    from pydantic_ai import Agent  # noqa: TID251  (reason/ is the only pydantic_ai seam)

#: Where the versioned prompt templates + playbook live (prompts are DATA, not code — charter).
_PROMPTS = Path(__file__).parent / "prompts"


# ---------------------------------------------------------------------------
# Prompt loading (versioned templates are config — charter)
# ---------------------------------------------------------------------------


@cache
def _load_prompt(name: str) -> str:
    """Read a versioned prompt template from ``reason/prompts/`` (cached; prompts are immutable data)."""
    return (_PROMPTS / f"{name}.md").read_text(encoding="utf-8")


@cache
def _load_playbook() -> str:
    """Read the black-box approach playbook (fed to the THINK model as priors — DESIGN §3A)."""
    return (_PROMPTS / "playbook.yaml").read_text(encoding="utf-8")


def _kb_digest(kb: IntakeReport) -> str:
    """A compact, prompt-safe digest of the KB (tree + facts), NEVER raw bytes (DESIGN §3.1).

    The AI rounds read this digest and grep/slice big members via tools — they never get a file
    dumped into context. Excludes the volatile phase_trace/budgets (not reasoning signal).
    ``utf8_safe``: member names with undecodable bytes (surrogates) must not crash the dump.
    """
    import json

    from autopsy.report.artifacts import utf8_safe

    return utf8_safe(
        json.dumps(
            kb.model_dump(mode="json", exclude={"phase_trace": True, "budgets": True}),
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )


#: The ONE ceiling on the KB digest injected into a model prompt. A large bundle's KB is tens of MB
#: (thousands of findings), so an UNcapped digest blows the model context / TPM limit — the bug that
#: 429'd/400'd the whole quick-pass on the big CYF works. Both tiers cap through ``_bounded_digest``
#: so they can never drift: investigate at the full ceiling, the fast/classify tier tighter (it is
#: per-member + high-volume, and only needs enough KB context to label ONE member).
_MAX_DIGEST_CHARS = 24_000
_CLASSIFY_DIGEST_CHARS = 8_000
#: Hard wall-clock on ONE wayback-specialist spawn. The sub-agent is a multi-turn LLM loop over the
#: archive tools; unbounded it can run ~5 min per URL (observed) and, because it's a single tool call,
#: the analyst's cooperative-cancel can't interrupt it → job hard-fails past its grace window. Cap it
#: well under that grace so a stuck resolve returns a degraded verdict and the analyst moves on.
_WAYBACK_SPECIALIST_TIMEOUT_S = 180


def _era_years(era: str) -> tuple[int | None, int | None]:
    """Parse a free-text era (``"2000"`` / ``"1999-2001"`` / ``"ca. 2002"``) into ``(from_year,
    to_year)`` for the CDX scope. No years → ``(None, None)``; a single year widens ±1 (captures
    cluster around a release)."""
    import re

    years = [int(y) for y in re.findall(r"(?:19|20)\d{2}", era or "")]
    if not years:
        return (None, None)
    lo, hi = min(years), max(years)
    return (lo - 1, hi + 1) if lo == hi else (lo, hi)


def _bounded_digest(kb: IntakeReport, max_chars: int = _MAX_DIGEST_CHARS) -> str:
    """``_kb_digest`` truncated to ``max_chars`` with a marker. The digest leads with the highest-
    signal facts (verdict/entry/layers) and tails into the long finding list, so a tail cut keeps the
    signal while capping the size."""
    digest = _kb_digest(kb)
    if len(digest) <= max_chars:
        return digest
    return digest[:max_chars] + "\n… (digest truncated — see the manifest for the full KB)"


# ---------------------------------------------------------------------------
# StubReasoner — the framework-free no-op (lets the static pipeline run with zero LLM)
# ---------------------------------------------------------------------------


class StubReasoner(Reasoner):
    """A no-op Reasoner: no classification, no analyst session. Lets the deterministic static
    pipeline run end-to-end with zero LLM (DESIGN §3.3: even a 0-AI fallback yields a useful KB).
    Imports NO framework."""

    async def classify(self, target: str, kb: IntakeReport) -> list[Finding]:
        return []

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
        # An EMPTY but COMPLETE report: the session loop must not retry a stub 3 times.
        return InvestigationReport(
            complete=True, note="investigate: stub reasoner — no analyst session (no LLM)"
        )

    async def refine_graph(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> RunGraph:
        # No LLM → the deterministic skeleton stands (no flow overlay).
        return kb.run_graph or RunGraph()

    async def eval_characterizations(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        # No LLM → nothing to grade (the analyst recorded no characterisations either).
        return []

    async def falsify_contracts(
        self,
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        # No archive backend in the framework-free stub → nothing to falsify.
        return []

    async def scope_subtrees(
        self,
        candidates: list[ScopeCandidate],
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[ScopeVerdict]:
        # No LLM → empty → the pipeline falls back to the deterministic `auto` flags.
        return []

    async def orient_bundle(self, portrait: BundlePortrait, kb: IntakeReport) -> BundleVerdict:
        # No LLM → a low-confidence 'ask' verdict; the phase falls back to the deterministic
        # entry-point + opaque-subtree path (never blocks headless).
        return BundleVerdict(confidence="low", need_researcher=True)

    async def hint_endpoints(self, urls: list[str]) -> dict[str, str]:
        # No LLM → no advisory URL hints; the endpoints stay unhinted (the prior is optional).
        return {}


# ---------------------------------------------------------------------------
# PydanticAIReasoner — the real adapter (all pydantic_ai imports lazy, each TID251-suppressed)
# ---------------------------------------------------------------------------


class PydanticAIReasoner(Reasoner):
    """The real PydanticAI ``Reasoner`` (agentic-investigation-design.md; MODELS.md §3.3).

    Two capabilities: ``classify`` (the quick-pass fast-tier one-shot) and ``investigate`` (the
    analyst session — a tool loop run by ``reason.investigate`` on the INVESTIGATE-tier model,
    with the configured MCP side-cars attached as native toolsets). Models are built behind one
    ``LiteLLMProvider``, addressed by alias only.

    Agents are built lazily and memoized on first use — importing this module never imports
    ``pydantic_ai`` (so a slim worker without the framework still loads the module and uses the stub).
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Lazily-built, memoized agent (None until the first phase that needs it).
        self._fast_agent: Agent | None = None
        # One retry-configured OpenAI client, shared across tiers (built once — a fresh client per
        # model would drop the connection pool and re-pay TLS every call).
        self._openai_client: Any = None

    # -- provider / model wiring (alias-only) -------------------------------

    def _provider(self) -> Any:
        """ONE LiteLLM provider for both tiers (DESIGN §5: pluggable base_url + key, OpenAI-compat).

        We hand it a PRE-BUILT ``AsyncOpenAI`` client (LiteLLMProvider then ignores api_base/api_key)
        so we can raise ``max_retries``: the gateway's per-minute TOKEN cap (TPM) returns HTTP 429s,
        and the SDK default of 2 retries is too few — under a saturated shared key a long agentic run
        loses the WHOLE investigate session to one unretried 429. The OpenAI SDK backs off honoring
        ``Retry-After``; since the TPM window resets each minute, ``max_retries`` retries ride out the
        throttle instead of dying. Memoized so every tier shares the one pooled client.
        """
        from pydantic_ai.providers.litellm import LiteLLMProvider  # noqa: TID251

        if self._openai_client is None:
            from openai import AsyncOpenAI

            self._openai_client = AsyncOpenAI(
                base_url=self._settings.llm.base_url,
                api_key=self._settings.llm.api_key,
                max_retries=self._settings.llm.max_retries,
                timeout=self._settings.llm.request_timeout_s,
            )
        return LiteLLMProvider(openai_client=self._openai_client)

    def _model(self, capability: Capability) -> Any:
        """Build an ``OpenAIChatModel`` addressed by the capability's configured **alias** only.

        The alias (``analysis/think`` / ``analysis/fast`` / …) is resolved in ``reason.tiers`` from
        ``Settings.llm`` — NEVER a hardcoded model id. The LiteLLM config backs the alias with a
        concrete model; a model swap is one config line (charter best-isolated seam).
        """
        from pydantic_ai.models.openai import OpenAIChatModel  # noqa: TID251

        alias = alias_for(capability, self._settings.llm)
        return OpenAIChatModel(alias, provider=self._provider())

    # -- MCP servers as native toolsets (charter rule #3) -------------------

    #: MCP servers NOT attached flat to the main analyst — owned by a spawned SPECIALIST sub-agent
    #: instead (the analyst reaches them via a spawn-tool, not inline). Keeps a large search-loop MCP
    #: (wayback: snapshots→available→fetch→judge) out of the analyst's flat toolset.
    _SPECIALIST_ONLY = frozenset({"wayback-mcp"})

    def _mcp_toolsets(self) -> list[Any]:
        """Wire ``mcp.configured_servers()`` as PydanticAI **native** MCP toolsets (relaxed rule).

        Each configured side-car (pyghidra-mcp, radare2-mcp — DESIGN §4) reachable over HTTP becomes
        a native toolset the agent can call to decompile/read packed members WITHOUT executing them.
        SPECIALIST-owned servers (``_SPECIALIST_ONLY``) are excluded here — a sub-agent drives them.

        The toolset is OPTIONAL and its attachment TOLERANT: a configured-but-unreachable side-car is
        SKIPPED (logged), never attached — an unreachable MCP toolset makes ``Agent.run`` raise an
        ``ExceptionGroup`` mid-phase, so the compose default (``PYGHIDRA_MCP_URL`` set on api+worker
        while the ``re``-profile side-car may be down) must degrade to running WITHOUT it. Degrades
        to ``[]`` when none are configured/reachable (standalone slim run).
        """
        toolsets: list[Any] = []
        for server in configured_servers(self._settings.sidecars):
            if server.name in self._SPECIALIST_ONLY:
                continue
            endpoint = _toolset_endpoint(server)
            if not _sidecar_reachable(endpoint):
                _log.warning(
                    "MCP side-car %s (%s) unreachable — THINK agent runs WITHOUT its toolset",
                    server.name,
                    endpoint,
                )
                continue
            try:
                toolsets.append(self._build_mcp_toolset(server))
            except Exception as exc:  # never let a toolset-build error sink the whole think phase
                _log.warning("MCP toolset for %s failed to build (%s) — skipping", server.name, exc)
        return toolsets

    @staticmethod
    def _build_mcp_toolset(server: MCPServer) -> object:
        """One declared MCP server -> a PydanticAI native MCP toolset (transport auto-detected).

        pydantic-ai v2 collapsed the per-transport classes (``MCPServerStreamableHTTP`` /
        ``MCPServerSSE``) into ONE ``MCPToolset`` that infers the transport from the URL: a bare
        HTTP(S) endpoint uses Streamable HTTP, a ``/sse`` suffix selects the (upstream-deprecated)
        SSE transport. We still normalise the streamable-HTTP URL via the SAME ``streamable_http_url``
        helper the deterministic ``reason.ghidra`` adapter uses (``/mcp/`` appended) so both address
        the one endpoint the side-car actually serves (charter rule #3 — they'd otherwise diverge,
        and the agent's toolset would point at the bare host and never connect). The ``MCPServer``
        dataclass carries only config — the framework binding is made here, inside the only consumer.
        """
        from pydantic_ai.mcp import MCPToolset  # noqa: TID251

        raw = server.url or ""
        if raw.rstrip("/").endswith("/sse"):
            return MCPToolset(
                raw, process_tool_call=_refuse_commodity_binary
            )  # /sse suffix -> SSE transport (deprecated upstream)
        url = streamable_http_url(raw)
        # Rewrite the Host header to localhost:<port> (via an httpx event hook in local_host_client)
        # so a side-car whose MCP SDK froze a localhost-only DNS-rebinding allowlist (pyghidra-mcp)
        # accepts the request instead of 421-ing mid-session; TCP still routes via the URL's real
        # host. None (no port / no httpx) → the default transport client.
        client = local_host_client(url)
        if client is not None:
            return MCPToolset(url, http_client=client, process_tool_call=_refuse_commodity_binary)  # type: ignore[arg-type]  # client is an httpx.AsyncClient (httpx import-banned here)
        return MCPToolset(url, process_tool_call=_refuse_commodity_binary)

    # -- agents (built once, memoized) --------------------------------------

    def _make_fast_agent(self) -> Agent:
        """The FAST agent: classify one member (light, high-volume; no tools, no MCP — cheap)."""
        from pydantic_ai import Agent  # noqa: TID251

        agent: Agent = Agent(
            self._model(Capability.CLASSIFY),  # fast tier
            deps_type=IntakeReport,
            system_prompt=(
                "You are the fast stage of artwork-autopsy. Classify/summarize ONE member along the "
                "host/guest/network model. Deterministic facts outrank you; cite evidence, flag "
                "guesses, never override a header."
            ),
        )
        return agent

    def _fast(self) -> Agent:
        if self._fast_agent is None:
            self._fast_agent = self._make_fast_agent()
        return self._fast_agent

    # -- the Reasoner port (classify / investigate) -------------------------

    async def classify(self, target: str, kb: IntakeReport) -> list[Finding]:
        """Quick pass (fast): label/summarize ``target``, returning finished ``Finding`` objects."""
        alias = alias_for(Capability.CLASSIFY, self._settings.llm)
        _log.info("classify session start on %s (model=%s)", Path(target).name, alias)
        prompt = (
            _load_prompt("classify")
            .replace("{target}", target)
            .replace("{kb_digest}", _bounded_digest(kb, _CLASSIFY_DIGEST_CHARS))
        )
        try:
            result = await self._fast().run(prompt, deps=kb, output_type=list[_FindingOutput])
        except Exception as exc:  # gateway/key/model error — surfaced, control flow unchanged
            _log.warning("classify on %s failed (model=%s): %s", Path(target).name, alias, exc)
            raise
        _log.info(
            "classify session end on %s (model=%s, %d finding(s))",
            Path(target).name,
            alias,
            len(result.output),
        )
        return [f.to_domain() for f in result.output]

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
        """ONE analyst session: the ``reason.investigate`` tool loop on the INVESTIGATE-tier model.

        NO caps — the session runs until the picture is coherent or the researcher CANCELS (no step
        cap, no wall-clock: a work with any number of endpoints must review them all). ``on_activity``
        is the progress heartbeat (churn view); ``cancel`` is the cooperative stop. The configured MCP
        side-cars ride along as native toolsets (charter rule #3). The loop NEVER raises and never
        returns ``None`` — any stop composes a partial report from the accumulated notes.
        """
        from autopsy.ai import investigate as _investigate

        alias = alias_for(Capability.INVESTIGATE, self._settings.llm)
        finalize_alias = alias_for(Capability.FINALIZE, self._settings.llm)
        _log.info("investigate session start (explore=%s finalize=%s)", alias, finalize_alias)
        report = await _investigate.run_investigation(
            kb,
            workspace,
            self._settings,
            model=self._model(Capability.INVESTIGATE),
            model_name=alias,
            finalize_model=self._model(Capability.FINALIZE),
            finalize_model_name=finalize_alias,
            deep_reader=deep_reader,
            extra_toolsets=self._mcp_toolsets(),
            on_activity=on_activity,
            cancel=cancel,
            ask=ask,
            guidance=guidance,
            spawn_wayback=self._resolve_archive
            if self._settings.sidecars.wayback_mcp_url
            else None,
            prognose_archives=(
                self._prognose_archives if self._settings.sidecars.wayback_mcp_url else None
            ),
        )
        _log.info("investigate session end (model=%s)", alias)
        return report

    def _wayback_toolset(self) -> object | None:
        """Build the wayback-mcp toolset for the SPECIALIST sub-agent (not attached to the analyst).
        None when unconfigured/unreachable → the specialist reports 'no archive backend'."""
        for server in configured_servers(self._settings.sidecars):
            if server.name != "wayback-mcp":
                continue
            if not _sidecar_reachable(_toolset_endpoint(server)):
                _log.warning("wayback-mcp unreachable — specialist runs without ground truth")
                return None
            with contextlib.suppress(Exception):
                return self._build_mcp_toolset(server)
        return None

    async def _prognose_archives(self, urls: list[str], era: str = "") -> dict:
        """CHEAP archival triage: one deterministic ``wayback_prognosis`` MCP call (a single host CDX
        sweep per host) over a CLUSTER of dead URLs → which are archivable and roughly how well, so
        the analyst only spends the ~180s specialist on the promising ones. Never raises — a missing
        backend / transport failure returns ``{"ok": False, ...}`` and the analyst falls back to
        resolving directly (bounded)."""
        from autopsy.mcp import call_tool

        url = self._settings.sidecars.wayback_mcp_url
        args: dict = {"urls": [str(u) for u in urls if str(u).strip()]}
        fy, ty = _era_years(era)
        if fy:
            args["from_year"] = fy
        if ty:
            args["to_year"] = ty
        out = await call_tool(url, "wayback_prognosis", args)
        if not isinstance(out, dict):
            return {"ok": False, "error": "prognosis unavailable", "results": []}
        return out

    async def _resolve_archive(self, endpoint: str, era: str = "", response_use: str = "") -> dict:
        """The WAYBACK SPECIALIST sub-agent: spawn a focused agent over the wayback-mcp tools to
        resolve what ``endpoint`` originally served near ``era`` (``response_use`` = how the artwork
        consumes it, so the specialist can pick the fitting capture). Returns a structured verdict —
        never raises (a spawn failure → ``{"archived": False, "error": …}``)."""
        toolset = self._wayback_toolset()
        if toolset is None:
            return {"archived": False, "error": "no wayback backend configured/reachable"}
        try:
            from pydantic_ai import Agent  # noqa: TID251

            agent: Any = Agent(
                self._model(Capability.INVESTIGATE),
                output_type=_ArchiveVerdict,
                system_prompt=_load_prompt("wayback-specialist"),
                toolsets=[toolset],  # type: ignore[list-item]  # _wayback_toolset returns a runtime MCPToolset (object-typed at this boundary)
            )
            prompt = (
                f"Endpoint: {endpoint}\nArtwork era: {era or 'unknown'}\n"
                f"How the artwork consumes the response: {response_use or 'unknown'}\n\n"
                "Resolve what this URL served near that era. Use the wayback tools in a loop, then "
                "return the structured verdict."
            )
            result = await asyncio.wait_for(
                agent.run(prompt), timeout=_WAYBACK_SPECIALIST_TIMEOUT_S
            )
            return result.output.model_dump()
        except (TimeoutError, asyncio.TimeoutError):  # noqa: UP041 — a slow archive must not hang the job
            _log.warning(
                "wayback specialist timed out on %s after %ss",
                endpoint,
                _WAYBACK_SPECIALIST_TIMEOUT_S,
            )
            return {
                "archived": False,
                "error": f"specialist timeout after {_WAYBACK_SPECIALIST_TIMEOUT_S}s",
            }
        except Exception as exc:  # a spawn/gateway failure must never sink the investigation
            _log.warning("wayback specialist failed on %s: %s", endpoint, exc)
            return {"archived": False, "error": f"{type(exc).__name__}: {exc}"[:200]}

    async def refine_graph(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> RunGraph:
        """The structural-cartographer pass (``reason.graph_refine``): overlay the traced flow onto
        the deterministic skeleton. Runs on the INVESTIGATE-tier model (same agentic tier), no caps.
        Never raises — returns the best graph accreted (skeleton at worst)."""
        from autopsy.ai import graph_refine as _refine

        alias = alias_for(Capability.INVESTIGATE, self._settings.llm)
        _log.info("refine graph start (model=%s)", alias)
        graph = await _refine.run_graph_refinement(
            kb,
            workspace,
            self._settings,
            model=self._model(Capability.INVESTIGATE),
            on_activity=on_activity,
            cancel=cancel,
        )
        _log.info(
            "refine graph end (model=%s): %d node(s), %d edge(s)",
            alias,
            len(graph.nodes),
            len(graph.edges),
        )
        return graph

    async def eval_characterizations(
        self,
        kb: IntakeReport,
        workspace: Workspace,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        """The EVAL pass (``reason.reflexion``): independently grade each recorded revival contract
        against its bundled source on the FINALIZE tier (a thinking model, separate from the AGENT that
        wrote it — no marking its own homework). Never raises — a degraded judge yields ungraded."""
        from autopsy.ai import reflexion

        findings = reflexion.eval_recorded_contracts(
            kb, workspace, self._settings, on_activity=on_activity
        )
        _log.info("characterisation eval: %d contract(s) graded", len(findings))
        return findings

    async def falsify_contracts(
        self,
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        """The FALSIFICATION pass (``reason.falsify``): independently test each recorded revival
        contract against the ARCHIVE oracle (the analyst's claimed serve-from-archive recovery vs what
        the Internet Archive actually holds). Deterministic — no LLM. The archive backend is the same
        wayback prognosis the analyst's ``check_archive`` tool uses; absent it, nothing is falsified."""
        from autopsy.ai import falsify

        prognose = self._prognose_archives if self._settings.sidecars.wayback_mcp_url else None
        findings = await falsify.falsify_recorded_contracts(
            kb, prognose=prognose, on_activity=on_activity
        )
        _log.info(
            "falsification: %d recovery claim(s) tested against the archive oracle", len(findings)
        )
        return findings

    async def scope_subtrees(
        self,
        candidates: list[ScopeCandidate],
        kb: IntakeReport,
        *,
        on_activity: Callable[[str], None] | None = None,
    ) -> list[ScopeVerdict]:
        """The SCOPING SPECIALIST: judge each candidate subtree (opaque dependency vs artwork) from
        the deterministic detector's structural evidence — generic, no hardcoded runtime list. One
        focused agent call on the INVESTIGATE-tier model. Never raises: a failure returns [] so the
        pipeline falls back to the deterministic auto flags."""
        if not candidates:
            return []
        from pydantic_ai import Agent  # noqa: TID251

        alias = alias_for(Capability.INVESTIGATE, self._settings.llm)
        _log.info("scope specialist start (%d candidate(s), model=%s)", len(candidates), alias)
        if on_activity is not None:
            on_activity(f"scoping: judging {len(candidates)} candidate subtree(s)")
        agent: Any = Agent(
            self._model(Capability.INVESTIGATE),
            output_type=list[_ScopeVerdictOut],
            system_prompt=_load_prompt("scope-subtrees"),
        )
        try:
            result = await agent.run(_render_scope_prompt(candidates, kb))
            verdicts = [v.to_domain() for v in result.output]
        except Exception as exc:  # a gateway/parse failure must never sink the pipeline
            _log.warning("scope specialist failed: %s — deterministic fallback", exc)
            return []
        _log.info("scope specialist end: %d verdict(s)", len(verdicts))
        return verdicts

    async def orient_bundle(self, portrait: BundlePortrait, kb: IntakeReport) -> BundleVerdict:
        """The ORIENTATION judge: one focused FINALIZE-tier shot over the deterministic portrait ->
        entry point(s) + work-vs-commodity partition (design note §5b). No tools. Never raises: a
        gateway/parse failure returns a low-confidence ``need_researcher`` verdict so the phase falls
        back to the deterministic entry-point + opaque-subtree path."""
        from pydantic_ai import Agent  # noqa: TID251

        alias = alias_for(Capability.FINALIZE, self._settings.llm)
        _log.info(
            "orient start (%d exe(s)/%d file(s), model=%s)",
            len(portrait.executables),
            portrait.total_files,
            alias,
        )
        agent: Any = Agent(
            self._model(Capability.FINALIZE),
            output_type=_OrientVerdictOut,
            system_prompt=_load_prompt("orient-bundle"),
        )
        try:
            result = await agent.run(portrait.render())
            verdict = result.output.to_domain()
        except Exception as exc:  # a gateway/parse failure must never sink the pipeline
            _log.warning("orient failed: %s — deterministic fallback", exc)
            return BundleVerdict(
                confidence="low", need_researcher=True, question=f"orient failed: {exc}"
            )
        _log.info(
            "orient end: %d entry-point(s), confidence=%s, ask=%s",
            len(verdict.entry_points),
            verdict.confidence,
            verdict.need_researcher,
        )
        return verdict

    async def hint_endpoints(self, urls: list[str]) -> dict[str, str]:
        """Cheap CLASSIFY-tier per-URL identity hints (``reason.url_hints``) — an advisory prior the
        analyst reads before judging each endpoint. Off the event loop (``judge`` is a blocking gateway
        call). Never raises: any failure yields ``{}`` and the endpoints stay unhinted."""
        if not urls:
            return {}
        from autopsy.ai import url_hints

        return await asyncio.to_thread(url_hints.classify_endpoint_urls, urls, self._settings)


# ---------------------------------------------------------------------------
# Structured LLM-output schemas (parsing lives HERE — charter rule #4). pydantic BaseModels are
# framework-free; only the Agent that produces them is pydantic_ai. Each maps to a domain object.
# ---------------------------------------------------------------------------

from pydantic import BaseModel, Field  # noqa: E402  (kept below the adapter for readability)


class _ScopeVerdictOut(BaseModel):
    """The scoping specialist's judgement on ONE candidate subtree (opaque dependency vs artwork)."""

    root: str  # echo back the candidate root EXACTLY as given
    opaque: bool = (
        True  # True → a bundled dependency to collapse to one node (provision, not analyse)
    )
    kind: str = (
        ""  # runtime | installer | sdk | vendored-libs | os-files | web-archive | artwork | assets
    )
    confidence: str = "medium"  # high | medium | low
    reason: str = ""  # one line

    def to_domain(self) -> ScopeVerdict:
        return ScopeVerdict(
            root=self.root,
            opaque=bool(self.opaque),
            kind=self.kind or ("dependency" if self.opaque else "artwork"),
            confidence=(self.confidence or "medium").strip().lower(),
            reason=self.reason,
        )


class _EntryOut(BaseModel):
    """One entry point the orient judge names."""

    path: str
    role: str = "primary"  # primary | installed-together | helper | installer-is-work
    reason: str = ""


class _OrientVerdictOut(BaseModel):
    """The orient judge's proposal over a bundle portrait (entry + work-vs-commodity partition)."""

    entry_points: list[_EntryOut] = Field(default_factory=list)
    work_members: list[str] = Field(default_factory=list)
    commodity_members: list[str] = Field(default_factory=list)
    commodity_summary: str = ""
    confidence: str = "low"  # high | medium | low
    need_researcher: bool = False
    question_for_researcher: str = ""
    reasoning: str = ""

    def to_domain(self) -> BundleVerdict:
        return BundleVerdict(
            entry_points=[
                EntryCandidate(path=e.path, role=(e.role or "primary").strip(), reason=e.reason)
                for e in self.entry_points
                if e.path
            ],
            work_members=[m for m in self.work_members if m],
            commodity_members=[m for m in self.commodity_members if m],
            commodity_summary=self.commodity_summary,
            confidence=(self.confidence or "low").strip().lower(),
            need_researcher=bool(self.need_researcher),
            question=self.question_for_researcher,
            reasoning=self.reasoning,
        )


def _render_scope_prompt(candidates: list[ScopeCandidate], kb: IntakeReport) -> str:
    """The scoping specialist's user prompt: the bundle + each candidate's structural evidence."""
    lines = [
        f"Artwork bundle: {kb.source.filename}",
        "",
        f"{len(candidates)} candidate subtree(s) to judge — is each an OPAQUE DEPENDENCY (a bundled "
        "runtime/installer/SDK/vendored libraries/OS files — provision it in the VM, do NOT analyse "
        "every file) or the ARTWORK's own code/assets/data (keep + analyse; a net-artwork's archived "
        "website counts as the work)?",
    ]
    for c in candidates:
        lines += [
            "",
            f"### {c.root}",
            f"- detector's structural guess: {c.kind_guess}",
            f"- size: {c.member_count} of {c.total_members} member(s) ({c.density:.0%} of the bundle)",
            "- sample paths (relative to the subtree root):",
            *(f"    {s}" for s in c.samples),
        ]
    lines += [
        "",
        "Return ONE verdict per subtree: root (EXACTLY as given above), opaque (true/false), kind, "
        "confidence (high/medium/low), and a one-line reason. Judge from the evidence — a runtime's "
        "layout (bin/, lib/, sample applets, an 'About <runtime>' file) vs the work's own files.",
    ]
    return "\n".join(lines)


class _ArchiveVerdict(BaseModel):
    """The wayback specialist's structured verdict on ONE dead endpoint — the ground-truth half of
    the revival contract (the analyst pairs it with its code-inferred expected response)."""

    archived: bool = False  # the Internet Archive has an era-matched capture of this URL/host
    timestamp: str = ""  # the chosen capture's timestamp (YYYYMMDDhhmmss)
    mimetype: str = ""  # the archived response's content-type (ground truth)
    snapshot_url: str = ""  # a fetchable web.archive.org replay of the chosen capture
    coverage: str = ""  # exact-URL | host-only | none — honesty about partial archiving
    expected_response: str = (
        ""  # what the server served, as a conservator would serve it (format+shape)
    )
    revival: str = ""  # concrete: serve this capture / a stub of this format
    notes: str = ""  # caveats (era mismatch, could-not-determine, constructed-url representative)


class _FindingOutput(BaseModel):
    """LLM-shaped finding -> a finished domain ``Finding`` (evidence-linked, layer-tagged)."""

    kind: str
    layer: str = "guest"
    summary: str
    detail: dict[str, object] = Field(default_factory=dict)
    evidence: str = ""
    confidence: str = "low"
    target_path: str | None = None

    def to_domain(self) -> Finding:
        from autopsy.domain.model import Confidence

        return Finding(
            kind=self.kind,
            layer=_coerce_layer(self.layer),
            summary=self.summary,
            detail=self.detail,
            evidence=self.evidence or "llm-inferred (no deterministic backing)",
            source_tool="reason (pydantic-ai)",
            confidence=_coerce_confidence(self.confidence, default=Confidence.LOW),
            target_path=self.target_path,
        )


# ---------------------------------------------------------------------------
# Coercion + side-car helpers
# ---------------------------------------------------------------------------


#: How long to wait for a side-car TCP connect before treating it as unreachable (a quick liveness
#: probe — the toolset is optional, so a down side-car must not stall agent construction).
_SIDECAR_PROBE_TIMEOUT_S = 0.75


async def _refuse_commodity_binary(
    ctx: Any, call_tool: Any, name: str, tool_args: dict[str, Any]
) -> Any:
    """Gate every MCP tool call that would push a binary into a decompiler side-car.

    The analyst agent holds the pyghidra-mcp toolset FLAT (``import_binary`` is one tool call away),
    so the deterministic adapter's refusal in ``readers.ghidra`` never saw those imports: on
    2026-08-05 the agent fed 38 managed ``System.*``/``Unity.*`` assemblies to the side-car and one
    of them wedged a Ghidra ``decompile`` child at 100% CPU for 29 days. This routes the AGENT's
    calls through the SAME ``refuse_reason`` gate, so both paths share one rule.

    A refusal is returned as the tool RESULT (a plain string the agent reads and reasons about), not
    raised — the agent must be able to move on to the right reader, not lose its run.
    """
    from autopsy.readers.ghidra import refuse_reason

    # Only ``import_binary`` takes a path — the per-program tools address an ALREADY-imported
    # binary by name, so there is nothing left to gate by then.
    target = tool_args.get("binary_path")
    if isinstance(target, str) and target:
        reason = refuse_reason(target)
        if reason:
            _log.info("MCP %s REFUSED %s — %s", name, Path(target).name, reason)
            return f"REFUSED: {Path(target).name} was not imported — {reason}."
    return await call_tool(name, tool_args)


def _toolset_endpoint(server: MCPServer) -> str:
    """The URL the THINK agent's toolset would actually connect to (for the reachability probe)."""
    raw = server.url or ""
    if raw.rstrip("/").endswith("/sse"):
        return raw
    return streamable_http_url(raw)


def _sidecar_reachable(url: str, *, timeout: float = _SIDECAR_PROBE_TIMEOUT_S) -> bool:
    """Whether ``url``'s host:port accepts a TCP connection (a cheap liveness probe).

    Construction of the PydanticAI MCP toolset is lazy (it does not connect), so an unreachable
    side-car only surfaces as an ``ExceptionGroup`` inside ``Agent.run``. This probe lets us DROP
    the toolset up-front and run the think phase without it (charter guard: a missing side-car
    degrades gracefully, never crashes the pipeline).
    """
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _coerce_layer(value: str) -> Layer:
    """Map a free-string layer to the domain ``Layer`` enum, defaulting to guest (safest scope)."""
    try:
        return Layer(value.strip().lower())
    except ValueError:
        return Layer.GUEST


def _coerce_confidence(value: str, *, default: Confidence) -> Confidence:
    """Map a free-string confidence to the domain ``Confidence`` enum (anything unknown -> default)."""
    try:
        return Confidence(value.strip().lower())
    except (ValueError, AttributeError):
        return default
