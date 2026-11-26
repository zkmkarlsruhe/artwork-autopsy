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
import dataclasses
import hashlib
import logging
import re
from collections.abc import Callable, Sequence
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autopsy.ai.throttle import (
    LEDGER,
    LIMITER,
    EmptyModelOutput,
    call_with_fallback,
    is_permanent_client_error,
    served_line,
)
from autopsy.ai.tiers import Capability, alias_for, fallbacks_for
from autopsy.config import Settings
from autopsy.domain.model import (
    AnswerStatus,
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    InvestigationReport,
    Layer,
    SynthesisAnswer,
    SynthesisDoc,
    Workspace,
    blank_text,
)
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.own_records import is_own_record
from autopsy.domain.phases.findings import dropped_kinds_text
from autopsy.domain.phases.synthesis import answer_faults, claim_evidence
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
    """Read a versioned prompt template from ``reason/prompts/`` (cached; prompts are immutable data).

    Every agent prompt ends with the shared ``_untrusted`` rule: artwork strings reach each agent
    (leads, digest, tool results) and must stay evidence, never steer it (prompt injection)."""
    text = (_PROMPTS / f"{name}.md").read_text(encoding="utf-8")
    return text if name.startswith("_") else text + "\n\n" + _load_prompt("_untrusted")


_SECTION = re.compile(r"<!-- if:(no-)?([\w-]+) -->\n(.*?)<!-- end -->\n?", re.S)


def prompt_sections(text: str, **flags: bool) -> str:
    """Resolve a prompt's conditional blocks: ``<!-- if:NAME -->…<!-- end -->`` is kept when the
    flag ``NAME`` (dashes as underscores) is true, ``<!-- if:no-NAME -->`` when it is false. An
    unknown flag counts as true. A disabled capability is then simply absent from the prompt."""

    def keep(m: re.Match[str]) -> str:
        on = flags.get(m.group(2).replace("-", "_"), True)
        return m.group(3) if on != bool(m.group(1)) else ""

    return _SECTION.sub(keep, text)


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
#: Output-validation retries for a synthesis pass: the schema retry plus one for the network guard.
_SYNTHESIS_OUTPUT_RETRIES = 2
#: Output-validation retries for one quick-pass classify call (pydantic-ai's default is 1).
_CLASSIFY_OUTPUT_RETRIES = 3
#: Hard wall-clock on ONE wayback-specialist spawn. The sub-agent is a multi-turn LLM loop over the
#: archive tools; unbounded it can run ~5 min per URL (observed) and, because it's a single tool call,
#: the analyst's cooperative-cancel can't interrupt it → job hard-fails past its grace window. Cap it
#: well under that grace so a stuck resolve returns a degraded verdict and the analyst moves on.
_WAYBACK_SPECIALIST_TIMEOUT_S = 180
#: Attempts for the ORIENT judge. See the comment at the retry loop: the failure being retried is
#: the provider failing to parse its own reasoning model's output, which varies per attempt.
_ORIENT_ATTEMPTS = 3


def _same_permanent_error(prev: Exception | None, exc: Exception) -> bool:
    """The retry loop's tier-switch trigger: the SAME permanent client error, verbatim, twice.

    A nondeterministic provider parse-400 (the ``<|constrain|>commentary`` case) varies per
    attempt — retrying the same alias is a fresh draw and stays. A verbatim repeat of a
    permanent error is the alias itself rejecting the request shape; more draws buy nothing."""
    return prev is not None and str(exc) == str(prev) and is_permanent_client_error(exc)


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


#: Share of an over-budget digest reserved for findings. The head (verdict/entry/layers/structure)
#: is the frame; the findings are the content. Measured on a real 427-member bundle: the full dump
#: is 2.37 M chars and ``"findings"`` starts at char 876,888, so a blind head-slice at 24 k reached
#: 1% of the KB and delivered ZERO of 1,948 findings — it stopped inside ``layers``, before even
#: ``run_graph`` (char 28,764). Whatever the cap, both parts must survive it.
_DIGEST_FINDINGS_SHARE = 0.6
#: Room reserved in the omission note for its by-kind breakdown.
_OMITTED_KINDS_CHARS = 240


#: Finding kinds an analyst reasons FROM — coverage limits, the entry point, the shipped docs, and
#: what was read out of the work's own code (decompiles, cast/score/data references). Listed first in
#: an over-budget digest. Measured on a 2,357-member classic-Mac disc: the deterministic tier was
#: folded in KB order, so all ~40 lines the 24 k digest had room for were static-1's per-member
#: format / content-type facts, and none of 466 decompiled movies reached the prompt.
_DIGEST_FIRST_KINDS = frozenset(
    {
        "path-truncated",
        "analysis-gap",
        "coverage-gap",
        "entry-point",
        "entry-verdict",
        "entry-candidates",
        "authored-documentation",
        "identity-clues",
        "identity-research",
        "report-contradiction",
        "identification",
        "director-cast",
        "decompile",
        "file-reference",
    }
)
#: Per-member identification bulk — one or more per file on a volume, re-derivable by a tool, and
#: the part of the KB whose sheer count crowds everything else out. Listed last.
_DIGEST_LAST_KINDS = frozenset(
    {"format", "content-type", "fork-carrier", "media", "creating-application", "tool-missing"}
)


def _digest_finding_order(kb: IntakeReport) -> list[Finding]:
    """Findings ordered by what a truncated prompt can least afford to lose.

    HUMAN first, then PUBLISHER (shipped documentation): the conservator owns what bytes cannot reveal (intent, peripherals, "no IP
    network"), it is the scarcest input, and it is what a byte-derived claim must be checked
    against. Then by kind: coverage / entry / documentation / code-read facts
    (``_DIGEST_FIRST_KINDS``) before the rest, per-member identification bulk
    (``_DIGEST_LAST_KINDS``) after it. Inside that, LLM_FALLBACK before DETERMINISTIC (a hypothesis
    that survived into the KB is worth re-examining), then round-robin over (kind, tool) groups —
    the first decompile, the first score reference, the first behaviour, then the second of each —
    so one tool's 3,000 near-identical lines cannot push out every fact another tool found.
    """
    rank = {
        Authority.HUMAN: 0,
        Authority.PUBLISHER: 1,  # the shipped Read Me states what the analyst would otherwise ask
        Authority.LLM_FALLBACK: 2,
        Authority.DETERMINISTIC: 3,
    }
    seen: dict[tuple[str, str], int] = {}
    keyed: list[tuple[tuple[int, int, int, int], Finding]] = []
    for f in kb.findings:
        a = rank.get(f.authority, 4)
        tier = 0 if f.kind in _DIGEST_FIRST_KINDS else 2 if f.kind in _DIGEST_LAST_KINDS else 1
        nth = seen[(f.kind, f.source_tool)] = seen.get((f.kind, f.source_tool), -1) + 1
        # HUMAN, then PUBLISHER, each as a whole block (a stack of shipped docs must not push the
        # conservator's network-note out); only the tool-derived rest is ordered by kind first.
        keyed.append(((min(a, 2), tier, a, nth), f))
    return [f for _, f in sorted(keyed, key=lambda kf: kf[0])]


def _bounded_digest(kb: IntakeReport, max_chars: int = _MAX_DIGEST_CHARS) -> str:
    """``_kb_digest`` held to ``max_chars`` WITHOUT losing a whole section.

    The old behaviour was ``digest[:max_chars]``, justified by a docstring claiming the digest
    "tails into the long finding list, so a tail cut keeps the signal". That held for a small KB.
    On a real bundle it cut at 1% and the model saw no findings at all (see
    ``_DIGEST_FINDINGS_SHARE``). So: keep the head as the frame, then spend the rest on findings in
    authority order, and say in the prompt how many were dropped — a model told "1,900 findings
    omitted" can ask for them through its tools; one handed a silent stump cannot.
    """
    digest = _kb_digest(kb)
    if len(digest) <= max_chars:
        return digest

    import json

    head_budget = int(max_chars * (1 - _DIGEST_FINDINGS_SHARE))
    head = _kb_digest_head(kb)
    if len(head) > head_budget:
        head = head[:head_budget] + "\n… (head truncated)"

    ordered = _digest_finding_order(kb)
    # Reserve the framing BEFORE spending the budget on findings — the omission note is part of
    # the payload, not a free footer, and appending it afterwards overran the cap by its own length.
    header = f"\n\nFINDINGS (0000 of {len(ordered)}, highest authority first):\n"
    note_t = (
        "\n… (0000 further finding(s) omitted for size: "
        + "x" * _OMITTED_KINDS_CHARS
        + " — the full set is in the manifest; use your tools if you need them)"
    )
    budget = max_chars - len(head) - len(header) - len(note_t)

    kept: list[str] = []
    spent = 0
    for f in ordered:
        line = json.dumps(
            f.model_dump(mode="json", exclude={"detail": True}), ensure_ascii=False, default=str
        )
        if spent + len(line) + 1 > budget:
            break
        kept.append(line)
        spent += len(line) + 1

    dropped = len(ordered) - len(kept)
    omitted: dict[str, int] = {}
    for f in ordered[len(kept) :]:
        omitted[f.kind] = omitted.get(f.kind, 0) + 1
    # Name what is missing by kind, so the model asks for THAT rather than for "a re-run".
    kinds = dropped_kinds_text(omitted)[:_OMITTED_KINDS_CHARS]
    note = (
        f"\n… ({dropped} further finding(s) omitted for size: {kinds} — the full set is in the "
        f"manifest; use your tools if you need them)"
        if dropped
        else ""
    )
    out = (
        f"{head}\n\nFINDINGS ({len(kept)} of {len(ordered)}, highest authority first):\n"
        + "\n".join(kept)
        + note
    )
    return out if len(out) <= max_chars else out[:max_chars]


def _kb_digest_head(kb: IntakeReport) -> str:
    """The digest without the three bulk sections — the frame a prompt always needs."""
    import json

    from autopsy.report.artifacts import utf8_safe

    return utf8_safe(
        json.dumps(
            kb.model_dump(
                mode="json",
                exclude={
                    "phase_trace": True,
                    "budgets": True,
                    "findings": True,
                    "behavior_map": True,
                    "run_graph": True,
                },
            ),
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )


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
        # No model: every question is OPEN. Returning empty answers would read as "nothing to
        # report", which is the one thing a stub must never imply.
        return SynthesisDoc(
            job_id=kb.job_id,
            answers=[
                SynthesisAnswer(
                    question=q,
                    status=AnswerStatus.OPEN,
                    # the reason, not a question: nothing here is for the researcher to answer
                    answer="no reasoning model was wired for this run",
                )
                for q in questions
            ],
        )

    def synthesis_panel(self) -> list[str]:
        return ["stub"]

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

    async def orient_bundle(
        self, portrait: BundlePortrait, kb: IntakeReport, guidance: str = ""
    ) -> BundleVerdict:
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
            import httpx2  # the openai SDK's own transport fork — not the banned seam lib
            from openai import AsyncOpenAI

            # Feed the gateway's live x-ratelimit-* counters into the brake on EVERY response,
            # so the allowance steps down before the 429 (see throttle.note_headers).
            async def _note_headers(resp: httpx2.Response) -> None:
                LIMITER.note_headers(resp.headers)

            self._openai_client = AsyncOpenAI(
                base_url=self._settings.llm.base_url,
                api_key=self._settings.llm.api_key,
                max_retries=self._settings.llm.max_retries,
                timeout=self._settings.llm.request_timeout_s,
                http_client=httpx2.AsyncClient(event_hooks={"response": [_note_headers]}),
            )
        return LiteLLMProvider(openai_client=self._openai_client)

    def _model(self, capability: Capability, alias: str | None = None) -> Any:
        """Build an ``OpenAIChatModel`` addressed by the capability's configured **alias** only.

        The alias (``analysis/think`` / ``analysis/fast`` / …) is resolved in ``reason.tiers`` from
        ``Settings.llm`` — NEVER a hardcoded model id. The LiteLLM config backs the alias with a
        concrete model; a model swap is one config line (charter best-isolated seam).

        ``alias`` overrides the mapping for ONE call. Used by the synthesis panel, where the point
        is deliberately to ask several different models the same question; it is still a configured
        alias from ``Settings.llm``, never a model id from the domain.
        """
        from pydantic_ai.models.openai import OpenAIChatModel  # noqa: TID251

        tier_alias = alias_for(capability, self._settings.llm)
        resolved = alias or tier_alias
        # The tier's own alias keeps the tier's fallbacks. An explicit synthesis-panel member gets
        # the finalize chain minus itself and the other panel members: measured on blind runs, an
        # empty panel model otherwise lost its pass and the report read "Not known yet". The swap
        # is named in the ledger. Any other per-call alias is the caller's choice: no chain.
        if resolved == tier_alias:
            fallbacks: Sequence[str] = fallbacks_for(capability, self._settings.llm)
        elif capability is Capability.FINALIZE:
            panel = self.synthesis_panel()
            fallbacks = [a for a in self.synthesis_fallbacks() if a != resolved and a not in panel]
        else:
            fallbacks = ()
        return _throttled_model_cls(OpenAIChatModel)(
            resolved, provider=self._provider(), fallbacks=fallbacks
        )

    def synthesis_panel(self) -> list[str]:
        """The aliases to run synthesis passes against, in order."""
        raw = (self._settings.llm.alias_synthesis_panel or "").strip()
        panel = [a.strip() for a in raw.split(",") if a.strip()]
        return panel or [alias_for(Capability.FINALIZE, self._settings.llm)]

    def synthesis_fallbacks(self) -> list[str]:
        """The finalize tier's fallback aliases — what an empty synthesis pass falls back to."""
        return list(fallbacks_for(Capability.FINALIZE, self._settings.llm))

    # -- MCP servers as native toolsets (charter rule #3) -------------------

    #: MCP servers NOT attached flat to the main analyst — owned by a spawned SPECIALIST sub-agent
    #: instead (the analyst reaches them via a spawn-tool, not inline). Keeps a large search-loop MCP
    #: (wayback: snapshots→available→fetch→judge) out of the analyst's flat toolset.
    _SPECIALIST_ONLY = frozenset({"wayback-mcp"})

    def _mcp_toolsets(self, workspace: Workspace) -> list[Any]:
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
                toolsets.append(self._build_mcp_toolset(server, _binary_import_gate(workspace)))
            except Exception as exc:  # never let a toolset-build error sink the whole think phase
                _log.warning("MCP toolset for %s failed to build (%s) — skipping", server.name, exc)
        return toolsets

    @staticmethod
    def _build_mcp_toolset(server: MCPServer, gate: Any = None) -> object:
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
                raw, process_tool_call=gate or _refuse_commodity_binary
            )  # /sse suffix -> SSE transport (deprecated upstream)
        url = streamable_http_url(raw)
        # Rewrite the Host header to localhost:<port> (via an httpx event hook in local_host_client)
        # so a side-car whose MCP SDK froze a localhost-only DNS-rebinding allowlist (pyghidra-mcp)
        # accepts the request instead of 421-ing mid-session; TCP still routes via the URL's real
        # host. None (no port / no httpx) → the default transport client.
        client = local_host_client(url)
        if client is not None:
            # client is an httpx.AsyncClient (httpx is import-banned in this module, so it
            # arrives typed as object and mypy cannot see the match)
            return MCPToolset(
                url,
                http_client=client,  # type: ignore[arg-type]
                process_tool_call=gate or _refuse_commodity_binary,
            )
        return MCPToolset(url, process_tool_call=gate or _refuse_commodity_binary)

    # -- agents (built once, memoized) --------------------------------------

    def _make_fast_agent(self) -> Agent:
        """The FAST agent: classify one member (light, high-volume; no tools, no MCP — cheap)."""
        from pydantic_ai import Agent  # noqa: TID251

        agent: Agent = Agent(
            self._model(Capability.CLASSIFY),  # fast tier
            deps_type=IntakeReport,
            # a fast model's malformed list was one retry away from leaving a file unclassified
            retries={"output": _CLASSIFY_OUTPUT_RETRIES},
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
        from pydantic_ai.exceptions import UnexpectedModelBehavior  # noqa: TID251

        try:
            result = await self._fast().run(prompt, deps=kb, output_type=list[_FindingOutput])
        except UnexpectedModelBehavior as exc:
            # The model's output kept failing validation (measured: a fast model, 1 of 15 members
            # of one run, not reproducible in 27 re-runs). Another model family is asked once
            # before the member is given up; the error names both, so the trace says who failed.
            fallback = next(iter(fallbacks_for(Capability.CLASSIFY, self._settings.llm)), None)
            if fallback is None:
                _log.warning("classify on %s failed (model=%s): %s", Path(target).name, alias, exc)
                raise RuntimeError(f"{alias}: {exc}") from exc
            _log.warning(
                "classify on %s: %s output invalid (%s) — retrying on %s",
                Path(target).name,
                alias,
                exc,
                fallback,
            )
            try:
                result = await self._fast().run(
                    prompt,
                    deps=kb,
                    output_type=list[_FindingOutput],
                    model=self._model(Capability.CLASSIFY, fallback),
                )
            except Exception as exc2:
                raise RuntimeError(f"{alias}: {exc}; {fallback}: {exc2}") from exc2
            alias = fallback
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
        before = LEDGER.snapshot()
        report = await _investigate.run_investigation(
            kb,
            workspace,
            self._settings,
            model=self._model(Capability.INVESTIGATE),
            model_name=alias,
            finalize_model=self._model(Capability.FINALIZE),
            finalize_model_name=finalize_alias,
            deep_reader=deep_reader,
            extra_toolsets=self._mcp_toolsets(workspace),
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
        # Which alias(es) — and backing model(s) — ACTUALLY answered this session: with fallbacks
        # configured it can differ from ``alias``, and an evaluation needs the real answerer.
        used = LEDGER.snapshot() - before
        if used:
            report.grounding = {**(report.grounding or {}), "models": dict(used)}
            report.note = f"{report.note} models={served_line(used)}"
        _log.info("investigate session end (configured=%s, answered=%s)", alias, dict(used))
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

        # off the event loop: the grading blocks for minutes (to_thread carries the cancel probe)
        findings = await asyncio.to_thread(
            reflexion.eval_recorded_contracts,
            kb,
            workspace,
            self._settings,
            on_activity=on_activity,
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
        """Answer the four questions over the assembled report, on the DEEP tier.

        One call, no tools: the retrieval already happened, and what is left is the judgement no
        earlier phase was in a position to make — reading every part of the report at once and
        saying where it disagrees with itself. That is the whole-context, think-hard job, which is
        why it runs on the finalize tier rather than the per-member fast one.

        Never raises: a gateway or parse failure returns all-OPEN rather than a confident blank,
        because "the model did not answer" and "there is nothing to report" must not look alike.
        """
        from pydantic_ai import Agent, ModelRetry  # noqa: TID251

        alias = alias or alias_for(Capability.FINALIZE, self._settings.llm)
        _log.info("synthesis start (model=%s, %d chars of facts)", alias, len(fact_table))
        if on_activity is not None:
            on_activity("synthesis: checking the report against itself")

        asked = "\n".join(f"{i + 1}. {q}" for i, q in enumerate(questions))
        # Surrogate-scrub: node labels carry surrogateescape'd Shift-JIS / classic-Mac filenames,
        # and an unencodable prompt is a 400 on the last phase of the run.
        facts = (fact_table or "").encode("utf-8", "replace").decode("utf-8")
        prompt = f"QUESTIONS\n{asked}\n\nFACT TABLE\n{facts}"
        if prior is not None and prior.answers:
            revised = "\n".join(
                f"- {a.question} [{a.status.value}] {a.answer[:300]}" for a in prior.answers
            )
            prompt += (
                "\n\nYOUR PREVIOUS ANSWERS (the researcher has since replied — revise rather "
                f"than restart; their replies are in the conservator record above)\n{revised}"
            )

        agent: Any = Agent(
            self._model(Capability.FINALIZE, alias),
            output_type=_SynthesisDocOut,
            system_prompt=prompt_sections(
                _load_prompt("synthesize"), identity_research=kb.identity_research.enabled
            ),
            # one more try for the network guard below, on top of the schema retry
            retries={"output": _SYNTHESIS_OUTPUT_RETRIES},
        )
        use = classify_network_use(kb)
        evidence = claim_evidence(kb, facts)
        rejected: list[_SynthesisDocOut] = []  # schema-valid, sent back only by ``answer_faults``
        last_faults: list[str] = []

        @agent.output_validator
        def _bound(out: _SynthesisDocOut) -> _SynthesisDocOut:
            # The internet answer is bound to the classification read from the work's code, bundled
            # files are never fetched, and question 2 opens with the start. The pipeline repairs
            # what still fails after the retries (``bind_network_answer``/``bind_local_files``), the
            # renderer falls back to the entry + runtime sentence for a methods-only lead.
            faults = answer_faults(out, kb, use, evidence)  # type: ignore[arg-type]
            last_faults[:] = faults
            if faults:
                rejected.append(out)
                raise ModelRetry(" ".join(faults))
            return out

        try:
            result = await agent.run(prompt)
            doc = SynthesisDoc.model_validate(result.output.model_dump(exclude_unset=True))
        except Exception as exc:  # never sink the run on the last phase
            if rejected:
                # retries spent on the answer guards alone: keep the last valid document; the
                # pipeline repairs it (``bind_network_answer`` / ``bind_local_files``) — an expected
                # path, so it is logged with WHICH guard held out, at info
                _log.info(
                    "synthesis (%s): answer guards still fail after retries, the pipeline repairs "
                    "the last answer: %s",
                    alias,
                    " | ".join(f[:160] for f in last_faults) or exc,
                )
                doc = SynthesisDoc.model_validate(rejected[-1].model_dump(exclude_unset=True))
                doc.job_id = kb.job_id
                return doc
            _log.warning("synthesis failed: %s — reporting all questions OPEN", exc)
            return SynthesisDoc(
                job_id=kb.job_id,
                answers=[
                    # OPEN and blank: nothing for the researcher to answer (a failed call is not
                    # a question), and a blank pass never displaces one that spoke (pipeline)
                    SynthesisAnswer(question=q, status=AnswerStatus.OPEN)
                    for q in questions
                ],
            )
        doc.job_id = kb.job_id
        _log.info(
            "synthesis end: %d answer(s), %d contradiction(s), answered by %s→%s",
            len(doc.answers),
            len(doc.contradictions),
            alias,
            getattr(getattr(result, "response", None), "model_name", None),
        )
        return doc

    async def orient_bundle(
        self, portrait: BundlePortrait, kb: IntakeReport, guidance: str = ""
    ) -> BundleVerdict:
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
        prompt = portrait.render()
        if guidance:
            # Second pass: the researcher answered the judge's own question. Their words go in as
            # EVIDENCE to re-read the portrait against, not as an instruction to obey — a curator
            # saying "that installer is the work" is a fact about the delivery, and the judge still
            # has to make the partition follow from it.
            prompt += (
                "\n\nRESEARCHER'S ANSWER to your question (authoritative evidence — reconcile your "
                f"reading with it, and say so if it changes the partition):\n{guidance[:2000]}"
            )
        # Retried, unlike the judge's request-rejection path (ai.throttle.is_permanent_client_error),
        # and for a reason worth stating: what fails here is usually not our request but the
        # PROVIDER parsing a reasoning model's own output — measured on the live gateway as a 400
        # reading `unexpected tokens remaining in message header: Some("<|constrain|>commentary")`,
        # on 2 of 3 attempts with the same portrait, the third succeeding. That is not deterministic
        # the way a malformed request is: the output varies per attempt, so another attempt is a
        # different draw. Orient is one shot per job, so three of them is a bounded cost against
        # losing the entry-point judgment entirely and falling back to the collapse this phase
        # exists to prevent.
        last: Exception | None = None
        for attempt in range(_ORIENT_ATTEMPTS):
            try:
                result = await agent.run(prompt)
                verdict = result.output.to_domain()
                break
            except Exception as exc:  # a gateway/parse failure must never sink the pipeline
                # Same-draw guard on the retry rationale above: when the SAME permanent client
                # error repeats verbatim, another attempt on the same alias is NOT a different
                # draw — switch the remaining attempt(s) to the think tier instead of burning
                # them (measured: ovh-reason failing 3/3 identically while ovh-max answered).
                if _same_permanent_error(last, exc):
                    _log.warning(
                        "orient: identical permanent error twice — switching to the think tier"
                    )
                    agent = Agent(
                        self._model(Capability.REFLECT),
                        output_type=_OrientVerdictOut,
                        system_prompt=_load_prompt("orient-bundle"),
                    )
                last = exc
                _log.warning("orient attempt %d/%d failed: %s", attempt + 1, _ORIENT_ATTEMPTS, exc)
        else:
            _log.warning(
                "orient failed after %d attempts — deterministic fallback", _ORIENT_ATTEMPTS
            )
            return BundleVerdict(
                confidence="low", need_researcher=True, question=f"orient failed: {last}"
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

from pydantic import (  # noqa: E402  (kept below the adapter for readability)
    BaseModel,
    Field,
    field_validator,
)


class _SynthesisAnswerOut(SynthesisAnswer):
    """The synthesis answer as the MODEL must fill it: ``status`` required. The domain default
    (OPEN) is for code; from a model a missing status is a schema violation — pydantic-ai sends
    the validation error back and the model retries — not a silent "open" (measured: one panel
    model omitted it on every answer, every run)."""

    status: AnswerStatus


class _SynthesisDocOut(SynthesisDoc):
    answers: list[_SynthesisAnswerOut] = Field(default_factory=list)  # type: ignore[assignment]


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
            *(f"- deterministic fact (vetoes collapse): {f}" for f in c.facts),
        ]
    lines += [
        "",
        "Return ONE verdict per subtree: root (EXACTLY as given above), opaque (true/false), kind, "
        "confidence (high/medium/low), and a one-line reason. Judge from the evidence — a runtime's "
        "layout (bin/, lib/, sample applets, an 'About <runtime>' file) vs the work's own files. A "
        "subtree with a deterministic fact is the work by rule (referenced by the entry or by the "
        "work's documents, or holding its authored content) — it is kept whatever you return.",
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

    @field_validator("detail", mode="before")
    @classmethod
    def _detail_as_dict(cls, v: object) -> object:
        # a small model writes the payload as a bare string or list; keep it, do not fail the file
        return v if isinstance(v, dict) else {} if v in (None, "") else {"value": v}

    @field_validator("layer", "evidence", "confidence", mode="before")
    @classmethod
    def _scalar_as_text(cls, v: object) -> object:
        return "" if v is None else v if isinstance(v, str) else str(v)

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


def _binary_import_gate(workspace: Workspace) -> Any:
    """Build the MCP tool-call gate for THIS session, jailed to its evidence roots.

    ``WorkspaceRoot`` is documented as "a jail boundary" and the investigator's own read tools
    honour it — but ``import_binary`` on the pyghidra toolset takes a path the MODEL writes and
    went straight to the side-car, gated only by the commodity check. The model's input includes
    the artwork's own strings and file names, so a crafted work can propose the path: point it at
    another job's tree and the decompiled result comes back inside this run's report. Same jail,
    now on both paths.
    """
    roots = [Path(r.path).resolve() for r in workspace.roots]

    async def _gate(ctx: Any, call_tool: Any, name: str, tool_args: dict[str, Any]) -> Any:
        target = tool_args.get("binary_path")
        if isinstance(target, str) and target and roots:
            try:
                resolved = Path(target).resolve()
            except OSError:
                resolved = Path(target)
            if not any(resolved.is_relative_to(r) for r in roots) or is_own_record(resolved):
                _log.warning("MCP %s REFUSED %s — outside the evidence workspace", name, target)
                return (
                    f"REFUSED: {Path(target).name} is outside this job's evidence workspace. "
                    f"Only paths under {', '.join(r.label for r in workspace.roots)} can be "
                    f"imported."
                )
        return await _refuse_commodity_binary(ctx, call_tool, name, tool_args)

    return _gate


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


#: Built on first use, because ``OpenAIChatModel`` is imported lazily (pydantic_ai stays inside
#: this seam and out of module import time). Cached so every tier shares one class.
_THROTTLED_CLS: Any = None


def _throttled_model_cls(base: Any) -> Any:
    """A subclass of ``base`` that takes a slot from the process-wide brake for each call.

    Retries alone made a saturated gateway key worse: several calls in flight, each backing off on
    its own, all aimed at the same throttle. The brake halves the allowance on the first 429 and
    walks it back up when calls land again, so the pressure comes off in one step instead of every
    caller discovering the limit separately. See ``autopsy.ai.throttle``.

    Only ``request`` is wrapped: this codebase drives models through ``agent.iter``, which asks for
    complete turns — nothing here streams (checked: no ``run_stream``/``request_stream`` caller).
    """
    global _THROTTLED_CLS
    if _THROTTLED_CLS is None:

        class _ThrottledChatModel(base):  # type: ignore[misc,valid-type]
            # ``fallbacks``: aliases tried in order when this one keeps failing TRANSIENTLY
            # (``throttle.call_with_fallback``); a sibling model on the same provider serves them.
            def __init__(
                self, model_name: str, *, provider: Any, fallbacks: Sequence[str] = (), **kw: Any
            ) -> None:
                super().__init__(model_name, provider=provider, **kw)
                self._autopsy_provider = provider
                self._autopsy_fallbacks = tuple(fallbacks)

            async def _one(self, target: Any, *args: Any, **kwargs: Any) -> Any:
                async with LIMITER.slot():
                    try:
                        out = await base.request(target, *args, **kwargs)
                    except BaseException as exc:
                        LIMITER.note(exc)
                        raise
                if _no_answer(out):
                    _log.warning(
                        "llm: %s returned no content (no text, no tool call)", target.model_name
                    )
                    raise EmptyModelOutput(target.model_name, out)
                return out

            async def request(self, *args: Any, **kwargs: Any) -> Any:
                if args and isinstance(args[0], list):
                    args = (legal_tool_names(args[0]), *args[1:])
                elif isinstance(kwargs.get("messages"), list):
                    kwargs["messages"] = legal_tool_names(kwargs["messages"])

                def call(alias: str) -> Any:
                    target = (
                        self
                        if alias == self.model_name
                        else type(self)(alias, provider=self._autopsy_provider)
                    )
                    return self._one(target, *args, **kwargs)

                try:
                    return await call_with_fallback(self.model_name, self._autopsy_fallbacks, call)
                except EmptyModelOutput as exc:
                    # Every alias came back empty: hand pydantic-ai the last reply, so its own
                    # output-retry prompt (and then its error) decides — never worse than before.
                    return exc.response

        _THROTTLED_CLS = _ThrottledChatModel
    return _THROTTLED_CLS


#: The tool-call grammar the strictest backend enforces (Mistral): a function name of a-z, A-Z,
#: 0-9, ``_``, ``-`` (at most 64) and a call id of exactly 9 alphanumerics. OpenAI-compatible
#: gateways pass the history through as written; any other backend accepts these too.
_TOOL_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_TOOL_CALL_ID = re.compile(r"[A-Za-z0-9]{9}")


def _legal_tool_name(name: str) -> str:
    if _TOOL_NAME.fullmatch(name):
        return name
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)[:64] or "unnamed_tool"


def _legal_tool_call_id(call_id: str) -> str:
    # deterministic: a call and the part answering it map to the same id within one request
    if _TOOL_CALL_ID.fullmatch(call_id):
        return call_id
    return hashlib.sha1(call_id.encode("utf-8", "replace")).hexdigest()[:9]


def _legal_part(part: Any) -> Any:
    if not dataclasses.is_dataclass(part) or isinstance(part, type):
        return part
    changes: dict[str, str] = {}
    name = getattr(part, "tool_name", None)
    if isinstance(name, str) and not _TOOL_NAME.fullmatch(name):
        changes["tool_name"] = _legal_tool_name(name)
    call_id = getattr(part, "tool_call_id", None)
    if isinstance(call_id, str) and not _TOOL_CALL_ID.fullmatch(call_id):
        changes["tool_call_id"] = _legal_tool_call_id(call_id)
    return dataclasses.replace(part, **changes) if changes else part


def legal_tool_names(messages: list[Any]) -> list[Any]:
    """The message history with every tool name and call id a backend can accept.

    A model that emits a tool call with an EMPTY name (seen from a GWDG model) puts that call into
    the history, and pydantic-ai answers it with a retry part under the same name (and an id of its
    own making, ``pyd_ai_…``, when the model sent none). Replayed to a Mistral backend — the next
    turn, an output retry, a fallback alias — the whole request is rejected: "Function name was ''
    but must be a-z, A-Z, 0-9, or contain underscores and dashes" / "Tool call id was … but must be
    a-z, A-Z, 0-9, with a length of 9" (measured on the gateway, 2026-10-07). A call and the part
    answering it are rewritten identically, so their pairing holds and the model still reads that
    its call named no tool. The run's own message record is never modified (copies)."""
    out: list[Any] = []
    for msg in messages:
        parts = getattr(msg, "parts", None)
        if not isinstance(parts, list | tuple):
            out.append(msg)
            continue
        fixed = [_legal_part(p) for p in parts]
        changed = any(a is not b for a, b in zip(fixed, parts, strict=True))
        out.append(
            dataclasses.replace(msg, parts=fixed)
            if changed and dataclasses.is_dataclass(msg) and not isinstance(msg, type)
            else msg
        )
    return out


def _no_answer(response: Any) -> bool:
    """Whether a ``ModelResponse`` carries nothing to act on: only text/thinking parts, and the
    text blank or a spelled-out null. Thinking-only replies count as empty on purpose (see
    ``throttle.EmptyModelOutput``); any tool call or other part is an answer."""
    from pydantic_ai.messages import TextPart, ThinkingPart  # noqa: TID251

    parts = getattr(response, "parts", None)
    if parts is None:  # not a ModelResponse — nothing to judge
        return False
    if not all(isinstance(p, TextPart | ThinkingPart) for p in parts):
        return False
    return blank_text("".join(p.content for p in parts if isinstance(p, TextPart)))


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
