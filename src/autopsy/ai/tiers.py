"""Tier routing (charter): fast / think (+ vision / code) -> LiteLLM aliases.

This is the ONLY place that knows capability-names map to LiteLLM aliases. The domain asks a
``Reasoner`` for plan/classify/reflect; ``tiers`` decides which alias backs each (think for
plan/reflect, fast for classify, etc.). A model swap is one LiteLLM config line; a re-tiering is
one edit here — neither touches the domain.

Lives in ``reason/`` alongside the PydanticAI adapter (the only ``pydantic_ai`` consumer).
"""

from __future__ import annotations

from enum import StrEnum

from autopsy.config import LLMSettings


class Capability(StrEnum):
    """Capability names the engine reasons in — NEVER model ids (charter)."""

    CLASSIFY = "classify"  # quick-pass light per-member labeling -> fast
    REFLECT = "reflect"  # understand-doc narration/synthesis -> think
    NAVIGATE = "navigate"  # agentic run-graph navigation (many small tool calls) -> fast
    INVESTIGATE = (
        "investigate"  # the analyst session (tool loop over the evidence workspace) -> agent
    )
    FINALIZE = "finalize"  # end-goal synthesis of the verdict from gathered evidence (one shot, no tools) -> finalize
    VISION = "vision"  # rendered-output / on-screen text -> vision
    CODE = "code"  # decompiled-code reasoning -> code


class Tier(StrEnum):
    """The model tiers the engine routes across (DESIGN §5 / MODELS.md §1). NOT model ids — these
    name LiteLLM *aliases* the LiteLLM config backs with concrete (open-first) models."""

    FAST = "fast"  # analysis/fast  — high-volume classify/summarize (Qwen3-30B-A3B etc.)
    THINK = "think"  # analysis/think — plan / entry-point intent / reflect / synth (gpt-oss-120b | Opus 4.8)
    VISION = "vision"  # analysis/vision — rendered output / on-screen text
    CODE = "code"  # analysis/code  — decompiled code / binary-structure reasoning
    AGENT = "agent"  # analysis/agent — the analyst tool loop (agentic/tool-calling model: devstral)
    FINALIZE = "finalize"  # analysis/finalize — the end-goal verdict synthesis (a big thinking model, no tools)


#: The single source of capability -> tier routing (charter: tier choice lives HERE, never in
#: domain). Re-tiering is one edit in this table; a model swap is one LiteLLM config line. Neither
#: touches ``domain/``. (DESIGN §5: think for plan/reflect, fast for classify.)
_CAPABILITY_TIER: dict[Capability, Tier] = {
    Capability.CLASSIFY: Tier.FAST,
    Capability.REFLECT: Tier.THINK,
    # Graph navigation is a long chain of small, cheap graph-query tool calls — it wants a
    # tool-calling-NATIVE model, not a reasoning model (which is slower/flakier at multi-turn tools).
    # Routing it to FAST also decouples it from THINK, so a think-tier outage can't kill identify too.
    Capability.NAVIGATE: Tier.FAST,
    # The analyst session is a long tool loop that must OBEY the mandatory network review — the FAST
    # classify model ignored it and a reasoning model is flaky at tools, so it gets its OWN AGENT
    # tier backed by an agentic/tool-calling model (devstral). A tier flip is one edit here, not code.
    Capability.INVESTIGATE: Tier.AGENT,
    # The verdict SYNTHESIS is a different task from the tool loop: one focused shot over all gathered
    # evidence, no tools. A reasoning model excels here (and is FLAKY in the loop) — so it gets its own
    # tier, independently dial-able from AGENT. Splitting explore (AGENT) from finalize (FINALIZE) is
    # what lets each stage use the model it's good at (the layered-model design).
    Capability.FINALIZE: Tier.FINALIZE,
    Capability.VISION: Tier.VISION,
    Capability.CODE: Tier.CODE,
}


def tier_for(capability: Capability) -> Tier:
    """The model TIER a capability routes to (no aliases, no model ids — pure routing)."""
    return _CAPABILITY_TIER[capability]


def alias_for(capability: Capability, llm: LLMSettings) -> str:
    """Map a capability to its configured LiteLLM **alias** (no model ids here).

    Two-hop, deliberately: capability -> tier (``tier_for``, the routing decision) -> alias (the
    configured ``LLMSettings`` name). The adapter passes the alias straight to LiteLLM; the backing
    model lives entirely in the LiteLLM config.
    """
    return alias_for_tier(tier_for(capability), llm)


def alias_for_tier(tier: Tier, llm: LLMSettings) -> str:
    """Resolve a tier to its configured LiteLLM alias (the only tier->alias binding in the code)."""
    return {
        Tier.FAST: llm.alias_fast,
        Tier.THINK: llm.alias_think,
        Tier.VISION: llm.alias_vision,
        Tier.CODE: llm.alias_code,
        Tier.AGENT: llm.alias_agent,
        Tier.FINALIZE: llm.alias_finalize,
    }[tier]


def fallbacks_for_tier(tier: Tier, llm: LLMSettings) -> tuple[str, ...]:
    """The tier's configured fallback aliases, in order (``alias_<tier>_fallbacks``, comma-separated)."""
    raw = {
        Tier.FAST: llm.alias_fast_fallbacks,
        Tier.THINK: llm.alias_think_fallbacks,
        Tier.VISION: llm.alias_vision_fallbacks,
        Tier.CODE: llm.alias_code_fallbacks,
        Tier.AGENT: llm.alias_agent_fallbacks,
        Tier.FINALIZE: llm.alias_finalize_fallbacks,
    }[tier]
    return tuple(a.strip() for a in raw.split(",") if a.strip())


def fallbacks_for(capability: Capability, llm: LLMSettings) -> tuple[str, ...]:
    """The fallback aliases for a capability's tier (see :func:`fallbacks_for_tier`)."""
    return fallbacks_for_tier(tier_for(capability), llm)
