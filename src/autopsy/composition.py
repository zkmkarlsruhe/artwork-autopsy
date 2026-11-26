"""Composition root shared by the two entry points (local CLI + store-backed job runner).

Both ``cli._analyze`` and ``jobs.execute.execute_job`` wire the SAME pipeline collaborators
from ``Settings`` — reasoner, deep-reader, runtime dispatcher, limits — and make the SAME
``use_llm`` decision + the SAME post-run artist-note translation. This module is the one place
that wiring lives so the two roots can't drift apart.
"""

from __future__ import annotations

from dataclasses import dataclass

from autopsy.ai.pydanticai import PydanticAIReasoner, StubReasoner
from autopsy.config import Settings
from autopsy.domain.model import Finding, IntakeReport
from autopsy.domain.phases.dispatch import RuntimeDispatcher
from autopsy.domain.ports import DeepReader, Limits, Reasoner
from autopsy.readers.routing import build_routing_deep_reader_from_settings
from autopsy.runtime.dispatch import dispatch as _catalog_dispatch


def dispatch_runtimes(
    members: list[tuple[str, str]], kb: IntakeReport, *, declared: str | None
) -> list[Finding]:
    """The yaml-catalog dispatcher as the pipeline's ``RuntimeDispatcher`` callable.

    Keeps the yaml import OUT of ``domain/`` (the loader lives in ``autopsy.runtime``); the
    pipeline only sees a thin callable returning finished Findings.
    """
    return _catalog_dispatch(members, kb, declared=declared).findings


def reasoner_reason(settings: Settings, *, use_llm: bool) -> str:
    """WHY the reasoner choice, without ever logging the key value (present/absent/sentinel)."""
    key = settings.llm.api_key
    return "api key present" if use_llm else ("no api key" if not key else "key == sk-nokey")


def wants_llm(settings: Settings, *, disabled: bool = False) -> bool:
    """The single use-LLM predicate: a real key present and not the ``sk-nokey`` sentinel."""
    key = settings.llm.api_key
    return bool(not disabled and key and key != "sk-nokey")


@dataclass(frozen=True)
class PipelineComposition:
    """The collaborators + the LLM decision both roots feed into ``run_pipeline``."""

    reasoner: Reasoner
    deep_reader: DeepReader
    dispatcher: RuntimeDispatcher
    limits: Limits
    use_llm: bool


def compose_pipeline(settings: Settings, *, no_llm: bool = False) -> PipelineComposition:
    """Wire the pipeline collaborators from ``settings`` (``no_llm`` forces the stubs off)."""
    use_llm = wants_llm(settings, disabled=no_llm)
    return PipelineComposition(
        reasoner=PydanticAIReasoner(settings) if use_llm else StubReasoner(),
        deep_reader=build_routing_deep_reader_from_settings(settings),
        dispatcher=dispatch_runtimes,
        limits=Limits.from_budgets(
            budgets=settings.budgets,
            max_sessions=settings.investigate.max_sessions,
            ask_interval_s=settings.budgets.ask_interval_s,
            identity_research=settings.identity_research.enabled,
        ),
        use_llm=use_llm,
    )


def translate_artist_notes_if(kb: IntakeReport, settings: Settings, *, use_llm: bool) -> None:
    """ADD plain-English translations to non-English artist-hand notes (verbatim kept)."""
    if not use_llm:
        return
    from autopsy.ai.translate import translate_artist_notes

    translate_artist_notes(kb, settings)
