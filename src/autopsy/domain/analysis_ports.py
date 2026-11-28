"""Deterministic analysis ports shared by intake, enrichment and standalone graph builds."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from autopsy.domain.model import Finding, IntakeReport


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


class RegisteredTool(Tool, Protocol):
    @property
    def handles_ext(self) -> tuple[str, ...]: ...


class ToolRegistry(Protocol):
    def for_phase(self, phase: int) -> Sequence[RegisteredTool]: ...


@dataclass(frozen=True)
class FormatSniffers:
    finder_type: Callable[[str], str | None]
    finder_info: Callable[[bytes], bytes]
    hunk_kind: Callable[[Path], str]
    hyperstudio_stack: Callable[[str], bool]
    director_container: Callable[[str], bool]


class AnalysisTools(ToolRegistry, Protocol):
    @property
    def formats(self) -> FormatSniffers: ...

    def unpack(self, target: str, kb: IntakeReport) -> list[Finding]: ...
    def identity_clues(self, kb: IntakeReport, root: Path) -> Finding | None: ...
