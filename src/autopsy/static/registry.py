"""Collision-free static-tool plugin registry (charter "Plugin model").

A fan-out agent adds a deterministic analyzer by dropping ONE file in ``autopsy/static/tools/``
that decorates a callable with ``@register_tool(...)``. The package's ``__init__`` auto-imports
every module in that directory, so the new tool self-registers JUST BY EXISTING — zero edits to
any shared file.

    # autopsy/static/tools/my_tool.py
    from autopsy.domain.model import Finding, Layer
    from autopsy.domain.ports import Tool
    from autopsy.static.registry import register_tool

    @register_tool(name="my_tool", phases=(1,), handles_ext=(".bin",))
    def my_tool(target: str, context) -> list[Finding]:
        ...

Registration is EXPLICIT (import-time), not entry-points — we control every plugin (charter).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from autopsy.domain.model import Finding, IntakeReport
from autopsy.domain.ports import Tool

ToolFn = Callable[[str, IntakeReport], list[Finding]]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A registered tool plus the metadata the pipeline uses to schedule it.

    ``fn`` is a plain callable implementing the ``Tool`` port (charter rule #2). ``phases`` says
    which static rounds it runs in (DESIGN §4 "Phase" column: 1 = static characterization,
    3 = plan-driven round 2). ``handles_ext`` / ``handles_mime`` let the pipeline target it.

    ``handles_magic`` targets it by CONTENT instead: a tuple of byte prefixes, any of which makes the
    tool applicable to a file whose extension says nothing. Classic Mac files carry their type in a
    resource fork, not in the name, so an extension-only dispatch silently skips every one of them —
    a Max 2.x patch named ``borderpatrol3&4.NY`` reached no tool at all until this existed.
    An entry may be ``(offset, bytes)`` for a signature that does not sit at byte 0 (a QuickTime
    atom type follows its 4-byte size).

    ``handles_finder_type`` targets it by the classic-Mac Finder TYPE recorded in the member's
    AppleDouble ``._name`` sidecar — the only signal a movie with an empty data fork (a reference
    movie, its ``moov`` in the resource fork) and no suffix carries.
    """

    name: str
    fn: ToolFn
    phases: tuple[int, ...] = (1,)
    handles_ext: tuple[str, ...] = ()
    handles_mime: tuple[str, ...] = ()
    handles_magic: tuple[bytes | tuple[int, bytes], ...] = ()
    handles_finder_type: tuple[str, ...] = ()
    description: str = ""

    def __call__(self, target: str, context: IntakeReport) -> list[Finding]:
        return self.fn(target, context)


@dataclass
class _Registry:
    """Process-global registry of static tools, keyed by unique name."""

    _tools: dict[str, ToolSpec] = field(default_factory=dict)

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise ValueError(
                f"duplicate static tool name {spec.name!r} — names must be unique across "
                f"autopsy/static/tools/ (already registered)."
            )
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        return self._tools[name]

    def all(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def for_phase(self, phase: int) -> list[ToolSpec]:
        return [t for t in self._tools.values() if phase in t.phases]

    def __iter__(self) -> Iterator[ToolSpec]:
        return iter(self._tools.values())

    def __len__(self) -> int:
        return len(self._tools)


# The single process-global registry.
REGISTRY = _Registry()


def register_tool(
    *,
    name: str,
    phases: Iterable[int] = (1,),
    handles_ext: Iterable[str] = (),
    handles_mime: Iterable[str] = (),
    handles_magic: Iterable[bytes | tuple[int, bytes]] = (),
    handles_finder_type: Iterable[str] = (),
    description: str = "",
) -> Callable[[ToolFn], ToolFn]:
    """Decorator: register a plain callable as a static tool.

    The wrapped function is returned UNCHANGED (so it stays a normal, directly-testable callable);
    a ``ToolSpec`` wrapping it is added to ``REGISTRY``. The function must match the ``Tool`` port:
    ``(target: str, context: IntakeReport) -> list[Finding]``.
    """

    def _decorate(fn: ToolFn) -> ToolFn:
        # First non-blank docstring line, or "" — a whitespace-only docstring makes
        # "".splitlines() empty, so [0] would IndexError at import time (killing the
        # whole tools package via the auto-importing __init__).
        doc_lines = (fn.__doc__ or "").strip().splitlines()
        doc_summary = doc_lines[0] if doc_lines else ""
        spec = ToolSpec(
            name=name,
            fn=fn,
            phases=tuple(phases),
            handles_ext=tuple(handles_ext),
            handles_mime=tuple(handles_mime),
            handles_magic=tuple(handles_magic),
            handles_finder_type=tuple(handles_finder_type),
            description=description or doc_summary,
        )
        REGISTRY.register(spec)
        return fn

    return _decorate


if TYPE_CHECKING:
    # Confirm a ToolSpec *instance* structurally satisfies the Tool port (kept honest for the
    # type-checker). ``type[Tool]`` would demand a nominal subclass; the port is a structural
    # Protocol, so the honest assertion is that an instance is assignable to ``Tool``.
    def _assert_toolspec_is_tool(spec: ToolSpec) -> Tool:
        return spec
