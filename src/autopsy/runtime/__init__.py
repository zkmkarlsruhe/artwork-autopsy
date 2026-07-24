"""The RuntimeModule framework — data-driven runtime experts loaded from the catalog.

This package is the *engine* for the ``supply-the-engine`` move (DESIGN §3A): a generic dispatcher
over the DATA in ``src/autopsy/runtime/runtime-catalog.yaml`` (the runtime-module catalog + ``_fallback``). Each catalog
entry materialises as a :class:`~autopsy.runtime.models.RuntimeModule` — a self-contained expert that
knows how to RECOGNISE its runtime (``matches``), how to CRACK IT OPEN (``analysis_plan``), how to
REBUILD its environment (``env_recipe``), what to RUN it with (``re_runner``), what BREAKS its
identity (``fidelity_notes``) and which DEAD SERVERS it phoned home to (``known_endpoints``).

This package is deliberately OUTSIDE ``domain/`` so it may import ``pyyaml`` (the catalog loader)
without putting a framework dependency in the framework-free domain core (charter). It emits plain
``domain.model.Finding`` objects, so everything downstream (the run graph, the projection, the
runbook) consumes the dispatcher's output with no new plumbing.

See ``docs/design/runtime-modules-design.md`` (the protocol + dispatch + composition contract) and
``docs/design/runtime-detection-design.md`` (the layered detection ladder).
"""

from __future__ import annotations

from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.dispatch import Composition, dispatch
from autopsy.runtime.models import Match, RuntimeModule

__all__ = ["Composition", "Match", "RuntimeModule", "dispatch", "load_catalog"]
