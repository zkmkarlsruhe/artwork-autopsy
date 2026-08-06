"""The pipeline phases — one module per phase of ``run_pipeline`` (module-split-review §P3).

``domain/pipeline.py`` stays a thin orchestrator that sequences these phases; each phase is a
cohesive unit (its functions PLUS the constants that tune them, per the framework-free charter).
Cross-phase helpers live in :mod:`._shared` to keep the phase modules acyclic.

The historical import surface is preserved: every name callers/tests imported from
``autopsy.domain.pipeline`` is re-exported there.
"""

from __future__ import annotations
