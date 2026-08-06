"""Deterministic RunGraph builder + graph->manifest synthesis (STRUCTURAL_LOOP.md, step 2 + 5).

PURE domain logic: reads the accumulated ``IntakeReport`` (its findings + workspace tree) and
constructs the :class:`~autopsy.domain.runtime_graph.RunGraph`, then PROJECTS that graph back into
the currently-empty manifest fields (``layers``, ``suggestions`` inputs, ``verdict``/``work_kind``).
NO framework import (charter: ``domain/`` stays framework-free); the filesystem is read read-only
for cross-reference scanning (a workspace path is passed in, never a queue/HTTP/boto3).

This is a package split of the former single ``graph.py`` module — pure code movement, same public
surface. The clusters:

  * :mod:`~autopsy.domain.graph.build` — ``build_run_graph`` + member/digest/budget/opaque helpers;
  * :mod:`~autopsy.domain.graph.edges` — the eight ``_add_*_edges`` passes, endpoint/dependency
    classification, member-cruft + scene/HTML/VRML predicates;
  * :mod:`~autopsy.domain.graph.metrics` — reachability, PageRank, ranking, deep-read targets;
  * :mod:`~autopsy.domain.graph.projection` — ``project`` + base-VM / host / verdict / work_kind /
    fidelity-risk synthesis;
  * :mod:`~autopsy.domain.graph._common` — the few helpers shared across those clusters.
"""

from __future__ import annotations

# Public surface (re-exported so ``from autopsy.domain.graph import X`` keeps working after the split).
from autopsy.domain.graph.build import build_run_graph as build_run_graph
from autopsy.domain.graph.edges import (
    _SOURCE_MEMBER_EXTS as _SOURCE_MEMBER_EXTS,
)
from autopsy.domain.graph.edges import (
    _add_reads_edges as _add_reads_edges,
)
from autopsy.domain.graph.edges import (
    _build_reads_basename_index as _build_reads_basename_index,
)
from autopsy.domain.graph.edges import (
    is_cruft_member as is_cruft_member,
)
from autopsy.domain.graph.metrics import (
    _pagerank as _pagerank,
)
from autopsy.domain.graph.metrics import (
    deep_read_targets as deep_read_targets,
)
from autopsy.domain.graph.metrics import (
    network_edges_resolved_or_flagged as network_edges_resolved_or_flagged,
)
from autopsy.domain.graph.metrics import (
    rank_nodes as rank_nodes,
)
from autopsy.domain.graph.metrics import (
    remark_reachability as remark_reachability,
)
from autopsy.domain.graph.projection import (
    _canon_runtime as _canon_runtime,
)
from autopsy.domain.graph.projection import (
    _era_base_vm as _era_base_vm,
)
from autopsy.domain.graph.projection import (
    _project_base_vm as _project_base_vm,
)
from autopsy.domain.graph.projection import (
    _work_kind_for as _work_kind_for,
)
from autopsy.domain.graph.projection import (
    canon_runtime as canon_runtime,
)
from autopsy.domain.graph.projection import (
    project as project,
)

__all__ = [
    "build_run_graph",
    "deep_read_targets",
    "network_edges_resolved_or_flagged",
    "project",
    "rank_nodes",
]
