"""Deterministic SCOPING of a bundle — separating the artwork from the commodity it ships beside.

Split into three leaf modules (this package re-exports the full public API, so
``from autopsy.domain.scoping import X`` keeps working unchanged):

  * :mod:`~autopsy.domain.scoping.opaque` — OPAQUE dependency SUBTREES (vendored runtimes, dense
    bundled trees) collapsed to one node before the graph is built, plus the per-file generated
    signal and the scoping-specialist candidate/evidence seam.
  * :mod:`~autopsy.domain.scoping.anchors` — per-MEMBER vendored/authored/commodity classification
    (the unified COMMODITY-vs-AUTHORED signal).
  * :mod:`~autopsy.domain.scoping.portrait` — the compact LLM-facing BUNDLE PORTRAIT projection.
"""

from __future__ import annotations

from autopsy.domain.scoping.anchors import (
    BUILD_TOOL_CREATED_BY,
    COMMODITY_HASHES,
    PREVALENCE_MIN_WORKS,
    VENDOR_MANIFEST_KEYS,
    CommoditySignal,
    commodity_signal,
    coordinate_matches_work,
    is_authored_anchor,
    is_library_artifact_name,
    is_vendor_manifest,
    is_vendored_artifact,
    sole_bundle_root,
)
from autopsy.domain.scoping.opaque import (
    SYSTEM_ADDITIONS,
    WORK_INSTALLER,
    WORK_PROVIDED_KINDS,
    OpaqueSubtree,
    ScopeCandidate,
    ScopeVerdict,
    build_candidates,
    detect_opaque_subtrees,
    is_generated_file,
    is_under_opaque,
    name_tokens,
    referenced_members,
    shared_programs,
    subtree_evidence,
    subtree_items,
    work_installer_programs,
    work_provided_kind,
)
from autopsy.domain.scoping.portrait import (
    BundlePortrait,
    BundleVerdict,
    EntryCandidate,
    ExeJist,
    build_bundle_portrait,
)

__all__ = [
    "BUILD_TOOL_CREATED_BY",
    "COMMODITY_HASHES",
    "PREVALENCE_MIN_WORKS",
    "SYSTEM_ADDITIONS",
    "VENDOR_MANIFEST_KEYS",
    "WORK_INSTALLER",
    "WORK_PROVIDED_KINDS",
    "BundlePortrait",
    "BundleVerdict",
    "CommoditySignal",
    "EntryCandidate",
    # bundle portrait
    "ExeJist",
    # opaque subtrees
    "OpaqueSubtree",
    "ScopeCandidate",
    "ScopeVerdict",
    "build_bundle_portrait",
    "build_candidates",
    "commodity_signal",
    "coordinate_matches_work",
    "detect_opaque_subtrees",
    "is_authored_anchor",
    "is_generated_file",
    "is_library_artifact_name",
    "is_under_opaque",
    # anchors / commodity
    "is_vendor_manifest",
    "is_vendored_artifact",
    "name_tokens",
    "referenced_members",
    "shared_programs",
    "sole_bundle_root",
    "subtree_evidence",
    "subtree_items",
    "work_installer_programs",
    "work_provided_kind",
]
