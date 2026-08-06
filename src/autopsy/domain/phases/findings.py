"""Finding accretion — dedup + the priority-aware backstop (module-split-review §P3 ``findings.py``).

Findings ATTACH to nodes: a fact already present (same kind/layer/summary/target) is dropped rather
than re-appended (fixes the ~54 native-GL-exe duplicates). The 8000-finding backstop guards against a
vendored-decompile explosion; it is PRIORITY-AWARE so a bulk metadata firehose can't evict the
structural/identity facts the report + commodity classifier depend on.

Shared by every phase that folds findings (static / quickpass / dispatch / codesem / deepread /
causal) — a base module the phases import, so it holds no phase logic itself.
"""

from __future__ import annotations

import logging

from autopsy.domain.model import (
    DEFAULT_MAX_FINDINGS,
    Finding,
    IntakeReport,
    finding_key,
)
from autopsy.domain.ports import Limits

_log = logging.getLogger(__name__)

#: Content-dedup key — the single shared definition (``domain.model.finding_key``) so the pipeline
#: and the analyst session can't drift apart on what counts as a duplicate finding.
_finding_key = finding_key

#: Backstop cap on total findings folded into one KB (bundled-java-app: 21,674 from vendored-jar
#: decompilation). Beyond this, ``_add_findings`` drops new findings and LOGS the count — vendored
#: subtrees are scoped out earlier; this is the last-resort guard. Shared with the analyst's
#: ``_merge_findings`` (single source in ``domain.model``) so no fold path can bypass it.
#:
#: The EFFECTIVE cap is resolved through ``autopsy.domain.pipeline._DEFAULT_MAX_FINDINGS`` at fold
#: time (see ``_add_findings``): the orchestrator re-exports this value, and callers/tests override
#: the cap by patching that pipeline attribute — the historical monkeypatch surface is preserved
#: across the phases split. This module-level binding is the default that pipeline re-exports.
_DEFAULT_MAX_FINDINGS = DEFAULT_MAX_FINDINGS


def _finding_index(kb: IntakeReport) -> set[tuple[str, str, str, str]]:
    """The persistent content-dedup index over ``kb.findings`` — the O(n²) killer.

    ``_add_findings`` used to rebuild ``{finding_key(f) for f in kb.findings}`` on EVERY call, so a run
    that folds n findings in ~n batches cost O(n²) (a 21k-finding decompile bundle then spun for minutes
    — the H2 hotspot). This maintains the seen-set ACROSS calls: rebuilt only when ``kb.findings`` grew
    via a path that did not update it (length drift), else returned as-is. ``findings`` is the source of
    truth; this is a cache."""
    if kb._finding_key_index is None or kb._finding_index_len != len(kb.findings):
        kb._finding_key_index = {_finding_key(f) for f in kb.findings}
        kb._finding_index_len = len(kb.findings)
    return kb._finding_key_index


def _add_findings_priority(kb: IntakeReport, new: list[Finding]) -> int:
    """Fold FEW, high-value findings PAST the DEFAULT_MAX_FINDINGS backstop (dedup only, no cap).

    The 8000-finding backstop guards against a vendored-decompile EXPLOSION (the 21k bundled-java
    case). But static-1's per-member format findings alone can hit it on a large bundle (1235
    members), which then STARVES the code-semantics findings — the dispatcher, the RFI, the runtime
    ceiling, the very facts the report exists to surface. Those are curated and bounded (one pass
    over source members), so they fold past the cap; content dedup still applies."""
    seen = _finding_index(kb)  # persistent index (mutated in place) — no O(n) rebuild per call
    added = 0
    for f in new:
        k = _finding_key(f)
        if k not in seen:
            seen.add(k)
            kb.findings.append(f)
            added += 1
    kb._finding_index_len = len(kb.findings)
    return added


#: Structural / IDENTITY finding kinds — the work's skeleton: entry, dependencies, run-graph edges,
#: and (via the ``metadata`` carve-out below) the library self-declarations the commodity classifier
#: reads. They are O(members)-bounded (one pass over the file tree), NOT O(decompiled-symbols), so they
#: fold PAST the 8000 backstop rather than being EVICTED by a high-volume metadata tool. Without this,
#: alphabetical tool order (``pkgutil.iter_modules``) lets ``extract_meta`` (Tika, kind="metadata",
#: one finding per embedded member — thousands on a jar bundle) fill the cap BEFORE ``java_fingerprint``
#: folds, starving its Maven-coordinate findings and silently defeating the content-based commodity
#: classifier. See EXTENSION-POINTS-EVAL.md §1.
#: Deliberately NARROW: only kinds that are strictly O(members)/O(launchers) and small — NOT
#: ``dependency``/``file-reference`` (a jar's jdeps import list can itself explode; that is precisely
#: what the backstop must still catch). The commodity classifier's real input is the ``metadata``
#: carve-out below; these are the cheap identity facts worth keeping alongside it.
_IDENTITY_KINDS = frozenset(
    {
        "entry-point",
        "entry-verdict",
        "toolchain",
        "tree",
        "format",
        "signing",
        "packaging",
        "identification",
        "version-hint",
        "native-dependency",
    }
)
#: Secondary ceiling (as a multiple of the cap) on the identity fold-past, so the priority channel can't
#: itself reintroduce the explosion the cap guards against (identity is O(members); a generous backstop,
#: not a target). Kept as a MULTIPLIER (computed against the live cap) so lowering the cap in a test
#: lowers the ceiling with it. Canonical home is ``Limits.identity_ceil_mult`` (H7 — one budget object);
#: this module-level binding sources that default and stays because ``_add_findings`` is the SHARED fold
#: helper every phase (+ the reason-layer merge) calls WITHOUT a ``Limits`` — threading it through every
#: call site is the deep-call-chain case H7 leaves as a constant. Re-exported via ``pipeline`` (patch surface).
_IDENTITY_CEIL_MULT = Limits().identity_ceil_mult


def _is_identity_finding(f: Finding) -> bool:
    """A structural/identity finding that may fold past the finding cap (bounded, O(members)).

    The ``metadata`` carve-out separates ``java_fingerprint``'s identity metadata (a self-declared Maven
    coordinate / manifest — exactly what the commodity classifier consumes) from Tika's bulk ``metadata``
    firehose, which shares the kind but carries neither key."""
    if f.kind in _IDENTITY_KINDS:
        return True
    if f.kind == "metadata" and isinstance(f.detail, dict):
        return bool(f.detail.get("maven_coordinate") or f.detail.get("manifest"))
    return False


def _add_findings(kb: IntakeReport, new: list[Finding]) -> int:
    """Fold ``new`` findings into ``kb`` with content-dedup; return how many were actually added.

    This is the per-round duplication collapse (native-GL-exe emitted ~54 near-duplicates): a fact
    already present (same kind/layer/summary/target) is dropped instead of re-appended.

    The 8000-finding backstop is PRIORITY-AWARE: once reached, structural/identity findings
    (``_is_identity_finding``) still fold in — up to a secondary ceiling — so a bulk metadata firehose
    can't EVICT the entry/dependency/coordinate facts the report and the commodity classifier depend on.
    """
    # Resolve the effective cap through the orchestrator so a caller/test that overrides
    # ``pipeline._DEFAULT_MAX_FINDINGS`` still governs the fold (historical monkeypatch surface).
    # Late import — avoids the pipeline<->findings module-load cycle.
    from autopsy.domain import pipeline as _pipeline

    max_findings = _pipeline._DEFAULT_MAX_FINDINGS
    seen = _finding_index(kb)  # persistent index (mutated in place) — no O(n) rebuild per call
    added = 0
    dropped = 0
    for f in new:
        key = _finding_key(f)
        if key in seen:
            continue
        if 0 < max_findings <= len(kb.findings):
            # Backstop: a vendored-dependency decompile tree must not bloat the KB. But identity
            # findings (bounded, O(members)) fold PAST it — else a high-volume tool starves them.
            identity_ceiling = max_findings * _IDENTITY_CEIL_MULT
            if not (_is_identity_finding(f) and len(kb.findings) < identity_ceiling):
                dropped += 1
                continue
        seen.add(key)
        kb.findings.append(f)
        added += 1
    kb._finding_index_len = len(kb.findings)  # keep the drift detector in sync with this batch
    if dropped:
        # No silent truncation (coverage doctrine): flag the cap ONCE per KB so synthesis/readers
        # know facts were shed. The trace note is idempotent — re-runs don't re-append.
        note = f"findings: capped at {max_findings} (dropped {dropped}+ beyond the backstop)"
        if not any(t.startswith("findings: capped at") for t in kb.phase_trace):
            kb.phase_trace.append(note)
        _log.warning("finding cap: dropped %d finding(s) beyond %d", dropped, max_findings)
    return added
