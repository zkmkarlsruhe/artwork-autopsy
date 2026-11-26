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
import posixpath

from autopsy.domain.model import (
    DEFAULT_MAX_FINDINGS,
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    Layer,
    finding_key,
)
from autopsy.domain.own_records import from_own_record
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


#: The unpack frame marker. A nested archive keeps its inner ``x.iso.unpacked/`` IN the member id, so
#: only the OUTERMOST marker separates the workspace prefix from the id (``strip_to_relative`` cuts at
#: the last one, which drops the nested prefix and misses the node — measured: 0.1% vs 63.7% on a
#: nested-ISO bundle).
_UNPACKED_MARKER = ".unpacked/"


def target_sha256(kb: IntakeReport, target_path: str | None) -> str | None:
    """sha256 of the bytes a file-scoped finding is about: the run-graph node digest of its member.

    ``target_path`` arrives as a member id or as an absolute workspace path
    (``…/<bundle>.unpacked/<member id>``). Exact node match only — a basename fallback could hand a
    finding another file's digest. ``None`` when nothing maps: a decompiled ``from::rel`` target (not
    the member's bytes), the source archive itself, an analysis-tree path, a member left out of the
    graph by the node budget, or a graph not built yet (``stamp_target_sha256`` backfills that)."""
    if not target_path or "::" in target_path:
        return None
    norm = target_path.replace("\\", "/").removeprefix("unpacked:")
    marker = norm.find(_UNPACKED_MARKER)
    # the id as given first (a nested member id starts with its own ``x.iso.unpacked/``), then the
    # tail after the outermost marker; deeper tails could name a different file and are not tried
    for cand in (norm, norm[marker + len(_UNPACKED_MARKER) :] if marker != -1 else ""):
        node = kb.run_graph.get(posixpath.normpath(cand).lstrip("/")) if cand else None
        if node is not None and node.digest:
            return node.digest
    return None


def with_target_sha256(kb: IntakeReport, f: Finding) -> Finding:
    """``f`` with ``target_sha256`` stamped, or ``f`` itself when already set or unmappable."""
    if f.target_sha256 is not None:
        return f
    digest = target_sha256(kb, f.target_path)
    return f.model_copy(update={"target_sha256": digest}) if digest else f


def stamp_target_sha256(kb: IntakeReport) -> None:
    """Backfill ``target_sha256`` on every folded finding — the static phases fold before the run
    graph (and its digests) exists, so the fold-time stamp alone misses them. Keys are unchanged
    (``finding_key`` ignores the field), so the dedup index stays valid."""
    kb.findings[:] = [with_target_sha256(kb, f) for f in kb.findings]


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
        if k not in seen and not from_own_record(f):
            seen.add(k)
            kb.findings.append(with_target_sha256(kb, f))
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
        "entry-candidates",
        "toolchain",
        "tree",
        "format",
        "signing",
        "packaging",
        "identification",
        "version-hint",
        "native-dependency",
        "macos-bundle",  # one per Info.plist; its LSMinimumSystemVersion picks the base VM
        "authored-documentation",  # one per shipped Read Me / manual (bounded by authored_docs)
        "documentation-search",  # <= 1 per bundle: no shipped documentation found / unreadable
        "nba-support",  # one per bundled NBA-handling player
        "finder-layout",  # <= 1 + 12 per HFS volume (the Finder layer; the summary never drops)
        "identity-clues",  # <= 1 per bundle: names / titles / (c) lines / dates on the carrier
        "identity-research",  # bounded by the analyst's research_identity calls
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
#: Absolute runaway guard across ALL phases, as a multiple of the per-phase budget. The per-phase
#: cap already stops one path from running away (the 21,674-finding vendored decompile tree would
#: now stop at its phase's budget); this is the backstop for the pathological case where many
#: phases each fill up. Nothing is exempt from it.
_GLOBAL_CEIL_MULT = 4


def _is_identity_finding(f: Finding) -> bool:
    """A structural/identity finding that may fold past the finding cap (bounded, O(members)).

    The ``metadata`` carve-out separates ``java_fingerprint``'s identity metadata (a self-declared Maven
    coordinate / manifest — exactly what the commodity classifier consumes) from Tika's bulk ``metadata``
    firehose, which shares the kind but carries neither key. A per-movie codec verdict (a
    ``runtime``/``re-deep-read`` finding carrying a ``codecs`` list) is identity the same way."""
    if f.kind in _IDENTITY_KINDS:
        return True
    if f.kind == "metadata" and isinstance(f.detail, dict):
        return bool(f.detail.get("maven_coordinate") or f.detail.get("manifest"))
    # A movie's codec verdict (``quicktime``: one finding per movie, ``detail.codecs``) is what decides
    # runtime-vs-transcode for that member; per-TRACK ``media`` output is the bulk it must not lose to.
    if f.kind in ("runtime", "re-deep-read") and isinstance(f.detail, dict):
        return isinstance(f.detail.get("codecs"), list)
    return False


def _add_findings(kb: IntakeReport, new: list[Finding], *, phase: str = "unattributed") -> int:
    """Fold ``new`` findings into ``kb`` with content-dedup; return how many were actually added.

    This is the per-round duplication collapse (native-GL-exe emitted ~54 near-duplicates): a fact
    already present (same kind/layer/summary/target) is dropped instead of re-appended.

    The budget binds PER PHASE (``phase``), not per KB. The cap's purpose is to stop ONE phase
    following a path forever; a KB-wide cap does not do that, it just rewards whoever runs first.
    Measured on two real bundles: ``static-1`` alone folded 8001 / 8002 findings into an 8000 KB
    cap, so every later phase — including the ones that interpret rather than enumerate — spent the
    run living off the identity exemption. A per-phase ledger (``kb.findings_by_phase``) fixes the
    ordering dependency and doubles as a record of where the KB's knowledge came from.

    Two exemptions fold PAST an exhausted phase budget: structural/identity findings (bounded,
    O(members) — else a bulk firehose starves the entry/dependency facts the report depends on),
    and HUMAN authority (a researcher's answer is the least re-derivable input there is; losing it
    to a backstop aimed at the most re-derivable one inverts the priority).

    A phase that hits its budget records a ``path-truncated`` finding naming the phase, the count
    and a sample — so the truncation is a resumable lead the researcher can act on, not a line of
    log text. ``_GLOBAL_CEIL_MULT`` stays as the absolute runaway guard across all phases.
    """
    # Resolve the effective cap through the orchestrator so a caller/test that overrides
    # ``pipeline._DEFAULT_MAX_FINDINGS`` still governs the fold (historical monkeypatch surface).
    # Late import — avoids the pipeline<->findings module-load cycle.
    from autopsy.domain import pipeline as _pipeline

    max_findings = _pipeline._DEFAULT_MAX_FINDINGS + kb.findings_budget_bonus.get(phase, 0)
    global_ceiling = _pipeline._DEFAULT_MAX_FINDINGS * _GLOBAL_CEIL_MULT
    identity_ceiling = _pipeline._DEFAULT_MAX_FINDINGS * _IDENTITY_CEIL_MULT
    spent = kb.findings_by_phase.get(phase, 0)

    seen = _finding_index(kb)  # persistent index (mutated in place) — no O(n) rebuild per call
    added = 0
    dropped = 0
    dropped_kinds: dict[str, int] = {}
    sample: list[str] = []
    for f in new:
        key = _finding_key(f)
        # autopsy's own record read back as evidence is never a fact about the work
        if key in seen or from_own_record(f):
            continue
        if 0 < max_findings <= spent:
            # This PHASE has spent its budget. Identity facts and the researcher's own answers
            # still fold in (see the docstring); everything else is a truncated path.
            exempt = (
                _is_identity_finding(f) and len(kb.findings) < identity_ceiling
            ) or f.authority is Authority.HUMAN
            if not exempt:
                dropped += 1
                dropped_kinds[f.kind] = dropped_kinds.get(f.kind, 0) + 1
                if len(sample) < 5:
                    sample.append(f.target_path or f.summary[:80])
                continue
        if 0 < global_ceiling <= len(kb.findings):
            dropped += 1  # absolute runaway guard — no exemption survives this one
            dropped_kinds[f.kind] = dropped_kinds.get(f.kind, 0) + 1
            continue
        seen.add(key)
        kb.findings.append(with_target_sha256(kb, f))
        added += 1
        spent += 1

    kb.findings_by_phase[phase] = spent
    kb._finding_index_len = len(kb.findings)  # keep the drift detector in sync with this batch
    if dropped:
        _record_truncated_path(kb, phase, dropped, sample, max_findings, dropped_kinds)
        # once per job and phase: a capped phase keeps folding batches, and every later batch said
        # the same thing again (1751 lines in one verify run); the truncation record keeps the count
        first = (kb.job_id, phase) not in _CAP_LOGGED
        _CAP_LOGGED.add((kb.job_id, phase))
        (_log.warning if first else _log.debug)(
            "finding cap: %s dropped %d finding(s) beyond %d%s",
            phase,
            dropped,
            max_findings,
            " (further drops in this phase are counted in its truncation record)" if first else "",
        )
    return added


#: (job, phase) pairs whose finding-cap warning was logged already.
_CAP_LOGGED: set[tuple[str, str]] = set()


def dropped_kinds_text(by_kind: object, limit: int = 8) -> str:
    """``{"metadata": 2400, "media": 900}`` -> ``"2400 metadata, 900 media"`` (largest first)."""
    if not isinstance(by_kind, dict) or not by_kind:
        return "kinds not recorded"
    items = sorted(by_kind.items(), key=lambda kv: (-int(kv[1]), str(kv[0])))
    text = ", ".join(f"{n} {k}" for k, n in items[:limit])
    rest = len(items) - limit
    return text + (f", +{rest} more kind(s)" if rest > 0 else "")


def _record_truncated_path(
    kb: IntakeReport,
    phase: str,
    dropped: int,
    sample: list[str],
    budget: int,
    by_kind: dict[str, int] | None = None,
) -> None:
    """Record a hit budget as a RESUMABLE finding, not a line of log text.

    Coverage doctrine says never truncate silently. The old note — ``findings: capped at 8000
    (dropped 31+ beyond the backstop)`` — satisfied the letter and not the point: it named neither
    what was cut nor where to resume, and on a 14,240-finding KB its "31+" read as trivial. This
    carries the phase, the count and a sample, so synthesis can put it to the researcher as a
    decision ("this path was cut at N — follow it further?") and a second, narrower run of that
    same phase can act on the answer.

    It also carries WHAT was cut, by finding kind. The fold runs after the tools did, so a dropped
    finding is a fact that was produced and not kept, never a member nobody looked at. Recorded as
    a bare count, a synthesis pass read 5,633 of them as "items not examined" and asked for a
    re-run to read a Director cast and score the deep-read had already decompiled."""
    by_kind = dict(by_kind or {})
    existing = next(
        (f for f in kb.findings if f.kind == "path-truncated" and f.detail.get("phase") == phase),
        None,
    )
    if existing is not None:  # one per phase; a later batch only raises the count
        prior = existing.detail.get("dropped")
        kb.findings.remove(existing)
        dropped += int(prior) if isinstance(prior, int) else 0
        prior_sample = existing.detail.get("sample")
        if not sample and isinstance(prior_sample, list):
            sample = [str(x) for x in prior_sample]
        prior_kinds = existing.detail.get("dropped_by_kind")
        if isinstance(prior_kinds, dict):
            for k, n in prior_kinds.items():
                by_kind[k] = by_kind.get(k, 0) + int(n)
    by_kind = dict(sorted(by_kind.items(), key=lambda kv: (-kv[1], kv[0])))
    kb.findings.append(
        Finding(
            kind="path-truncated",
            layer=Layer.GUEST,
            summary=(
                f"{phase}: stopped after {budget} finding(s) — {dropped} more were produced and "
                f"NOT kept ({dropped_kinds_text(by_kind)})"
            ),
            detail={
                "phase": phase,
                "dropped": dropped,
                "dropped_by_kind": by_kind,
                "budget": budget,
                "sample": sample,
                "resumable": True,
            },
            evidence=f"per-phase finding budget reached in {phase}",
            source_tool="finding-budget",
            confidence=Confidence.HIGH,
        )
    )
    # The trace line carries NO count: the count lives in the finding and grows with each
    # over-budget batch, so putting it here would both break idempotence and give the number two
    # homes that drift apart.
    note = f"findings: {phase} capped at {budget} — see the path-truncated finding (resumable)"
    if note not in kb.phase_trace:
        kb.phase_trace.append(note)
