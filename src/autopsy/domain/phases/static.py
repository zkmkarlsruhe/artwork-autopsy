"""STATIC-1 phase — deterministic characterization (module-split-review §P3 ``static.py``).

Unpack + identify + parse over the bundle, then run the targeted deterministic tools over the
UNPACKED members so the entry point, imports, and content-type facts are real before the graph is
built. NO LLM. Holds the tool-runner (``_run_static_tools``/``_one``/``_static_workers``), the
nested-archive recursion, and the entry-point promotion rules (deterministic OWNS the entry point).
"""

from __future__ import annotations

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from autopsy.domain.analysis_ports import AnalysisTools, RegisteredTool
from autopsy.domain.context import seed_context
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    Job,
    Layer,
    authority_rank,
    finding_key,
)
from autopsy.domain.phases._shared import (
    _member_target,
    _under_any_root,
    _unpacked_members,
    _unpacked_root,
)
from autopsy.domain.phases.findings import _add_findings, _finding_index, _is_identity_finding
from autopsy.domain.phases.scope import _member_scan_ticker, _sample_members
from autopsy.domain.ports import Progress, Storage
from autopsy.domain.scoping import detect_opaque_subtrees
from autopsy.domain.workspace import directory, files, path_exists, read_prefix

#: Extensions kept in the member scan even inside an auto-opaque subtree, so ``binary_parse`` runs on
#: them and the orient judge sees their metadata (they are what runs; the bulk non-exe files collapse).
_SCAN_KEEP_EXTS = frozenset({".exe", ".dll", ".ocx"})

#: Default cap on the static-1 all-files pass — sampled (not silently truncated) above this, with a
#: phase_trace note (cost discipline, STRUCTURAL_LOOP.md §3 / DESIGN §3.3). Overridable per-run.
_DEFAULT_STATIC1_MEMBER_CAP = 2000

#: Default JOB-WIDE unpack allowance (same numbers as the unpack tool's per-archive bomb caps, so a
#: normal single-bundle job is unchanged). The real values come from ``Limits`` per run.
_DEFAULT_UNPACK_BYTES = 32 * 1024**3
_DEFAULT_UNPACK_ENTRIES = 500_000

#: Static tools that MUTATE the workspace (extract files) — NOT safe to run concurrently; every other
#: phase tool is a read-only ``file -> findings`` pure call and parallelises across members.
_SEQUENTIAL_STATIC_TOOLS = frozenset({"unpack"})


def _static_workers(configured: int) -> int:
    """Resolve the static-scan worker count: ``configured`` if positive, else auto (min(32, cpu*2)).
    IO-bound tools (subprocess siegfried, HTTP Tika side-car) benefit from more threads than cores."""
    if configured and configured > 0:
        return configured
    return min(32, (os.cpu_count() or 4) * 2)


#: Bytes read to test a tool's ``handles_magic`` prefixes — a magic number lives at the very front.
_MAGIC_PROBE_BYTES = 16


def _tool_applies(
    target: str,
    handles: tuple[str, ...] | None,
    magic: tuple[bytes | tuple[int, bytes], ...],
    finder_types: tuple[str, ...] = (),
    *,
    analysis: AnalysisTools,
) -> bool:
    """Whether a tool should run on ``target`` — by extension, or by CONTENT when it declares magic.

    Extension alone is not enough for the classic-Mac corpus: those files carry their type in a
    resource fork and are routinely named without a suffix, so an extension-only filter skipped them
    entirely (a Max 2.x binary patcher reached no tool at all). A declared magic prefix is checked
    against the head of the file; unreadable files simply fall back to the extension answer. A
    declared Finder type is checked against the member's AppleDouble sidecar (``mac_resource``).
    """
    if not handles:
        return True
    if Path(target).suffix.lower() in handles:
        return True
    if finder_types and analysis.formats.finder_type(target) in finder_types:
        return True
    if not magic:
        return False
    try:
        head = read_prefix(target, _MAGIC_PROBE_BYTES)
    except OSError:
        return False
    return any(
        head.startswith(m) if isinstance(m, bytes) else head.startswith(m[1], m[0]) for m in magic
    )


def _run_static_one(
    spec: RegisteredTool, workspace: Path, target: str, kb: IntakeReport
) -> list[Finding]:
    """Run ONE (tool, target) unit → its findings (never raises; a bad member yields []). Pure over
    the workspace (reads the file, reads ``kb`` for context) so it is safe to run in a worker thread —
    the MERGE into ``kb`` (``_add_findings``: dedup + cap) stays on the caller thread, deterministic."""
    tpath = Path(target)
    abspath = str(workspace / target) if not tpath.is_absolute() else target
    try:
        return list(spec(abspath, kb))
    except Exception as exc:  # isolate — one bad member never kills the round (DESIGN §3.3)
        kb.phase_trace.append(
            f"static: tool {getattr(spec, 'name', '?')} failed on {target}: {exc}"
        )
        return []


def _run_static_tools(
    kb: IntakeReport,
    workspace: Path,
    phase: int,
    targets: list[str],
    on_tick: Callable[[], None] | None = None,
    max_workers: int = 1,
    *,
    analysis: AnalysisTools,
) -> int:
    """Run every registered tool for ``phase`` over ``targets``, folding deduped Findings into ``kb``.

    Returns the number of NEW findings added. A tool is a plain callable (charter rule #2); failures
    are isolated so one bad member never kills the round (graceful degradation, DESIGN §3.3).

    The per-member file tools (siegfried/magika/Tika/parse) are the dominant cost on big bundles and
    are embarrassingly parallel — each is a pure ``file -> findings`` call. When ``max_workers > 1``
    they run in a thread pool PER TOOL across members; findings are then merged in deterministic
    target order (``_add_findings`` on the caller thread, so dedup/cap stay stable). Workspace-mutating
    tools (``unpack``) stay sequential. ``on_tick`` fires per applicable unit (caller owns throttling).
    """
    workers = max(1, max_workers)
    collected: list[Finding] = []
    for spec in analysis.for_phase(phase):
        handles = getattr(spec, "handles_ext", None)
        magic = getattr(spec, "handles_magic", ())
        finder = getattr(spec, "handles_finder_type", ())
        applicable = [
            t for t in targets if _tool_applies(t, handles, magic, finder, analysis=analysis)
        ]
        if not handles:
            # An all-files tool (type ID, media probe, metadata) on an AppleDouble ``._name`` sidecar
            # only ever says "AppleDouble" / "unknown" / "no track" — a third of a classic-Mac disc's
            # findings. The sidecar's content is the resource fork of ``name``, and ``mac_resource``
            # (which declares the sidecar magic) reports it on that member. Orphan sidecars stay.
            applicable = [t for t in applicable if not _is_fork_sidecar(workspace, t)]
        if getattr(spec, "name", "") in _SEQUENTIAL_STATIC_TOOLS:
            # An archive already expanded (first bundle pass / nested recursion) is NOT re-extracted:
            # a re-run replaces its tree wholesale, deleting what tools derived next to its members
            # since (a projector's carved movies — gone before deep-read could see them) and drawing
            # the job's unpack allowance down a second time.
            applicable = [t for t in applicable if not _already_unpacked(workspace, t)]
        if not applicable:
            continue
        sequential = (
            workers == 1
            or len(applicable) < 2
            or getattr(spec, "name", "") in _SEQUENTIAL_STATIC_TOOLS
        )
        if sequential:
            for target in applicable:
                if on_tick is not None:
                    on_tick()
                collected.extend(_run_static_one(spec, workspace, target, kb))
            continue
        # Parallel across members for this read-only tool; collect in submission order, merge stably.
        results: list[list[Finding]] = [[] for _ in applicable]
        with ThreadPoolExecutor(max_workers=min(workers, len(applicable))) as pool:
            futs = {
                pool.submit(_run_static_one, spec, workspace, t, kb): i
                for i, t in enumerate(applicable)
            }
            for fut in as_completed(futs):
                results[futs[fut]] = fut.result()
                if on_tick is not None:
                    on_tick()
        for findings in results:
            collected.extend(findings)
    collected = _aggregate_repeats(_collapse_tool_missing(kb, collected))
    # Fold in two tiers: the phase budget binds in fold ORDER, and tools run alphabetically, so a bulk
    # per-member firehose (Tika/ExifTool ``metadata``) that sorts early would otherwise spend the budget
    # before the format / runtime / fork facts of later tools fold. Bulk yields; nothing else reorders.
    added = _add_findings(kb, [f for f in collected if not _is_bulk(f)], phase="static-1")
    added += _add_findings(kb, [f for f in collected if _is_bulk(f)], phase="static-1")
    return added


def _already_unpacked(workspace: Path, target: str) -> bool:
    p = Path(target) if Path(target).is_absolute() else workspace / target
    return directory(p.parent / f"{p.name}.unpacked")


def _is_bulk(f: Finding) -> bool:
    """Low-value-per-finding output that must not outrank structural facts for the phase budget.

    Per-TRACK ``media`` facts are bulk too: one movie yields several, and on a disc of a few hundred
    movies they spent the budget before the per-movie track inventory and interactive/network
    behaviour of ``qt_behavior`` (which sorts after ``media_info``) could fold."""
    return f.kind in ("tool-missing", "media") or (
        f.kind == "metadata" and not _is_identity_finding(f)
    )


def _collapse_tool_missing(kb: IntakeReport, found: list[Finding]) -> list[Finding]:
    """One ``tool-missing`` finding per tool per JOB, not one per member.

    A tool degrades to ``tool-missing`` on every call when its binary is absent, which on a disc of a
    few thousand members is a few thousand copies of one fact — enough to exhaust the phase budget on
    its own. Collapse them here, where every static tool's output passes, so no tool has to carry
    job-level state: the first occurrence is kept job-wide (no target), and its summary/detail carry
    how many runs it skipped. Later batches raise the count on the finding already in ``kb``."""
    missing: dict[str, list[Finding]] = {}
    rest: list[Finding] = []
    for f in found:
        if f.kind == "tool-missing":
            missing.setdefault(f.source_tool, []).append(f)
        else:
            rest.append(f)
    for tool, hits in missing.items():
        idx = next(
            (
                i
                for i, f in enumerate(kb.findings)
                if f.kind == "tool-missing" and f.source_tool == tool
            ),
            None,
        )
        prior = kb.findings[idx] if idx is not None else hits[0]
        base = str(prior.detail.get("base_summary", prior.summary))
        prev = prior.detail.get("skipped_runs", 0)
        count = (prev if isinstance(prev, int) else 0) + len(hits)
        sample = prior.detail.get("sample", [])
        sample = (sample if isinstance(sample, list) else []) + [h.target_path for h in hits]
        merged = prior.model_copy(
            update={
                "summary": f"{base} ({count} target run(s) affected)",
                "target_path": None,
                "detail": {
                    **prior.detail,
                    "base_summary": base,
                    "skipped_runs": count,
                    "sample": sample[:5],
                },
            }
        )
        if idx is None:
            rest.append(merged)
            continue
        seen = _finding_index(kb)  # replace in place, keeping the dedup index in step
        seen.discard(finding_key(prior))
        seen.add(finding_key(merged))
        kb.findings[idx] = merged
    return rest


def _is_fork_sidecar(workspace: Path, target: str) -> bool:
    """``target`` is an AppleDouble ``._name`` sidecar whose data fork ``name`` sits beside it."""
    p = Path(target) if Path(target).is_absolute() else workspace / target
    return p.name.startswith("._") and len(p.name) > 2 and path_exists(p.with_name(p.name[2:]))


#: Kinds whose per-member copies are folded into one finding when they state the same fact.
#: Only kinds no consumer looks up per member: ``content-type`` / ``media`` / ``behavior`` /
#: ``dependency`` / reference kinds are read by target path or ``detail["from"]`` (quick-pass
#: routing, the asset catalogue, import and reference edges), and identity kinds are the skeleton
#: the report is built from — all of those stay one finding per member.
_AGGREGATE_KINDS = frozenset({"runtime", "fork-carrier", "note"})
#: How many members must share one fact before it is folded. Below this, per-member is cheap.
_AGGREGATE_MIN = 20
#: Detail keys that only repeat the member's name (the rest of the detail is the fact). ``from`` is
#: deliberately NOT here: consumers key on it, so a finding carrying it never folds.
_MEMBER_KEYS = frozenset({"target", "carrier_path"})


def _aggregate_repeats(found: list[Finding]) -> list[Finding]:
    """One finding per FACT, not one per member, where a fact repeats across a large volume.

    Measured on two classic-Mac discs: ``mac_resource`` states "classic Mac appledouble carrier,
    arch unknown" and "PRESERVE the resource fork" once per file, 1,736 times each with the same
    resource-type list, and a disc of movies repeats "required codec(s): cvid" 467 times. Together
    with the type facts that is what exhausted static-1's budget, so the facts that come after them
    (track inventories, sound resources, embedded metadata) were the ones dropped.

    A group is findings of one kind from one tool whose summary (minus the member-name prefix) and
    detail (minus keys that only name the member) are identical, so the fold loses nothing but the
    repetition: the member list is kept whole in ``detail["members"]``. Groups below
    ``_AGGREGATE_MIN``, identity kinds and HUMAN findings are left as they are."""
    groups: dict[str, list[Finding]] = {}
    for f in found:
        if (
            f.kind not in _AGGREGATE_KINDS
            or not f.target_path
            or f.authority is Authority.HUMAN
            or _is_identity_finding(f)
        ):
            continue
        name = Path(f.target_path).name
        fact = {k: v for k, v in f.detail.items() if k not in _MEMBER_KEYS}
        summary = f.summary.removeprefix(f"{f.target_path}: ").removeprefix(f"{name}: ")
        key = repr((f.kind, f.layer, f.source_tool, f.confidence, summary, f.evidence, fact))
        groups.setdefault(key, []).append(f)
    folded = {id(f) for hits in groups.values() if len(hits) >= _AGGREGATE_MIN for f in hits}
    if not folded:
        return found
    out: list[Finding] = []
    for f in found:
        if id(f) not in folded:
            out.append(f)
    for hits in groups.values():
        if len(hits) < _AGGREGATE_MIN:
            continue
        first = hits[0]
        name = Path(first.target_path or "").name
        stated = first.summary.removeprefix(f"{first.target_path}: ").removeprefix(f"{name}: ")
        members = [h.target_path for h in hits]
        out.append(
            first.model_copy(
                update={
                    # The first member's name keeps two groups with the same count and summary
                    # but different facts apart under the (kind, layer, summary, target) dedup.
                    "summary": f"{len(hits)} member(s), e.g. {name}: {stated}",
                    "target_path": None,
                    "detail": {
                        **{k: v for k, v in first.detail.items() if k not in _MEMBER_KEYS},
                        "aggregated_members": len(hits),
                        "members": members,
                    },
                }
            )
        )
    return out


def _apply_entry_point_finding(kb: IntakeReport) -> None:
    """Fold the deterministic ``entry_point`` tool's Finding into ``kb.entry_point`` (Part B #2).

    The tool emits an ``entry-point`` Finding carrying the resolved ``EntryPoint`` in
    ``detail['entry_point']``; the domain promotes it here. A deterministic result OWNS the entry
    point — once set deterministically it is never downgraded. Otherwise the highest-authority
    entry wins (a publisher-documented start over a heuristic guess), the first among equals.
    """
    if kb.entry_point is not None and kb.entry_point.authority == Authority.DETERMINISTIC:
        return
    for f in kb.findings:
        if f.kind != "entry-point":
            continue
        payload = f.detail.get("entry_point")
        if not isinstance(payload, dict):
            continue
        ep = EntryPoint.model_validate(payload)
        if kb.entry_point is None or authority_rank(ep.authority) > authority_rank(
            kb.entry_point.authority
        ):
            kb.entry_point = ep
            kb.layers.guest.entry_point = ep.path
            if ep.authority == Authority.DETERMINISTIC:
                return


#: Nested wrappers to recurse INTO (a .zip/.sit inside the bundle, an installer .exe, a disk image).
#: Jars/wars are NOT here — they are leaf runtime components read by java_fingerprint, not
#: distribution wrappers to expand. The installer/disk-image suffixes route to the ``unpack`` tool's
#: MAGIC-gated container bridge: a suffix here that is NOT actually an installer/image (a plain
#: game .exe, an unrecognized .img) yields NO extraction and NO ``.unpacked`` dir, so it simply
#: flows on to the binary deep-readers (the magic decides, not the suffix).
_NESTED_ARCHIVE_EXTS = (
    ".zip",
    ".tar",
    ".tgz",
    ".gz",
    ".bz2",
    ".xz",
    ".sit",
    ".sitx",
    ".hqx",
    # installer executables (InstallShield/NSIS/Inno/Wise/VISE + CAB) — magic-gated in unpack
    ".exe",
    ".cab",
    ".sea",
    ".msi",
    ".hdr",
    # disk images (dmg/iso/toast/img/hfs/cdr; a raw CD .bin by its sector sync) — magic-gated
    ".dmg",
    ".iso",
    ".toast",
    ".img",
    ".hfs",
    ".cdr",
    ".bin",
)


def _recursively_unpack(
    kb: IntakeReport, workspace: Path, *, max_rounds: int = 4, analysis: AnalysisTools
) -> int:
    """Recurse into NESTED archives until fixpoint, so entry-point resolution + member scans reach
    content buried in inner archives (run-graph-spec Stage 1). A ``.zip`` inside the bundle, a Mac
    ``.sit`` inside a folder, an extension packaged in a zip (a browser-extension work), a Director projector in a
    nested zip (a bundled Director projector) — all need expanding before the tree is real. Bounded rounds guard a
    zip-bomb chain; a per-archive failure degrades to a phase-trace note, never a crash.

    The rounds bound DEPTH only. BREADTH x rounds is bounded by the job's cumulative unpack
    allowance (``kb.budgets.unpack_bytes``/``unpack_entries``, set from ``Limits`` in
    ``phase1_static``): the ``unpack`` tool draws every extraction down from it, and once it is
    spent we STOP here and flag it — the per-archive bomb caps alone re-armed on every call, so a
    wide nest could expand to breadth x rounds times them with nothing bounding the job."""
    root = _unpacked_root(workspace)
    total = 0
    attempted: set[str] = set()  # each candidate is tried ONCE across rounds (magic-gated exts that
    #                              are not real wrappers, e.g. a plain game .exe, create no .unpacked
    #                              dir — without this they would be re-scanned every round).

    def _candidates() -> list[Path]:
        return [
            f
            for f in files(root)
            if f.suffix.lower() in _NESTED_ARCHIVE_EXTS
            and not f.name.startswith("._")  # an AppleDouble sidecar OF an archive, not one
            and str(f) not in attempted
            and not directory(f.parent / f"{f.name}.unpacked")
        ]

    for _ in range(max_rounds):
        pending = _candidates()
        if not pending or kb.budgets.unpack_exhausted:
            break
        for f in pending:
            attempted.add(str(f))
            try:
                _add_findings(kb, analysis.unpack(str(f), kb), phase="static-1")
                # Count only REAL expansions (a magic-gated non-wrapper leaves no .unpacked dir).
                if directory(f.parent / f"{f.name}.unpacked"):
                    total += 1
            except Exception as exc:  # unpack must never crash the deterministic pass
                kb.phase_trace.append(f"static-1: nested-unpack failed on {f.name}: {exc}")
            if kb.budgets.unpack_exhausted:
                # The job's shared byte/entry allowance is spent (the unpack tool flagged the
                # archive that hit it). Stop — continuing would flag every remaining candidate.
                break
    if total:
        kb.phase_trace.append(f"static-1: recursively unpacked {total} nested container(s)")
    # Budget exhausted with real containers still unexpanded (>max_rounds nesting, or the job's
    # byte/entry allowance spent): the tree is NOT fully expanded, so entry-point resolution +
    # member scans below miss that content. Report it loudly instead of returning as if the unpack
    # reached fixpoint (the "silent incompleteness" bug).
    remaining = _candidates()
    if kb.budgets.unpack_exhausted:
        b = kb.budgets
        sample = ", ".join(sorted(f.name for f in remaining)[:5]) or "none pending"
        kb.phase_trace.append(
            f"static-1: FLAG job unpack budget EXHAUSTED after {b.unpack_bytes_used} byte(s) / "
            f"{b.unpack_entries_used} entry(s) (allowance {b.unpack_bytes} / {b.unpack_entries}) — "
            f"{len(remaining)} container(s) still unexpanded (e.g. {sample}); analysis is "
            f"INCOMPLETE for that content"
        )
    elif remaining:
        sample = ", ".join(sorted(f.name for f in remaining)[:5])
        kb.phase_trace.append(
            f"static-1: FLAG nested-unpack budget ({max_rounds} rounds) EXHAUSTED with "
            f"{len(remaining)} container(s) still unexpanded — deeper nesting NOT examined "
            f"(e.g. {sample}); analysis is INCOMPLETE for that content"
        )
    if remaining:
        # The same gap as a KB fact, not only a trace line: a tool that states an absence over the
        # tree (``authored_docs``: "no Read Me shipped") must see what it could not search.
        names = sorted(f.relative_to(root).as_posix() for f in remaining)  # rglob'd under root
        _add_findings(
            kb,
            [
                Finding(
                    kind="re-deep-read",
                    layer=Layer.HOST,
                    summary=f"{len(names)} nested container(s) left unexpanded",
                    detail={
                        "status": "flagged",
                        "containers": names[:20],
                        "container_count": len(names),
                        "reason": "job unpack allowance spent"
                        if kb.budgets.unpack_exhausted
                        else f"nesting deeper than {max_rounds} unpack rounds",
                    },
                    evidence="unpack recursion stopped before these candidates were tried",
                    source_tool="unpack (nested recursion)",
                    confidence=Confidence.MEDIUM,
                )
            ],
            phase="static-1",
        )
    return total


def phase1_static(
    job: Job,
    kb: IntakeReport,
    storage: Storage,
    *,
    analysis: AnalysisTools,
    member_cap: int = _DEFAULT_STATIC1_MEMBER_CAP,
    static_workers: int = 1,
    unpack_bytes: int = _DEFAULT_UNPACK_BYTES,
    unpack_entries: int = _DEFAULT_UNPACK_ENTRIES,
    progress: Progress | None = None,
) -> IntakeReport:
    """Phase 1 (DESIGN §3.2): deterministic characterization — NO LLM.

    Unpack + identify + parse over the bundle, THEN run the targeted deterministic tools
    (entry_point / binary_parse / siegfried; runtime via the catalog dispatch phase) over the UNPACKED members so the
    entry point, imports, and content-type facts are real before the graph is built.

    Conservator intake context (DESIGN §9.1) is seeded FIRST as HUMAN-authority findings — strong
    priors the bytes can't reveal. The deterministic tools run AFTER, so a byte-derivable fact (a
    PE header) naturally overrides a hint where they overlap (authority DETERMINISTIC > HUMAN).
    """
    seed_context(kb, job.context)
    # ONE cumulative unpack allowance for this job, carried on the KB so EVERY ``unpack`` call —
    # the registry-driven bundle pass here and the nested recursion below — draws down the same
    # one instead of re-arming the per-archive bomb caps.
    kb.budgets.unpack_bytes = unpack_bytes
    kb.budgets.unpack_entries = unpack_entries
    workspace = Path(storage.workspace_path(job.job_id))
    # First pass over the bundle: this unpacks it (the ``unpack`` tool) and runs the bundle-level
    # tools. Tools that scan the unpacked tree (``entry_point``) may see nothing yet if they ran
    # before ``unpack`` in registration order — so we re-run the bundle pass below once the tree
    # exists (findings dedup, so the repeat is harmless).
    _run_static_tools(kb, workspace, phase=1, targets=[job.source.filename], analysis=analysis)

    # Recurse into any NESTED archives so buried entry points / members become reachable before the
    # member scan (a manifest in a nested zip, a Director projector in an inner .zip, a Mac .sit).
    _recursively_unpack(kb, workspace, analysis=analysis)

    # Now that the bundle is unpacked, run the cheap deterministic phase-1 tools over EVERY
    # extracted member (DESIGN §3.1: format-ID/magika + hash + metadata + quick scan over all files
    # — this is what catches things at the broad level, e.g. params208.txt). For a pathological
    # huge tree the all-files pass is SAMPLED to a cap and the skip is LOGGED (cost discipline,
    # STRUCTURAL_LOOP.md §3) — never silent truncation.
    members = _unpacked_members(workspace)
    # Provisionally scope out high-confidence VENDORED-RUNTIME subtrees before the member scan, so a
    # bundled MRJ/JRE's thousands of files don't waste the fast tier + bloat the KB (the classify
    # storm). This is the DETERMINISTIC no-LLM cut; the scoping SPECIALIST (`_scope_phase`, after
    # this) makes the authoritative call for the graph + emits the runtime findings.
    auto_opaque = [s for s in detect_opaque_subtrees(members) if s.auto]
    if auto_opaque:
        roots = [s.root for s in auto_opaque]
        # Drop the BULK of an auto-opaque subtree from the expensive scan — BUT keep its EXECUTABLES
        # (few, cheap to parse): they are what RUNS, and the orient judge (domain/phases/orient.py)
        # needs their binary_parse metadata to tell an artwork launcher from a bundled-runtime exe
        # inside a runtime-dense tree (the Unity case). A JRE's thousands of .class still collapse.
        members = [
            m
            for m in members
            if not _under_any_root(m, roots) or Path(m).suffix.lower() in _SCAN_KEEP_EXTS
        ]
    skipped = 0
    if members:
        sampled, skipped = _sample_members(members, member_cap, _unpacked_root(workspace))
        member_targets = [_member_target(workspace, m) for m in sampled]
        _run_static_tools(
            kb,
            workspace,
            phase=1,
            targets=member_targets,
            on_tick=_member_scan_ticker(progress, len(member_targets), analysis),
            analysis=analysis,
            max_workers=static_workers,
        )
        # ...and re-run the bundle pass so workspace-scanning tools (entry_point) see the tree. The
        # first pass's documentation search saw the tree before nested containers (a disc image)
        # were expanded — its "none found" is stale; the re-run states the search afresh.
        kb.findings[:] = [f for f in kb.findings if f.kind != "documentation-search"]
        _run_static_tools(kb, workspace, phase=1, targets=[job.source.filename], analysis=analysis)

    _apply_entry_point_finding(kb)
    if skipped:
        kb.phase_trace.append(
            f"static-1: CAPPED at {member_cap} of {len(members)} member(s) — SAMPLED, "
            f"{skipped} member(s) skipped (cost discipline; not a silent truncation)"
        )
    kb.phase_trace.append(
        f"static-1: {len(kb.findings)} finding(s); {len(members)} member(s) "
        f"({len(members) - skipped} scanned); "
        f"entry point = {kb.entry_point.path if kb.entry_point else 'unresolved (deterministic)'}"
    )
    return kb


def _apply_entry_point(kb: IntakeReport, plan: object) -> None:
    """Fold a plan's entry-point proposal into the KB WITHOUT overriding a deterministic one.

    Authority is inverted (DESIGN §3, Part B #2): if Phase 1 already resolved the entry point
    deterministically, an LLM proposal may at most disambiguate intent — it NEVER overwrites the
    header. A contradicting header is a hard override of the LLM, not the reverse.
    """
    proposed = getattr(plan, "entry_point", None)
    if proposed is None:
        return
    current = kb.entry_point
    # Precedence DETERMINISTIC > HUMAN > LLM_FALLBACK: a higher- or equal-authority current entry
    # point is never overridden by the (lowest-authority) LLM proposal.
    if current is not None and authority_rank(current.authority) >= authority_rank(
        proposed.authority
    ):
        return
    kb.entry_point = proposed
    if proposed.path:
        kb.layers.guest.entry_point = proposed.path
