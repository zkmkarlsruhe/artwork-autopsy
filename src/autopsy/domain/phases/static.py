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

from autopsy.domain.context import seed_context
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Job,
    authority_rank,
)
from autopsy.domain.phases._shared import (
    _member_target,
    _under_any_root,
    _unpacked_members,
    _unpacked_root,
)
from autopsy.domain.phases.findings import _add_findings
from autopsy.domain.phases.scope import _member_scan_ticker, _sample_members
from autopsy.domain.ports import Progress, Storage
from autopsy.domain.scoping import detect_opaque_subtrees
from autopsy.static.registry import REGISTRY

#: Extensions kept in the member scan even inside an auto-opaque subtree, so ``binary_parse`` runs on
#: them and the orient judge sees their metadata (they are what runs; the bulk non-exe files collapse).
_SCAN_KEEP_EXTS = frozenset({".exe", ".dll", ".ocx"})

#: Default cap on the static-1 all-files pass — sampled (not silently truncated) above this, with a
#: phase_trace note (cost discipline, STRUCTURAL_LOOP.md §3 / DESIGN §3.3). Overridable per-run.
_DEFAULT_STATIC1_MEMBER_CAP = 2000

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


def _tool_applies(target: str, handles: tuple[str, ...] | None, magic: tuple[bytes, ...]) -> bool:
    """Whether a tool should run on ``target`` — by extension, or by CONTENT when it declares magic.

    Extension alone is not enough for the classic-Mac corpus: those files carry their type in a
    resource fork and are routinely named without a suffix, so an extension-only filter skipped them
    entirely (a Max 2.x binary patcher reached no tool at all). A declared magic prefix is checked
    against the head of the file; unreadable files simply fall back to the extension answer.
    """
    if not handles:
        return True
    if Path(target).suffix.lower() in handles:
        return True
    if not magic:
        return False
    try:
        with open(target, "rb") as fh:
            head = fh.read(_MAGIC_PROBE_BYTES)
    except OSError:
        return False
    return any(head.startswith(m) for m in magic)


def _run_static_one(spec: object, workspace: Path, target: str, kb: IntakeReport) -> list[Finding]:
    """Run ONE (tool, target) unit → its findings (never raises; a bad member yields []). Pure over
    the workspace (reads the file, reads ``kb`` for context) so it is safe to run in a worker thread —
    the MERGE into ``kb`` (``_add_findings``: dedup + cap) stays on the caller thread, deterministic."""
    tpath = Path(target)
    abspath = str(workspace / target) if not tpath.is_absolute() else target
    try:
        return list(spec(abspath, kb))  # type: ignore[operator]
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
    added = 0
    workers = max(1, max_workers)
    for spec in REGISTRY.for_phase(phase):
        handles = getattr(spec, "handles_ext", None)
        magic = getattr(spec, "handles_magic", ())
        applicable = [t for t in targets if _tool_applies(t, handles, magic)]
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
                added += _add_findings(kb, _run_static_one(spec, workspace, target, kb))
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
            added += _add_findings(kb, findings)
    return added


def _apply_entry_point_finding(kb: IntakeReport) -> None:
    """Fold the deterministic ``entry_point`` tool's Finding into ``kb.entry_point`` (Part B #2).

    The tool emits an ``entry-point`` Finding carrying the resolved ``EntryPoint`` in
    ``detail['entry_point']``; the domain promotes it here. A deterministic result OWNS the entry
    point — once set deterministically it is never downgraded.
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
        # Prefer a deterministic finding; keep scanning if this one is only a fallback guess.
        if ep.authority == Authority.DETERMINISTIC:
            kb.entry_point = ep
            kb.layers.guest.entry_point = ep.path
            return
        if kb.entry_point is None:
            kb.entry_point = ep
            kb.layers.guest.entry_point = ep.path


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
    # disk images (dmg/iso/toast/img/hfs) — magic-gated in unpack
    ".dmg",
    ".iso",
    ".toast",
    ".img",
    ".hfs",
)


def _recursively_unpack(kb: IntakeReport, workspace: Path, *, max_rounds: int = 4) -> int:
    """Recurse into NESTED archives until fixpoint, so entry-point resolution + member scans reach
    content buried in inner archives (run-graph-spec Stage 1). A ``.zip`` inside the bundle, a Mac
    ``.sit`` inside a folder, an extension packaged in a zip (a browser-extension work), a Director projector in a
    nested zip (a bundled Director projector) — all need expanding before the tree is real. Bounded rounds guard a
    zip-bomb chain; a per-archive failure degrades to a phase-trace note, never a crash."""
    from autopsy.static.tools.unpack import unpack as _unpack_tool

    root = _unpacked_root(workspace)
    total = 0
    attempted: set[str] = set()  # each candidate is tried ONCE across rounds (magic-gated exts that
    #                              are not real wrappers, e.g. a plain game .exe, create no .unpacked
    #                              dir — without this they would be re-scanned every round).

    def _candidates() -> list[Path]:
        return [
            f
            for f in root.rglob("*")
            if f.is_file()
            and f.suffix.lower() in _NESTED_ARCHIVE_EXTS
            and str(f) not in attempted
            and not (f.parent / f"{f.name}.unpacked").is_dir()
        ]

    for _ in range(max_rounds):
        pending = _candidates()
        if not pending:
            break
        for f in pending:
            attempted.add(str(f))
            try:
                _add_findings(kb, _unpack_tool(str(f), kb))
                # Count only REAL expansions (a magic-gated non-wrapper leaves no .unpacked dir).
                if (f.parent / f"{f.name}.unpacked").is_dir():
                    total += 1
            except Exception as exc:  # unpack must never crash the deterministic pass
                kb.phase_trace.append(f"static-1: nested-unpack failed on {f.name}: {exc}")
    if total:
        kb.phase_trace.append(f"static-1: recursively unpacked {total} nested container(s)")
    # Budget exhausted with real containers still unexpanded (>max_rounds nesting): the tree is NOT
    # fully expanded, so entry-point resolution + member scans below miss that content. Report it
    # loudly instead of returning as if the unpack reached fixpoint (the "silent incompleteness" bug).
    remaining = _candidates()
    if remaining:
        sample = ", ".join(sorted(f.name for f in remaining)[:5])
        kb.phase_trace.append(
            f"static-1: FLAG nested-unpack budget ({max_rounds} rounds) EXHAUSTED with "
            f"{len(remaining)} container(s) still unexpanded — deeper nesting NOT examined "
            f"(e.g. {sample}); analysis is INCOMPLETE for that content"
        )
    return total


def phase1_static(
    job: Job,
    kb: IntakeReport,
    storage: Storage,
    *,
    member_cap: int = _DEFAULT_STATIC1_MEMBER_CAP,
    static_workers: int = 1,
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
    workspace = Path(storage.workspace_path(job.job_id))
    # First pass over the bundle: this unpacks it (the ``unpack`` tool) and runs the bundle-level
    # tools. Tools that scan the unpacked tree (``entry_point``) may see nothing yet if they ran
    # before ``unpack`` in registration order — so we re-run the bundle pass below once the tree
    # exists (findings dedup, so the repeat is harmless).
    _run_static_tools(kb, workspace, phase=1, targets=[job.source.filename])

    # Recurse into any NESTED archives so buried entry points / members become reachable before the
    # member scan (a manifest in a nested zip, a Director projector in an inner .zip, a Mac .sit).
    _recursively_unpack(kb, workspace)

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
        sampled, skipped = _sample_members(members, member_cap)
        member_targets = [_member_target(workspace, m) for m in sampled]
        _run_static_tools(
            kb,
            workspace,
            phase=1,
            targets=member_targets,
            on_tick=_member_scan_ticker(progress, len(member_targets)),
            max_workers=static_workers,
        )
        # ...and re-run the bundle pass so workspace-scanning tools (entry_point) see the tree.
        _run_static_tools(kb, workspace, phase=1, targets=[job.source.filename])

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
