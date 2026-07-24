"""The structural loop — run-graph-driven targeted analysis (STRUCTURAL_LOOP.md + DESIGN §3).

PURE domain logic: imports the model, the ports, the graph builder, and the static registry — NO
framework. It builds a RUN GRAPH of the artwork first, then reads deeply only the important nodes
(marc's "build a run diagram, then read the most important files").

The shape (STRUCTURAL_LOOP.md + agentic-investigation-design.md):
  1. static-1 (broad) — unpack + identify + parse over the bundle.
  2. quick-pass (fast tier) — cheap orientation over the TEXT members.
  3. build-graph (deterministic) — entry point + PE/ELF imports + cross-references + containment;
     deep-read (targeted) over the top-N important nodes.
  4. ANALYST SESSIONS — the agentic investigator (``Reasoner.investigate``) maps the crucial
     parts over the evidence workspace; a died/incomplete session is retried seeded with its
     partial report (thin deterministic session loop — no other gating).
  5. synthesis — project the graph into the manifest layers/suggestions/verdict + behavior map.

Findings ATTACH to nodes: a node accretes facts, never re-emitted per round (fixes the ~54
native-GL-exe duplicates). Encodes the verified rules (DESIGN §3, Part B #2/#3):
  - DETERMINISTIC OWNS THE ENTRY POINT — the ``entry_point`` tool's finding becomes ``kb.entry_point``;
    a deterministic entry point is NEVER overwritten by an investigator hypothesis.
  - STATUS IS GATED, NOT SELF-GRADED — ``deterministic_done_gate`` + graph completeness decide
    done vs done-partial.

NO model/tier names appear anywhere in this file.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Protocol, TypedDict

# Importing the tools package triggers auto-registration of every static tool (charter plugin model).
import autopsy.static.tools  # noqa: F401  (side-effect import: self-registers tools)
from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.context import seed_context
from autopsy.domain.graph import (
    build_run_graph,
    deep_read_targets,
    is_cruft_member,
    network_edges_resolved_or_flagged,
    project,
    remark_reachability,
)
from autopsy.domain.model import (
    Authority,
    Confidence,
    Dependency,
    EntryPoint,
    Finding,
    IntakeReport,
    Job,
    JobStatus,
    Layer,
    NetworkEndpoint,
    OpaqueSubtreeRecord,
    Workspace,
    WorkspaceRoot,
    authority_rank,
)
from autopsy.domain.ports import DeepReader, Progress, Reasoner, Storage
from autopsy.domain.preflight import PreflightReport, preflight
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.scoping import build_candidates, detect_opaque_subtrees, is_generated_file
from autopsy.static.registry import REGISTRY

_log = logging.getLogger(__name__)


class _ObservedTrace(list[str]):
    """``phase_trace`` list that mirrors every append to a ``Progress`` sink.

    Zero-diff observation: the 20+ existing ``kb.phase_trace.append(...)`` sites become live
    progress events without touching them (job-orchestration-design.md §5). The emit is guarded —
    telemetry can never fail the pipeline.
    """

    def __init__(self, items: list[str], progress: Progress) -> None:
        super().__init__(items)
        self._progress = progress

    def append(self, item: str) -> None:
        super().append(item)
        try:
            phase, _, rest = item.partition(":")
            # Messages already carry their phase as a prefix ("static-1: …", "think: …");
            # an unprefixed message falls back to the generic pipeline phase.
            self._progress.emit(phase.strip() if rest else "pipeline", item)
        except Exception:
            pass  # best-effort telemetry, never control flow


class RuntimeDispatcher(Protocol):
    """The runtime-module dispatch seam (``runtime-modules-design.md`` §2-3) — INJECTED, not imported.

    The concrete dispatcher (``autopsy.runtime.dispatch``) reads the yaml catalog, so it lives
    OUTSIDE ``domain/`` to keep the domain framework-free (charter). The pipeline calls it through
    this thin callable: given the job's (member_id, abspath) list, the accumulated KB, and the
    conservator's DECLARED runtime, it returns finished ``Finding`` objects (runtime / suggestion /
    fidelity / dead-link) that re-enter the build-graph + projection like any other tool's output.
    """

    def __call__(
        self,
        members: list[tuple[str, str]],
        kb: IntakeReport,
        *,
        declared: str | None,
    ) -> list[Finding]:
        """Dispatch the runtime modules over a job's members → finished Findings."""
        ...


#: How many important nodes the deep-read phase reads per round (STRUCTURAL_LOOP.md "top-N").
_DEEP_READ_TOP_N = 8

#: Default cap on the static-1 all-files pass — sampled (not silently truncated) above this, with a
#: phase_trace note (cost discipline, STRUCTURAL_LOOP.md §3 / DESIGN §3.3). Overridable per-run.
_DEFAULT_STATIC1_MEMBER_CAP = 2000
_DEFAULT_GRAPH_NODE_BUDGET = 1200
_DEFAULT_NETWORK_BUDGET = 15
#: Above this many distinct network endpoints, hand scoping to the researcher (see _network_scope_gate).
_DEFAULT_AUTO_NETWORK_CAP = 10
#: HEADLESS-only convergence (marc): a churning analyst adds a marginal finding every session, so the
#: exact-zero ``kb_unchanged`` never trips and a run can grind for hours (the runaway-session case: 24 sessions
#: / 6 h). When NO researcher answers the circle-check, stop once net-new findings stay below
#: ``_DIMINISHING_MIN`` for ``_DIMINISHING_STREAK`` consecutive sessions. INTERACTIVE mode is
#: unaffected — a researcher who answers governs the stop; this never fires while they're engaged.
_DIMINISHING_MIN = 5
_DIMINISHING_STREAK = 2
#: A 400 (bad request — the model can't handle our tool schema/request) or 401/403 (auth) is a
#: DETERMINISTIC failure for this model: the next session sends the identical request and gets the
#: identical error. Retrying up to ``max_sessions`` just burns them (observed: 3 sessions dying on the
#: same 400 in ~7s each). Detect it in the session's death reason and FAIL FAST — only transient deaths
#: (429-exhausted, 5xx, timeout) or a genuine incomplete picture are worth another session.
_PERMANENT_HTTP_RE = re.compile(r"status_code:\s*(400|401|403)\b")
#: Backstop cap on total findings folded into one KB (bundled-java-app: 21,674 from vendored-jar
#: decompilation). Beyond this, ``_add_findings`` drops new findings and LOGS the count — vendored
#: subtrees are scoped out earlier; this is the last-resort guard. Config: ``budgets.max_findings``.
_DEFAULT_MAX_FINDINGS = 8000


def _member_scan_ticker(progress: Progress | None, total_members: int) -> Callable[[], None] | None:
    """A throttled per-(toolxtarget) tick → ``members_done/members_total`` progress events.

    ``_run_static_tools`` iterates tool-outer x target-inner, so raw ticks overcount members by the
    tool count; the ticker normalizes back to member units and emits at ~1% steps (min every 25
    members) so a 3000-member bundle produces ~100 events, not 30 000.
    """
    if progress is None or total_members <= 0:
        return None
    tools = max(1, len(REGISTRY.for_phase(1)))
    total_ticks = tools * total_members
    step = max(25 * tools, total_ticks // 100)
    ticks = 0

    def tick() -> None:
        nonlocal ticks
        ticks += 1
        if ticks % step == 0 or ticks == total_ticks:
            with contextlib.suppress(Exception):  # best-effort telemetry
                progress.emit(
                    "static-1",
                    f"member scan {min(ticks // tools, total_members)}/{total_members}",
                    done=min(ticks // tools, total_members),
                    total=total_members,
                )

    return tick


#: How many TEXT members the type-routed quick pass routes to the fast tier per pass (cost cap).
_QUICK_PASS_CAP = 15


def _under_any_root(member: str, roots: list[str]) -> bool:
    """Whether ``member`` sits at or under any of the ``roots`` (POSIX prefix)."""
    return any(member == r or member.startswith(r + "/") for r in roots)


_CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}


async def _scope_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    reasoner: Reasoner,
    on_activity: Callable[[str], None] | None = None,
    cancel: Callable[[], bool] | None = None,
) -> None:
    """Resolve which candidate subtrees are OPAQUE dependencies — the SCOPING SPECIALIST judges, the
    deterministic detector is the no-LLM fallback. Runs after static-1, BEFORE the graph is built, so
    a bundled runtime never explodes it. Writes ``kb.opaque_subtrees`` (read by build_run_graph),
    emits one runtime finding per opaque subtree, and flags an entry point that landed inside one.
    Never raises — the specialist returns [] on any failure and the auto flags decide."""
    members = _unpacked_members(workspace)
    candidates = build_candidates(members)
    if not candidates:
        return
    auto_roots = {s.root for s in detect_opaque_subtrees(members) if s.auto}
    verdicts = []
    if cancel is None or not cancel():
        verdicts = await reasoner.scope_subtrees(candidates, kb, on_activity=on_activity)
    vmap = {v.root: v for v in verdicts}
    records: list[OpaqueSubtreeRecord] = []
    for c in candidates:
        v = vmap.get(c.root)
        if v is not None:
            records.append(
                OpaqueSubtreeRecord(
                    root=c.root,
                    kind=v.kind,
                    label=Path(c.root).name or c.root,
                    member_count=c.member_count,
                    opaque=v.opaque,
                    confidence=_CONF.get(v.confidence, Confidence.MEDIUM),
                    reason=v.reason,
                    judged_by="specialist",
                )
            )
        else:  # no verdict → the deterministic auto flag decides (fallback / --no-llm)
            records.append(
                OpaqueSubtreeRecord(
                    root=c.root,
                    kind=c.kind_guess,
                    label=Path(c.root).name or c.root,
                    member_count=c.member_count,
                    opaque=c.root in auto_roots,
                    confidence=Confidence.MEDIUM,
                    reason=f"{c.kind_guess}: {c.member_count}/{c.total_members} member(s)",
                    judged_by="deterministic",
                )
            )
    kb.opaque_subtrees = records
    opaque = [r for r in records if r.opaque]
    for r in opaque:
        kb.findings.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=(
                    f"opaque dependency ({r.kind}): {r.label} — {r.member_count} file(s); provision "
                    "in the VM, not analysed as artwork"
                ),
                detail={
                    "opaque_subtree": r.root,
                    "kind": r.kind,
                    "member_count": r.member_count,
                    "judged_by": r.judged_by,
                    "reason": r.reason,
                },
                evidence=r.reason or f"scoping ({r.judged_by})",
                source_tool=f"scoping ({r.judged_by})",
                target_path=r.root,
            )
        )
    if opaque:
        by = "specialist" if any(r.judged_by == "specialist" for r in opaque) else "deterministic"
        kb.phase_trace.append(
            f"scoping: {len(opaque)} opaque subtree(s) collapsed [{by}] "
            f"({', '.join(r.root for r in opaque)})"
        )
    if kb.entry_point is not None and _under_any_root(
        kb.entry_point.path, [r.root for r in opaque]
    ):
        kb.phase_trace.append(
            f"scoping: WARNING entry point '{kb.entry_point.path}' is inside an opaque dependency "
            "(likely a bundled demo/sample, not the artwork) — flag for researcher review"
        )


def _sample_members(members: list[str], cap: int) -> tuple[list[str], int]:
    """Cap the static-1 member list, returning (kept, skipped_count).

    The cheap deterministic pass runs over EVERY member (DESIGN §3.1: "Siegfried over every file")
    — but a pathological huge tree is sampled to ``cap`` so cost stays bounded. We keep a
    deterministic, evenly-strided sample (so the breadth is preserved across the tree, not just the
    first N) and LOG what was skipped — never a silent truncation (STRUCTURAL_LOOP.md §3).
    """
    if cap <= 0 or len(members) <= cap:
        return members, 0
    ordered = sorted(members)
    stride = len(ordered) / cap
    kept = [ordered[int(i * stride)] for i in range(cap)]
    return kept, len(ordered) - len(kept)


# ---------------------------------------------------------------------------
# Deterministic gates / breakers (the static rounds are the external verifier — DESIGN §3.4)
# ---------------------------------------------------------------------------


def deterministic_done_gate(kb: IntakeReport) -> bool:
    """DONE requires DETERMINISTIC corroboration + GRAPH COMPLETENESS (STRUCTURAL_LOOP.md §5):

    1. the entry point was resolved by a header/manifest (authority = deterministic), AND
    2. the dependency graph is closed (no 'open' edges; 'requires-execution' counts as flagged), AND
    3. every important node has been read deeply (or there are none), AND
    4. network edges are resolved-or-flagged.
    """
    ep = kb.entry_point
    entry_resolved = ep is not None and ep.authority == Authority.DETERMINISTIC
    deps = kb.layers.guest.dependency_graph
    graph_closed = all(d.status in ("closed", "requires-execution") for d in deps)
    graph = kb.run_graph
    important_read = all(n.deep_read or n.id.startswith("__") for n in graph.important_nodes())
    net_ok = network_edges_resolved_or_flagged(graph)
    return entry_resolved and graph_closed and important_read and net_ok


def kb_unchanged(before: int, after: int) -> bool:
    """No-progress circuit-breaker (DESIGN §3.3): true when a full round changed nothing."""
    return before == after


#: Circle-check answer parsing: GO-words win over STOP-words (so "no problem, keep going" continues).
#: An empty / ambiguous answer defaults to CONTINUE — we NEVER stop-by-default (the goal is to solve
#: the work; only an explicit researcher "stop" ends it early).
_GO_WORDS = frozenset({"go", "keep", "continue", "yes", "proceed", "more", "deeper", "further", "on"})
_STOP_WORDS = frozenset({"stop", "halt", "enough", "abort", "quit", "finalize", "cease", "no", "done"})


def _researcher_stops(answer: str | None) -> bool:
    """Interpret a circle-check reply. Default CONTINUE (never kill): only an explicit stop ends it."""
    toks = set(re.findall(r"[a-z]+", (answer or "").lower()))
    if toks & _GO_WORDS:
        return False
    return bool(toks & _STOP_WORDS)


def _progress_summary(kb: IntakeReport, session: int) -> str:
    """A compact 'are we circling?' snapshot for the researcher circle-check."""
    inv = kb.investigation
    unknowns = len(inv.unknowns) if inv is not None else 0
    net = sum(1 for n in kb.run_graph.nodes if n.role is NodeRole.NETWORK)
    return (
        f"session {session}: {len(kb.findings)} finding(s), {len(kb.run_graph.nodes)} graph node(s) "
        f"({net} endpoint), {unknowns} open unknown(s)"
    )


# ---------------------------------------------------------------------------
# Finding accretion (findings attach to nodes — dedup, STRUCTURAL_LOOP.md)
# ---------------------------------------------------------------------------


def _finding_key(f: Finding) -> tuple[str, str, str, str]:
    """A content key for a Finding so a node accretes a fact ONCE (never re-emitted per round)."""
    return (f.kind, f.layer.value, f.summary, f.target_path or "")


def _add_findings(kb: IntakeReport, new: list[Finding]) -> int:
    """Fold ``new`` findings into ``kb`` with content-dedup; return how many were actually added.

    This is the per-round duplication collapse (native-GL-exe emitted ~54 near-duplicates): a fact
    already present (same kind/layer/summary/target) is dropped instead of re-appended.
    """
    seen = {_finding_key(f) for f in kb.findings}
    added = 0
    dropped = 0
    for f in new:
        key = _finding_key(f)
        if key in seen:
            continue
        if 0 < _DEFAULT_MAX_FINDINGS <= len(kb.findings):
            dropped += 1
            continue  # backstop: a vendored-dependency decompile tree must not bloat the KB
        seen.add(key)
        kb.findings.append(f)
        added += 1
    if dropped:
        # No silent truncation (coverage doctrine): flag the cap ONCE per KB so synthesis/readers
        # know facts were shed. The trace note is idempotent — re-runs don't re-append.
        note = f"findings: capped at {_DEFAULT_MAX_FINDINGS} (dropped {dropped}+ beyond the backstop)"
        if not any(t.startswith("findings: capped at") for t in kb.phase_trace):
            kb.phase_trace.append(note)
        _log.warning("finding cap: dropped %d finding(s) beyond %d", dropped, _DEFAULT_MAX_FINDINGS)
    return added


# ---------------------------------------------------------------------------
# Static rounds — run registered tools over the workspace, accumulate (deduped) Findings
# ---------------------------------------------------------------------------


#: Static tools that MUTATE the workspace (extract files) — NOT safe to run concurrently; every other
#: phase tool is a read-only ``file -> findings`` pure call and parallelises across members.
_SEQUENTIAL_STATIC_TOOLS = frozenset({"unpack"})


def _static_workers(configured: int) -> int:
    """Resolve the static-scan worker count: ``configured`` if positive, else auto (min(32, cpu*2)).
    IO-bound tools (subprocess siegfried, HTTP Tika side-car) benefit from more threads than cores."""
    if configured and configured > 0:
        return configured
    return min(32, (os.cpu_count() or 4) * 2)


def _run_static_one(spec: object, workspace: Path, target: str, kb: IntakeReport) -> list[Finding]:
    """Run ONE (tool, target) unit → its findings (never raises; a bad member yields []). Pure over
    the workspace (reads the file, reads ``kb`` for context) so it is safe to run in a worker thread —
    the MERGE into ``kb`` (``_add_findings``: dedup + cap) stays on the caller thread, deterministic."""
    tpath = Path(target)
    abspath = str(workspace / target) if not tpath.is_absolute() else target
    try:
        return list(spec(abspath, kb))  # type: ignore[operator]
    except Exception as exc:  # isolate — one bad member never kills the round (DESIGN §3.3)
        kb.phase_trace.append(f"static: tool {getattr(spec, 'name', '?')} failed on {target}: {exc}")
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
        applicable = [t for t in targets if not handles or Path(t).suffix.lower() in handles]
        if not applicable:
            continue
        sequential = (
            workers == 1 or len(applicable) < 2 or getattr(spec, "name", "") in _SEQUENTIAL_STATIC_TOOLS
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
            futs = {pool.submit(_run_static_one, spec, workspace, t, kb): i for i, t in enumerate(applicable)}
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


def _unpacked_root(workspace: Path) -> Path:
    """The member root: the single ``*.unpacked/`` subtree if present, else the workspace itself."""
    roots = sorted(p for p in workspace.glob("*.unpacked") if p.is_dir())
    return roots[0] if roots else workspace


def _unpacked_members(workspace: Path) -> list[str]:
    """Member ids = POSIX paths relative to the ``*.unpacked/`` root (the entry-point tool's frame).

    Drops OS/FS cruft + our own outputs (:func:`is_cruft_member`) so they never become analysis
    targets / graph nodes."""
    base = _unpacked_root(workspace)
    if not base.exists():
        return []
    return [
        rel
        for f in base.rglob("*")
        if f.is_file() and not is_cruft_member(rel := f.relative_to(base).as_posix())
    ]


def _member_target(workspace: Path, rel: str) -> str:
    """ABSOLUTE path of an unpacked member ``rel`` (so ``_run_static_tools`` never re-prefixes it).

    Usually ``rel`` is a path relative to the unpacked root. But a deterministic entry point can be
    recorded as a BARE basename (e.g. ``launcher.jar`` for a jar nested at ``work/launcher.jar``);
    a literal join then points at a non-existent file and the deep-readers see nothing. So when the
    direct join is missing we fall back to a single basename match under the unpacked tree — the
    deep-read then operates on the REAL member (the shallowest match, deterministic).
    """
    root = _unpacked_root(workspace)
    direct = (root / rel).resolve()
    if direct.exists() or "/" in rel or "\\" in rel:
        return str(direct)
    base = Path(rel).name
    matches = sorted(
        (p for p in root.rglob(base) if p.is_file()),
        key=lambda p: (len(p.relative_to(root).parts), str(p)),
    )
    return str(matches[0].resolve()) if matches else str(direct)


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
    for _ in range(max_rounds):
        pending = [
            f
            for f in root.rglob("*")
            if f.is_file()
            and f.suffix.lower() in _NESTED_ARCHIVE_EXTS
            and str(f) not in attempted
            and not (f.parent / f"{f.name}.unpacked").is_dir()
        ]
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
    (entry_point / binary_parse / siegfried / detect_runtime) over the UNPACKED members so the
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
        members = [m for m in members if not _under_any_root(m, roots)]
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


# ---------------------------------------------------------------------------
# Build-graph + deep-read phases (NEW — STRUCTURAL_LOOP.md steps 2 + 4)
# ---------------------------------------------------------------------------


def _member_is_text(kb: IntakeReport, rel: str) -> bool | None:
    """Whether member ``rel`` is TEXT per the deterministic format-ID (magika ``is_text``).

    Routing key for the type-routed quick pass (STRUCTURAL_LOOP.md §4): magika labels text vs
    binary deterministically. Returns ``True``/``False`` when a ``content-type`` finding carries
    ``is_text``, else ``None`` (unknown — no magika finding for this member).
    """
    for f in kb.findings:
        if f.kind != "content-type" or f.target_path is None:
            continue
        if Path(f.target_path).name == Path(rel).name or f.target_path.endswith(rel):
            val = f.detail.get("is_text")
            if isinstance(val, bool):
                return val
    return None


def _text_members(kb: IntakeReport, members: list[str]) -> list[str]:
    """The subset of ``members`` the deterministic format-ID marks TEXT/readable (magika is_text)."""
    return [m for m in members if _member_is_text(kb, m) is True]


async def _quick_pass_phase(
    kb: IntakeReport, workspace: Path, members: list[str], *, reasoner: Reasoner, cap: int
) -> int:
    """Type-routed quick pass over ALL members (STRUCTURAL_LOOP.md §4).

    Routes by the DETERMINISTIC format-ID (magika text vs binary):
      * TEXT/readable members  -> a FAST-tier LLM quick-read (``Reasoner.classify``) extracting
        semantics/references/URLs/runtime+intent hints -> Findings;
      * BINARY members          -> already handled by the cheap ``binary_parse`` in static-1; NOT
        sent to the LLM.

    Degrades GRACEFULLY: any Reasoner failure (no model, side-car down) is isolated per-member and
    logged — the deterministic pipeline NEVER crashes, and the ``--no-llm`` StubReasoner simply
    returns nothing here (the all-files static pass already carried the broad deterministic facts).
    """
    text = _text_members(kb, members)
    # Skip machine-GENERATED / minified files (Linguist generated.rb heuristics) — a shipped minified
    # lib / transpiled bundle / lockfile is not the artist's hand, so classifying it wastes the fast
    # tier and pollutes the KB. A per-file signal (domain.scoping.is_generated_file), read-bounded.
    kept: list[str] = []
    skipped_generated = 0
    for rel in text:
        try:
            sample = Path(_member_target(workspace, rel)).read_bytes()[:4096]
        except OSError:
            sample = b""
        if is_generated_file(rel, sample):
            skipped_generated += 1
        else:
            kept.append(rel)
    text = kept
    if skipped_generated:
        kb.phase_trace.append(
            f"quick-pass: skipped {skipped_generated} generated/minified file(s) (Linguist heuristics)"
        )
    if cap > 0:
        text = sorted(text)[:cap]
    if not text:
        kb.phase_trace.append("quick-pass: 0 text member(s) routed to the fast tier")
        return 0
    added = 0
    failures = 0
    for rel in text:
        abspath = _member_target(workspace, rel)
        try:
            added += _add_findings(kb, await reasoner.classify(abspath, kb))
        except (
            Exception
        ) as exc:  # graceful degradation — the LLM path must never crash the pipeline
            failures += 1
            kb.phase_trace.append(f"quick-pass: classify failed on {rel}: {exc}")
    kb.phase_trace.append(
        f"quick-pass: {len(text)} text member(s) -> fast tier, {added} new finding(s)"
        + (f", {failures} failed (degraded)" if failures else "")
    )
    return added


def _build_graph_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    node_budget: int = _DEFAULT_GRAPH_NODE_BUDGET,
    network_budget: int = _DEFAULT_NETWORK_BUDGET,
) -> None:
    """Build (or rebuild) the RunGraph from the accumulated KB + workspace (STRUCTURAL_LOOP.md §2).

    Idempotent — the deterministic builder dedups nodes/edges, so re-running each round is safe.
    Preserves ``deep_read``/``important`` flags already set on surviving nodes. ``node_budget`` bounds
    member seeding (vendored runtimes are collapsed to opaque nodes first — see domain.scoping).
    """
    prior = {n.id: (n.deep_read, n.important) for n in kb.run_graph.nodes}
    # The graph build is deterministic but still reads member bytes and runs URL/host
    # hygiene over binary-garbage strings; an unexpected raise here must NOT crash the
    # whole pipeline and trigger queue task-retries (same doctrine as think/reflect).
    # Degrade to "keep the prior graph" + a trace note instead.
    try:
        graph = build_run_graph(
            kb, workspace, node_budget=node_budget, network_budget=network_budget
        )
    except Exception as exc:
        kb.phase_trace.append(f"build-graph: FAILED ({exc}) — kept prior graph")
        return
    for n in graph.nodes:
        was = prior.get(n.id)
        if was is not None:
            n.deep_read = n.deep_read or was[0]
            n.important = n.important or was[1]
    kb.run_graph = graph
    orphans = sum(1 for n in graph.nodes if n.detail.get("orphan"))
    kb.phase_trace.append(
        f"build-graph: {len(graph.nodes)} node(s), {len(graph.edges)} edge(s), "
        f"{len(graph.important_nodes())} important"
        + (f", {orphans} orphan member(s) (entry-unreachable)" if orphans else "")
    )


def _dispatch_phase(
    kb: IntakeReport,
    job: Job,
    workspace: Path,
    members: list[str],
    *,
    dispatcher: RuntimeDispatcher | None,
) -> int:
    """Runtime-module dispatch over the whole bundle (``runtime-modules-design.md`` §2-3).

    DECLARED runtime (``job.context.runtime`` / a KB description) routes straight to the module(s);
    else detection over every member loads ALL matching modules and composes their payloads. The
    dispatcher returns finished Findings (runtime / suggestion / fidelity / dead-link) which fold
    into the KB (deduped) and re-enter the next build-graph + projection. Skipped (a no-op, never a
    crash) when no dispatcher is injected — the deterministic detect_runtime tool still ran.
    """
    if dispatcher is None:
        kb.phase_trace.append(
            "dispatch: no runtime dispatcher injected — skipped (detect_runtime ran)"
        )
        return 0
    targets = [(rel, _member_target(workspace, rel)) for rel in members]
    declared = job.context.runtime
    try:
        new = dispatcher(targets, kb, declared=declared)
    except Exception as exc:  # graceful degradation — dispatch must never crash the pipeline
        kb.phase_trace.append(f"dispatch: FAILED ({exc}) — degraded; detect_runtime findings stand")
        return 0
    added = _add_findings(kb, new)
    module_ids = sorted({str(f.detail.get("module_id")) for f in new if f.kind == "runtime"})
    kb.phase_trace.append(
        f"dispatch: {len(module_ids)} module(s) {module_ids} "
        f"(declared={declared or '-'}), {added} new finding(s)"
    )
    return added


#: Graph roles that are the artwork's OWN binaries (decompile candidates) vs imported system libs.
_OWN_BINARY_ROLES = (NodeRole.ENTRY, NodeRole.BINARY)

#: Runtime-specific decompilable CONTAINER extensions (Director casts, Java/Flash bundles) — these
#: are the RuntimeDeepReader's real targets even when the graph roles them ASSET/DATA (a ``.dir`` is
#: not a PE so it is not a BINARY node, but ProjectorRays IS its right deep-reader). A node with one
#: of these extensions routes to the ``DeepReader`` (the router dispatches to ProjectorRays/JADX/…).
_DECOMPILE_EXTS = frozenset({".dir", ".dcr", ".dxr", ".cst", ".cxt", ".jar", ".class", ".swf"})


def _routes_to_deep_reader(node_id: str, role: NodeRole) -> bool:
    """Whether a node is a deep-READER (decompile) target: an OWN binary OR a runtime container."""
    if role in _OWN_BINARY_ROLES:
        return True
    return Path(node_id).suffix.lower() in _DECOMPILE_EXTS


async def _deep_read_phase(
    kb: IntakeReport, workspace: Path, *, deep_reader: DeepReader | None = None
) -> int:
    """Type-routed deep-read over the top-N important, not-yet-read nodes (STRUCTURAL_LOOP.md §4-5).

    Routes each node by its deterministic role:
      * TEXT / config / data  -> the registered phase-2 deep tools (``deep_text``: full-content
        URL/endpoint + reference extraction);
      * OWN BINARY (``entry``/``binary``, NOT system ``dll``/``runtime``) -> the ``DeepReader``
        (pyghidra-mcp decompile -> strings/imports/referenced-resources). System libraries are
        NEVER decompiled (the graph distinguishes them by role). If the side-car is absent the
        DeepReader degrades to a flagged note — it does NOT crash (charter guard).

    Returns the number of NEW findings produced. Marks each read node ``deep_read`` (dedup — a node
    is deep-read once). Findings re-enter the next build-graph as imports/reads/connects edges.
    """
    targets = deep_read_targets(kb.run_graph, _DEEP_READ_TOP_N)
    if not targets:
        return 0
    added = 0
    binaries_read = 0
    for node_id in targets:
        # network nodes are endpoints, not files — nothing to read from disk. Guard by ROLE, not by
        # an ``http`` id prefix: scheme-less network ids (``example.com``, ``192.168.122.1`` — see
        # graph._add_network_edges) rank ahead of binaries and would otherwise fall through to a
        # file deep-read on a nonexistent path and eat top-N slots.
        node = kb.run_graph.get(node_id)
        if node is None or node.role is NodeRole.NETWORK or node.id.startswith("__"):
            if node is not None:
                node.deep_read = True
            continue
        abspath = _member_target(workspace, node_id)
        if _routes_to_deep_reader(node_id, node.role) and deep_reader is not None:
            # OWN binary / runtime container -> the routed DeepReader (Ghidra/ProjectorRays/JADX);
            # degrades to a flagged note when the side-car is absent (charter guard).
            try:
                added += _add_findings(kb, await deep_reader.deep_read_binary(abspath, kb))
            except Exception as exc:  # belt-and-braces: the deep-reader must never crash the loop
                kb.phase_trace.append(f"deep-read: binary deep-read failed on {node_id}: {exc}")
            binaries_read += 1
        else:
            # text / config / data -> the registered deterministic deep tools (deep_text).
            added += _run_static_tools(kb, workspace, phase=2, targets=[abspath])
        node.deep_read = True
    suffix = (
        f" ({binaries_read} binary via {'side-car' if deep_reader and deep_reader.available else 'flagged-note'})"
        if binaries_read
        else ""
    )
    kb.phase_trace.append(f"deep-read: {len(targets)} node(s), {added} new finding(s){suffix}")
    return added


# ---------------------------------------------------------------------------
# The pipeline (agentic-investigation-design.md: static core → run graph → analyst sessions)
# ---------------------------------------------------------------------------


#: Default analyst sessions per work (config: ``Settings.investigate.max_sessions``).
_DEFAULT_MAX_SESSIONS = 3


def _evidence_workspace(workspace: Path, reports_dir: str | None) -> Workspace:
    """Assemble the investigator's labeled evidence roots from the Storage layout.

    ``unpacked`` = the job workspace (members + nested ``*.unpacked`` trees). ``analysis`` = the
    reports dir, where the deep readers persist decompiled output (``analysis/<runtime>/<key>/``
    on a drive — see ``reason._analysis_root``). On a local-storage layout the reports dir nests
    INSIDE the workspace; the duplicate root is skipped (the jail covers it either way).
    """
    ws = workspace.resolve()
    # Descend into the single ``*.unpacked/`` subtree exactly like ``build_run_graph`` (``_unpacked_root``)
    # so the analyst's node ids (workspace-relative) MATCH the deterministic graph's member ids. Without
    # this, the cartographer overlay builds a disconnected shadow graph (ids prefixed ``<bundle>.unpacked/``)
    # that never merges with the member nodes — every traced edge lands on a duplicate node and the real
    # members stay orphan. (Found by the Java-QuickTime blind test: 38/46 orphan despite a fully-traced flow.)
    member_root = _unpacked_root(ws) or ws
    roots = [WorkspaceRoot(label="unpacked", path=str(member_root))]
    if reports_dir:
        rp = Path(reports_dir).resolve()
        # analysis is a sibling of the .unpacked tree — add it as its own root (it is no longer covered
        # by the descended member root, so the jail must include it explicitly for decompiled output).
        if rp.is_dir() and rp != member_root and not rp.is_relative_to(member_root):
            roots.append(WorkspaceRoot(label="analysis", path=str(rp)))
    return Workspace(roots=roots)


def _endpoint_host(url: str) -> str:
    """The bare host of an endpoint string, for grouping ('http://www.x.org/a' → 'www.x.org')."""
    s = str(url).strip()
    s = s.split("://", 1)[-1]
    return s.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0] or s[:40]


class _ScopeSummary(TypedDict):
    hosts: int
    text: str


def _network_scope_summary(endpoints: list[NetworkEndpoint]) -> _ScopeSummary:
    """A digestible 'proper amount' for the researcher: endpoints grouped BY HOST (count + a few
    examples), most-populous first — not a raw dump of hundreds of URLs."""
    groups: dict[str, list[str]] = {}
    for e in endpoints:
        groups.setdefault(_endpoint_host(getattr(e, "url", "")), []).append(getattr(e, "url", ""))
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    lines = []
    for host, urls in ordered[:20]:
        examples = ", ".join(u for u in urls[:2])
        more = f" (+{len(urls) - 2} more)" if len(urls) > 2 else ""
        lines.append(f"  {host} — {len(urls)} endpoint(s): {examples}{more}")
    if len(ordered) > 20:
        lines.append(f"  … +{len(ordered) - 20} more host(s)")
    return {"hosts": len(groups), "text": "\n".join(lines)}


def _runtime_provisioning_hosts(kb: IntakeReport) -> set[str]:
    """Hosts the DETECTED runtime phones home to (catalog ``known_endpoints``, ``origin=runtime``) — a
    runtime auto-downloading its OWN components (Director Xtras, Shockwave CABs), never the artwork
    reaching out. Catalog-driven and keyed to what was actually detected — never hardcoded to a vendor."""
    hosts: set[str] = set()
    for f in kb.findings:
        d = f.detail
        if isinstance(d, dict) and str(d.get("origin", "")).strip().lower() == "runtime":
            host = _endpoint_host(str(d.get("url", "")))
            if host:
                hosts.add(host.lower())
    return hosts


def _network_scope_gate(
    kb: IntakeReport, *, threshold: int, ask: Callable[[str], str | None] | None
) -> None:
    """When more DISTINCT network endpoints are mined than the automated system should try to judge,
    STOP auto-evaluating and hand the scoping decision to the RESEARCHER (marc's rule: choosing which
    of hundreds of URLs are artwork-essential is not an automated call). Records every endpoint in the
    layer (extraction stays complete), flags the run, and — if a researcher is reachable (blocking
    ``ask``) — asks them to scope with a proper grouped summary. Headless: no ask, so it stays
    unscoped → the analyst records but does NOT auto-resolve (honest partial). Idempotent.

    RUNTIME-endpoint discount: a runtime provisioning its own components (catalog ``known_endpoints``,
    origin=runtime — e.g. the Director Xtras auto-download host) is NOT an artwork endpoint to scope, so
    it does NOT count toward the threshold. Otherwise a handful of runtime download URLs would trip the
    gate and suppress characterisation of the ONE genuine backend the work reaches (the Subfusion case:
    9 Macromedia Xtras URLs pushing 3 real endpoints past the cap)."""
    if threshold <= 0 or kb.network_scope_required:
        return
    all_eps = kb.layers.network.endpoints
    runtime_hosts = _runtime_provisioning_hosts(kb)

    def _is_runtime(e: NetworkEndpoint) -> bool:
        return (
            str(getattr(e, "origin", "")).strip().lower() == "runtime"
            or _endpoint_host(getattr(e, "url", "")).lower() in runtime_hosts
        )

    eps = [e for e in all_eps if not _is_runtime(e)]  # artwork-candidate endpoints only
    n = len(eps)
    discounted = len(all_eps) - n
    if n <= threshold:
        if discounted and n:
            kb.phase_trace.append(
                f"network-scope: {len(all_eps)} endpoint(s), {discounted} runtime-provisioning "
                f"discounted → {n} artwork endpoint(s) within the auto-eval cap ({threshold})"
            )
        return
    kb.network_scope_required = True
    summary = _network_scope_summary(eps)
    disc_note = f" ({discounted} runtime-provisioning discounted)" if discounted else ""
    kb.phase_trace.append(
        f"network-scope: {n} artwork endpoint(s){disc_note} across {summary['hosts']} host(s) exceed "
        f"the auto-eval threshold ({threshold}) — researcher scoping required (NOT auto-evaluated)"
    )
    detail: dict[str, object] = {
        "signal": "network-scope",
        "endpoint_count": n,
        "runtime_discounted": discounted,
        "host_count": summary["hosts"],
        "threshold": threshold,
    }
    if ask is not None:
        question = (
            f"This work reaches {n} distinct network endpoint(s) across {summary['hosts']} host(s) — "
            "too many for me to judge which are artwork-essential vs runtime/incidental. Which should "
            "I pursue (e.g. a host, a cluster, or 'none')?\n\n" + summary["text"]
        )
        answer = None
        with contextlib.suppress(Exception):
            answer = ask(question)
        if answer and str(answer).strip():
            kb.network_scoped = True
            detail["researcher_scope"] = str(answer).strip()[:500]
            kb.phase_trace.append("network-scope: researcher provided scoping guidance")
    kb.findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.NETWORK,
            summary=(
                f"{n} network endpoint(s) across {summary['hosts']} host(s) exceed the auto-eval "
                "threshold — a researcher must scope which are artwork-essential"
            ),
            evidence=summary["text"][:2000],
            source_tool="network-scope-gate",
            target_path="",
            detail=detail,
        )
    )


async def run_pipeline(
    job: Job,
    *,
    reasoner: Reasoner,
    storage: Storage,
    deep_reader: DeepReader | None = None,
    dispatcher: RuntimeDispatcher | None = None,
    member_cap: int = _DEFAULT_STATIC1_MEMBER_CAP,
    static_workers: int = 1,
    node_budget: int = _DEFAULT_GRAPH_NODE_BUDGET,
    network_budget: int = _DEFAULT_NETWORK_BUDGET,
    auto_network_cap: int = _DEFAULT_AUTO_NETWORK_CAP,
    progress: Progress | None = None,
    max_sessions: int = _DEFAULT_MAX_SESSIONS,
    ask_interval_s: int | None = None,
    cancel: Callable[[], bool] | None = None,
    ask: Callable[[str], str | None] | None = None,
    guidance: Callable[[], list[str]] | None = None,
    confirm_installer: Callable[[PreflightReport], bool] | None = None,
    on_preflight: Callable[[PreflightReport], None] | None = None,
    confirmed: bool = False,
) -> IntakeReport:
    """Run the pipeline and return the accumulated KB.

    Shape (agentic-investigation-design.md): intake → static core (incl. the quick-pass classify
    as cheap orientation) → run-graph build + deterministic deep-read → ANALYST SESSION LOOP →
    synthesis. The one-shot plan/reflect rounds, the ``opine_network`` keyhole judge and the
    separate graph-nav ``identify`` are retired — the investigator supersedes them.

    The analyst session loop is thin and DETERMINISTIC: run one investigation session; if the
    session died (partial) or self-reported an incomplete picture, AND wall-clock remains AND
    sessions < ``max_sessions``, start a new session seeded with the prior report (which rides
    ``kb.investigation`` into the next prompt). No other gating logic.

    The KB the loop accumulates IS the deliverable (DESIGN §3 continuity) — Phase 5 (artifact
    composition in ``autopsy.domain.kb`` / ``runbook``) promotes it, it is not re-derived here.

    ``deep_reader`` (optional) is the routed RE deep-reader; it also backs the investigator's
    ``deep_read`` tool. ``member_cap`` bounds the static-1 all-files pass (sampled + logged).
    ``ask_interval_s`` (optional) is the CIRCLE-CHECK interval: the loop runs until SOLVED/CONVERGED
    and, every interval, asks the researcher whether to keep going — it never time-caps or kills.
    """
    kb = IntakeReport(job_id=job.job_id, source=job.source, status=JobStatus.RUNNING)
    if progress is not None:
        # Every existing phase_trace append becomes a live progress event (zero-diff observation).
        kb.phase_trace = _ObservedTrace(kb.phase_trace, progress)
    workspace = Path(storage.workspace_path(job.job_id))

    # Phase 1 — deterministic ground truth (real; targets ALL unpacked members, sampled if huge).
    # Off the event loop: on a multi-GB bundle this pass is CPU-bound for many minutes, and a
    # starved loop can't service the queue's Redis sockets — the broker read times out and taskiq
    # kills the worker mid-job (observed: death at exactly socket_timeout into the pass).
    kb = await asyncio.to_thread(
        phase1_static,
        job,
        kb,
        storage,
        member_cap=member_cap,
        static_workers=_static_workers(static_workers),
        progress=progress,
    )
    members = _unpacked_members(workspace)

    # STEP 1.5 — preflight checkpoint (domain/preflight.py): if the upload looks like it bundles a
    # runtime installer alongside the art, ASK the researcher before spending the expensive analysis.
    # It never decides (an installer CAN be the artwork). Two shapes of "ask":
    #   * SYNCHRONOUS (CLI) — ``confirm_installer`` is a blocking yes/no prompt, answered inline.
    #   * ASYNC (job/web/drive) — ``on_preflight`` persists the report and, when it needs a decision
    #     and ``confirmed`` is not yet set, the pipeline PAUSES: it returns early with status
    #     AWAITING_CONFIRMATION so the researcher can confirm out-of-band and the job resume
    #     (``confirmed=True``) reuses this already-unpacked workspace.
    # No callback of either kind → skip the checkpoint (back-compat: existing callers run unchanged).
    if confirm_installer is not None or on_preflight is not None:
        pf = preflight(kb, members)
        if on_preflight is not None:
            with contextlib.suppress(Exception):  # persistence must never fail the analysis
                on_preflight(pf)
        if pf.needs_confirmation and not confirmed:
            proceed = confirm_installer(pf) if confirm_installer is not None else False
            if not proceed:
                installer_note = (
                    f"{len(pf.installers)} installer item(s), "
                    f"{pf.installer_members}/{pf.total_members} members under installer subtrees"
                )
                if confirm_installer is not None:
                    # Synchronous decline (CLI): a terminal stop with the note (unchanged behaviour).
                    kb.verdict = (
                        "preflight: analysis not run — awaiting confirmation (possible bundled runtime)"
                    )
                    kb.phase_trace.append(
                        f"preflight: STOPPED — {installer_note}; researcher did not confirm"
                    )
                    return kb
                # Async pause: rest at AWAITING_CONFIRMATION until confirm/cancel comes in.
                kb.status = JobStatus.AWAITING_CONFIRMATION
                kb.verdict = "preflight: awaiting researcher confirmation (possible bundled runtime)"
                kb.phase_trace.append(
                    f"preflight: PAUSED — {installer_note}; awaiting researcher confirmation"
                )
                return kb

    # SCOPING — resolve OPAQUE dependency subtrees (the scoping specialist judges; the deterministic
    # detector is the fallback) BEFORE the graph is built, so a bundled runtime never explodes it.
    # The resolved-opaque members are dropped from quick-pass + dispatch too (not artwork logic).
    await _scope_phase(kb, workspace, reasoner=reasoner, cancel=cancel)
    opaque_roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    if opaque_roots:
        members = [m for m in members if not _under_any_root(m, opaque_roots)]

    # Type-routed quick pass (fast tier over TEXT members; binaries already parsed) — STRUCTURAL §4.
    await _quick_pass_phase(kb, workspace, members, reasoner=reasoner, cap=_QUICK_PASS_CAP)

    # Runtime-module dispatch (declared → module(s); else detect → compose) — runtime-modules §2-3.
    _dispatch_phase(kb, job, workspace, members, dispatcher=dispatcher)

    # Phase 2 — build the run graph (deterministic) + first deep-read over what it makes important.
    _build_graph_phase(kb, workspace, node_budget=node_budget, network_budget=network_budget)
    await _deep_read_phase(kb, workspace, deep_reader=deep_reader)
    _build_graph_phase(kb, workspace, node_budget=node_budget, network_budget=network_budget)  # re-build so deep-read endpoints/refs become graph nodes

    project(kb)  # first synthesis so the layers are populated even on a 0-AI fallback

    # Network-scope gate: if too many endpoints were mined for the automated system to judge, hand
    # the scoping to the researcher (blocking ask) BEFORE the analyst tries — headless it flags +
    # records without auto-resolving. Runs after the first projection populates the network layer.
    _network_scope_gate(kb, threshold=auto_network_cap, ask=ask)

    # ANALYST SESSION LOOP (guarded): the investigator maps the work's crucial parts over the
    # evidence workspace — identification, component map, network-endpoint judgment, unknowns,
    # deliberately-unexplored — in ONE agentic session per iteration. Its endpoint findings merge
    # into the KB exactly like the old opine_network results did; the report rides
    # ``kb.investigation`` (and thus the KB digest) so the NEXT session extends instead of
    # restarting blind. Like every LLM seam it must never crash the pipeline: a raise degrades to
    # a trace line and the deterministic evidence stands. The entry-point proposal is llm-fallback
    # authority — it never overrides a deterministic header (_apply_entry_point precedence).
    ews = _evidence_workspace(workspace, storage.reports_path(job.job_id))
    # Progress heartbeat for the researcher (the analyst runs with NO caps — see the design). The
    # emit is guarded; a broken sink never fails the analysis.
    def _analyst_activity(msg: str) -> None:
        if progress is not None:
            with contextlib.suppress(Exception):
                progress.emit("investigate", msg)

    # Run until the work is SOLVED (analyst ``complete``) or CONVERGED (a session adds no new
    # knowledge). There is NO time/cost cap — the goal is to figure the work out (GWDG compute is
    # free). The only interruption is a CIRCLE-CHECK: every ``ask_interval_s`` of runtime we ASK the
    # researcher whether to keep going (loops happen) — never a silent kill; a blocked ask just stalls
    # (idle, free). Headless (no ask) relies on convergence alone. ``max_sessions`` is a high runaway
    # ceiling (flaky-model insurance), not a normal bound.
    prev_fp = kb.fingerprint()
    last_ask = time.monotonic()
    low_yield = 0  # consecutive sessions with < _DIMINISHING_MIN net-new findings (headless stop)
    headless = ask is None  # no ask channel at all → headless from the start; else set at circle-check
    for session in range(1, max(1, max_sessions) + 1):
        if cancel is not None and cancel():
            kb.phase_trace.append(f"investigate: cancelled by researcher before session {session}")
            break
        kb.budgets.rounds_used = session
        try:
            report = await reasoner.investigate(
                kb,
                ews,
                deep_reader=deep_reader,
                on_activity=_analyst_activity,
                cancel=cancel,
                ask=ask,
                guidance=guidance,
            )
        except Exception as exc:  # belt-and-braces — the LLM path must never crash the pipeline
            kb.phase_trace.append(
                f"investigate: session {session} FAILED ({exc}) — degraded "
                "(deterministic evidence stands)"
            )
            continue
        kb.investigation = report
        _apply_entry_point(kb, report)
        _apply_entry_point_finding(kb)
        added = _add_findings(kb, report.findings)
        kb.phase_trace.append(report.note or f"investigate: session {session} — {added} finding(s)")
        # The session's extraction tools (unpack/deep_read) may have grown the tree; re-graph +
        # re-project so its endpoints/components reach the manifest layers + behavior map.
        _build_graph_phase(kb, workspace, node_budget=node_budget, network_budget=network_budget)
        project(kb)
        # SOLVED — the analyst declared the picture complete.
        if report.complete and not report.partial:
            kb.phase_trace.append(f"investigate: complete after {session} session(s)")
            break
        # FAIL FAST — the session died on a PERMANENT error (400/401/403: bad request / auth). Retrying
        # more sessions sends the identical request for the identical failure; stop now (deterministic
        # evidence + this partial stand). Transient deaths (429/5xx) fall through to normal retry.
        died = str((report.grounding or {}).get("died", ""))
        if report.partial and _PERMANENT_HTTP_RE.search(died):
            kb.phase_trace.append(
                f"investigate: session {session} died on a permanent error — model unusable, "
                f"stopping without retry ({died[:80]})"
            )
            break
        # CONVERGED — a full session added no new knowledge (diminishing returns). This is the
        # headless terminator + the natural end of a genuine circle that stops producing.
        new_fp = kb.fingerprint()
        if kb_unchanged(prev_fp, new_fp):
            kb.phase_trace.append(
                f"investigate: converged after {session} session(s) — no new knowledge"
            )
            break
        prev_fp = new_fp
        # Diminishing-returns tracking: a churning session re-finds the same facts → few NET-NEW.
        low_yield = low_yield + 1 if added < _DIMINISHING_MIN else 0
        # CIRCLE-CHECK — every ask interval, ask the researcher whether to keep going (never kill).
        # A blocked ask stalls (free). An ANSWER means a researcher is engaged (interactive): they
        # govern the stop, and a 'keep going' resets diminishing-returns. NO answer within the wait =
        # HEADLESS → the diminishing-returns terminator below is armed.
        if ask is not None and ask_interval_s and (time.monotonic() - last_ask) >= ask_interval_s:
            last_ask = time.monotonic()
            answer = None
            with contextlib.suppress(Exception):
                answer = ask(
                    f"Still investigating — {_progress_summary(kb, session)}. It hasn't converged "
                    "yet. Keep going, or are we circling? (No cost — reply 'stop' to finalize now, "
                    "otherwise I keep going.)"
                )
            if answer and answer.strip():  # a researcher is engaged (interactive)
                headless = False
                if _researcher_stops(answer):
                    kb.phase_trace.append(
                        f"investigate: researcher stopped the circle-check after {session} session(s)"
                    )
                    break
                low_yield = 0  # they said keep going → don't auto-stop on diminishing returns
            else:
                headless = True  # unanswered circle-check → no researcher watching
        # HEADLESS diminishing-returns convergence — ONLY when no researcher is answering (marc). An
        # engaged researcher governs the stop; this catches the churn the exact-zero kb_unchanged misses.
        if headless and low_yield >= _DIMINISHING_STREAK:
            kb.phase_trace.append(
                f"investigate: converged after {session} session(s) — diminishing returns "
                f"(< {_DIMINISHING_MIN} net-new/session x{low_yield}, headless)"
            )
            break
    else:
        kb.phase_trace.append(
            f"investigate: session ceiling ({max_sessions}) reached — stopping (runaway backstop)"
        )

    # STRUCTURAL CARTOGRAPHER — the dedicated end-of-investigation pass that turns the thin
    # deterministic skeleton (which for a decompiled work is just archive containment) into the real
    # RUN GRAPH: the analyst, now knowing the whole picture, lays the traced execution + data flow
    # (launches/loads/reads/calls/reaches) over it, grounded + no-caps + detail-preserving. Guarded
    # like every LLM seam — a failure keeps the skeleton (the graph only ever gains grounded detail).
    if cancel is None or not cancel():
        try:
            refined = await reasoner.refine_graph(
                kb, ews, on_activity=_analyst_activity, cancel=cancel
            )
            before = len(kb.run_graph.edges) if kb.run_graph else 0
            # The overlay adds edges (traced flow) → recompute reachability so orphan flags reflect the
            # merged graph, not the pre-overlay skeleton (a member the analyst connected is no longer an
            # orphan). Node ids now share the deterministic namespace (see _evidence_workspace), so the
            # overlay edges actually land on the member nodes.
            remark_reachability(refined)
            kb.run_graph = refined
            orphans = sum(1 for n in refined.nodes if n.detail.get("orphan"))
            kb.phase_trace.append(
                f"refine-graph: {len(refined.nodes)} node(s), {len(refined.edges)} edge(s) "
                f"(was {before} edge(s)), {orphans} orphan(s) after overlay"
            )
        except Exception as exc:  # belt-and-braces — the flow overlay must never crash the pipeline
            kb.phase_trace.append(f"refine-graph: FAILED ({exc}) — skeleton kept")

    # CHARACTERISATION EVAL — the independent reflexion grade over every revival contract the analyst
    # recorded (the EVAL half of the actionable-unknown loop). A fresh grounded judge checks each
    # characterisation against its OWN bundled source — convergence/divergence/absence + a
    # cheapest-first escalation — so the analyst never marks its own homework. Guarded like every LLM
    # seam: a failure leaves the characterisations standing (ungraded).
    if cancel is None or not cancel():
        try:
            eval_findings = await reasoner.eval_characterizations(
                kb, ews, on_activity=_analyst_activity
            )
            graded = _add_findings(kb, eval_findings)
            if eval_findings:
                wrong = sum(1 for f in eval_findings if f.detail.get("verdict") == "wrong")
                unc = sum(1 for f in eval_findings if f.detail.get("verdict") == "uncertain")
                corr = sum(1 for f in eval_findings if f.detail.get("corrected"))
                esc = sum(
                    1
                    for f in eval_findings
                    if str(f.detail.get("escalate", "none")).lower() not in ("none", "")
                )
                kb.phase_trace.append(
                    f"eval: graded {len(eval_findings)} characterisation(s) — {wrong} wrong, "
                    f"{unc} uncertain, {corr} corrected (re-read), {esc} to escalate ({graded} recorded)"
                )
        except Exception as exc:  # the grade must never crash the pipeline
            kb.phase_trace.append(f"eval: FAILED ({exc}) — characterisations ungraded")

    # THE ARTIST'S HAND — harvest comments / provenance from the (now-decompiled) source for the
    # art-historian layer. Deterministic, bounded, guarded (never crashes the pipeline).
    try:
        from autopsy.domain.artist_hand import harvest_artist_hand

        notes = harvest_artist_hand(workspace, [r.root for r in kb.opaque_subtrees if r.opaque])
        _add_findings(kb, notes)
        if notes:
            kb.phase_trace.append(
                f"artist-hand: harvested {len(notes)} note(s) (comments / author / contact)"
            )
    except Exception as exc:  # belt-and-braces — the harvest must never sink the pipeline
        kb.phase_trace.append(f"artist-hand: harvest FAILED ({exc}) — skipped")

    project(kb)  # final synthesis on the best KB we have
    kb.behavior_map = build_behavior_map(kb)  # final: lift findings+graph -> semantic map
    if deterministic_done_gate(kb):
        kb.status = JobStatus.DONE
        kb.phase_trace.append(
            "done: gate PASS (entry resolved, deps closed, important nodes read, network flagged)"
        )
    else:
        kb.status = JobStatus.DONE_PARTIAL
        kb.phase_trace.append("done-partial: open questions remain (see unknowns/flags)")
    # Coverage ledger — an AUDITABLE partial (prior art: forensics/Coverity report analyzed-vs-skipped
    # so a partial is never a silent truncation). What did this run cover?
    opaque = [r for r in kb.opaque_subtrees if r.opaque]
    collapsed = sum(r.member_count for r in opaque)
    # Surface the network-node cap here (no silent truncation): the graph bounds NETWORK nodes to
    # network_budget, but the network LAYER still records every mined endpoint — so a delta means the
    # graph was trimmed to its most-referenced endpoints while the findings kept them all.
    graphed_net = sum(1 for n in kb.run_graph.nodes if n.role is NodeRole.NETWORK)
    all_endpoints = len(kb.layers.network.endpoints)
    cap_note = ""
    if all_endpoints > graphed_net:
        cap_note = (
            f"; network graph capped to {graphed_net} most-referenced of {all_endpoints} "
            "endpoint(s) (all kept in the network layer/findings)"
        )
    kb.phase_trace.append(
        f"coverage: {len(kb.run_graph.nodes)} graph node(s), {len(kb.findings)} finding(s); "
        f"{len(opaque)} opaque dependency subtree(s) collapsed ({collapsed} member(s) not graphed); "
        f"status={kb.status.value}{cap_note}"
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


__all__ = [
    "Dependency",
    "deterministic_done_gate",
    "kb_unchanged",
    "phase1_static",
    "run_pipeline",
]
