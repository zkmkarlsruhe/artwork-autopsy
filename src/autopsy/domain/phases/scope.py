"""SCOPING phase — resolve OPAQUE dependency subtrees + the static-1 member sampling/ticker helpers
(module-split-review §P3 ``scope.py``).

The scoping specialist (LLM) judges which candidate subtrees are opaque runtimes; the deterministic
detector is the no-LLM fallback. Runs after static-1, BEFORE the graph is built. The member sampler
and the scan ticker sit alongside because they gate the same static-1 breadth-vs-cost trade-off.
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from autopsy.domain.analysis_ports import AnalysisTools, ToolRegistry
from autopsy.domain.model import (
    Confidence,
    Finding,
    IntakeReport,
    Layer,
    OpaqueSubtreeRecord,
)
from autopsy.domain.phases._shared import (
    _member_target,
    _under_any_root,
    _unpacked_members,
    _unpacked_root,
    deep_read_carrier,
)
from autopsy.domain.ports import Progress, Reasoner
from autopsy.domain.scoping import (
    WORK_PROVIDED_KINDS,
    ScopeCandidate,
    build_candidates,
    detect_opaque_subtrees,
    is_generated_file,
    name_tokens,
    referenced_members,
    subtree_items,
    work_provided_kind,
)
from autopsy.domain.scoping.opaque import _ARTWORK_SOURCE_EXTS, AUTHORED_DOC_EXTS
from autopsy.domain.workspace import read_prefix, resolved_path


def _member_scan_ticker(
    progress: Progress | None, total_members: int, registry: ToolRegistry
) -> Callable[[], None] | None:
    """A throttled per-(toolxtarget) tick → ``members_done/members_total`` progress events.

    ``_run_static_tools`` iterates tool-outer x target-inner, so raw ticks overcount members by the
    tool count; the ticker normalizes back to member units and emits at ~1% steps (min every 25
    members) so a 3000-member bundle produces ~100 events, not 30 000.
    """
    if progress is None or total_members <= 0:
        return None
    tools = max(1, len(registry.for_phase(1)))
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


_CONF = {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}

#: Printable runs in a referrer's bytes (MacRoman high half included: classic-Mac names).
_STRING_RUN = re.compile(rb"[\x20-\x7e\x80-\xff]{3,}")
# ponytail: per-file + file-count read caps; a bundle past them is judged on the first referrers
# only (entry first). Raise if a real work hides its references deeper than that.
_REF_READ_CAP = 8 << 20
_REF_FILES_CAP = 400


def _is_authored(path: Path, analysis: AnalysisTools) -> bool:
    """An AUTHORED document by extension or content: a Director movie/cast, a Flash movie, a
    HyperStudio/HyperCard stack, or imperative source — the work's own decompilable content."""
    if path.name.startswith("._") or is_generated_file(path.name):
        return False  # a sidecar carries its data fork's name; a minified lib is not the artist's
    if path.suffix.lower() in AUTHORED_DOC_EXTS | _ARTWORK_SOURCE_EXTS:
        return True
    formats = analysis.formats

    p = str(path)
    return (
        formats.director_container(p)
        or formats.hyperstudio_stack(p)
        or formats.finder_type(p) == "STAK"
    )


def _strings_of(path: Path) -> str:
    """The printable strings of a file (bounded read), joined — never raises."""
    try:
        data = read_prefix(path, _REF_READ_CAP)
    except OSError:
        return ""
    return "\n".join(r.decode("mac_roman") for r in _STRING_RUN.findall(data))


def _keep_facts(
    kb: IntakeReport,
    workspace: Path,
    members: list[str],
    candidates: list[ScopeCandidate],
    auto_roots: set[str],
    analysis: AnalysisTools,
) -> dict[str, list[str]]:
    """Deterministic reasons an AMBIGUOUS candidate (not a named runtime) holds the WORK, per root.

    A candidate is the work when it holds the entry point, holds most of the bundle's authored
    documents, or has members referenced BY NAME from outside it — from the entry, from an authored
    document elsewhere (a Lingo ``play movie``, a stack's button link, an HTML href), or from a
    static file-reference finding. Named runtimes (auto roots) are exempt: a projector referencing
    its ``Xtras`` is how a runtime is used, not a sign it is the work. Empty facts = no veto."""
    ambiguous = [c for c in candidates if c.root not in auto_roots]
    if not ambiguous:
        return {}
    base = _unpacked_root(workspace)
    entry = kb.entry_point.path if kb.entry_point is not None else ""
    authored = {m for m in members if _is_authored(base / m, analysis)}
    base_prefix = f"{resolved_path(base)}/"
    ref_findings: list[tuple[str, set[str]]] = []
    for f in kb.findings:
        refs = f.detail.get("references")
        if f.kind == "file-reference" and isinstance(refs, list) and f.target_path:
            tp = str(resolved_path(Path(f.target_path)))
            rel = tp[len(base_prefix) :] if tp.startswith(base_prefix) else f.target_path
            ref_findings.append((rel, name_tokens("\n".join(str(r) for r in refs))))
    strings: dict[str, set[str]] = {}

    def tokens_of(m: str) -> set[str]:
        if m not in strings:
            p = Path(_member_target(workspace, m))
            text = _strings_of(p)
            carrier = Path(deep_read_carrier(str(p)))
            if carrier != p:  # a classic-Mac program whose code lives in the resource fork
                text += "\n" + _strings_of(carrier)
            strings[m] = name_tokens(text)
        return strings[m]

    out: dict[str, list[str]] = {}
    for c in ambiguous:
        facts: list[str] = []
        if entry and _under_any_root(entry, [c.root]):
            facts.append("holds the entry point")
        inside = sum(1 for m in authored if _under_any_root(m, [c.root]))
        if inside and 2 * inside > len(authored):
            facts.append(f"holds {inside} of the bundle's {len(authored)} authored document(s)")
        referrers = [entry] if entry and not _under_any_root(entry, [c.root]) else []
        referrers += sorted(m for m in authored if m != entry and not _under_any_root(m, [c.root]))
        tokens: set[str] = set()
        for m in referrers[:_REF_FILES_CAP]:
            tokens |= tokens_of(m)
        for rel, toks in ref_findings:
            if not _under_any_root(rel, [c.root]):
                tokens |= toks
        refs = referenced_members(c.root, members, tokens)
        if refs:
            shown = ", ".join(PurePosixPath(r).name for r in refs[:5])
            facts.append(
                f"referenced by name from the entry/members outside it ({len(refs)} ref(s): {shown})"
            )
        if facts:
            out[c.root] = facts
    return out


async def _scope_phase(
    kb: IntakeReport,
    workspace: Path,
    *,
    reasoner: Reasoner,
    analysis: AnalysisTools,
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
    # The deterministic VETO: an ambiguous candidate that holds / is referenced as the work is never
    # collapsed, whatever the specialist says (it collapsed a disc's whole movie folder once). The
    # specialist still sees the facts, so its reason can engage with them.
    keep = _keep_facts(kb, workspace, members, candidates, auto_roots, analysis)
    candidates = [dataclasses.replace(c, facts=tuple(keep.get(c.root, ()))) for c in candidates]
    verdicts = []
    if cancel is None or not cancel():
        verdicts = await reasoner.scope_subtrees(candidates, kb, on_activity=on_activity)
    vmap = {v.root: v for v in verdicts}
    records: list[OpaqueSubtreeRecord] = []
    for c in candidates:
        v = vmap.get(c.root)
        if c.root in keep:
            overruled = f" (specialist judged it opaque: {v.reason})" if v and v.opaque else ""
            records.append(
                OpaqueSubtreeRecord(
                    root=c.root,
                    kind=c.kind_guess,
                    label=Path(c.root).name or c.root,
                    member_count=c.member_count,
                    opaque=False,
                    confidence=Confidence.HIGH,
                    reason="kept: " + "; ".join(keep[c.root]) + overruled,
                    judged_by="deterministic-veto",
                )
            )
            kb.phase_trace.append(f"scoping: kept {c.root} — {'; '.join(keep[c.root])}")
        elif v is not None:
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
    _record_opaque_subtrees(kb, members, records)


def _record_opaque_subtrees(
    kb: IntakeReport, members: list[str], records: list[OpaqueSubtreeRecord]
) -> None:
    for r in records:
        # Deterministic, whoever judged it: an installer of the work's own program and a disc's
        # "To Your System Folder" are the work's delivery, not a third-party runtime.
        if r.opaque and (wk := work_provided_kind(r.root, members)) is not None:
            r.reason = f"{wk} (the work's own delivery); {r.reason}"
            r.kind = wk
            r.items = subtree_items(r.root, members)
    kb.opaque_subtrees = records
    opaque = [r for r in records if r.opaque]
    for r in opaque:
        kb.findings.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=(
                    f"work-provided ({r.kind}): {r.label} — {r.member_count} file(s); shipped by "
                    "the work itself, not a third-party runtime"
                    if r.kind in WORK_PROVIDED_KINDS
                    else f"opaque dependency ({r.kind}): {r.label} — {r.member_count} file(s); "
                    "provision in the VM, not analysed as artwork"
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


#: Leading bytes of a file that RUNS: PE, ELF, Mach-O (thin, both endians, and FAT — which shares
#: CAFEBABE with Java class files; both are code, keeping either is right), PEF.
_EXEC_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"Joy!peff",
)
_APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"


def _is_executable(path: Path) -> bool:
    """A member that runs: an executable by magic (PEF also behind a projector's 4-byte tag), or an
    AppleDouble sidecar whose FinderInfo (entry 9) says ``APPL``."""
    try:
        head = read_prefix(path, 512)
    except OSError:
        return False
    if head.startswith(_EXEC_MAGIC) or b"Joy!peff" in head[:16]:
        return True
    if head[:4] != _APPLEDOUBLE_MAGIC or len(head) < 26:
        return False
    for i in range(min(int.from_bytes(head[24:26], "big"), 16)):
        entry = head[26 + 12 * i : 38 + 12 * i]
        if len(entry) == 12 and entry[:4] == b"\x00\x00\x00\x09":
            off = int.from_bytes(entry[4:8], "big")
            return head[off : off + 4] == b"APPL"
    return False


def _sample_members(
    members: list[str], cap: int, root: Path | None = None
) -> tuple[list[str], int]:
    """Cap the static-1 member list, returning (kept, skipped_count).

    The cheap deterministic pass runs over EVERY member (DESIGN §3.1: "Siegfried over every file")
    — but a pathological huge tree is sampled to ``cap`` so cost stays bounded. We keep a
    deterministic, evenly-strided sample (so the breadth is preserved across the tree, not just the
    first N) and LOG what was skipped — never a silent truncation (STRUCTURAL_LOOP.md §3).

    The unit is a FILE OF THE ORIGINAL DISK: a data fork ``x`` and its AppleDouble ``._x`` (resource
    fork + type/creator) count once and are kept or skipped together — a Mac disc otherwise doubles
    past the cap and the sample splits the pairs. With ``root`` given, every unit holding an
    executable (PE / ELF / Mach-O / PEF, or a sidecar typed ``APPL``) is always kept.
    """
    if cap <= 0 or len(members) <= cap:
        return members, 0
    units: dict[str, list[str]] = {}
    for m in sorted(members):
        head, sep, base = m.rpartition("/")
        key = head + sep + base[2:] if base.startswith("._") else m
        units.setdefault(key, []).append(m)
    if len(units) <= cap:
        return members, 0
    keys = sorted(units)
    must = [k for k in keys if root is not None and any(_is_executable(root / m) for m in units[k])]
    must_set = set(must)
    rest = [k for k in keys if k not in must_set]
    room = max(0, cap - len(must))
    stride = len(rest) / room if room else 0.0
    picked = must_set | {rest[int(i * stride)] for i in range(min(room, len(rest)))}
    kept = [m for k in keys if k in picked for m in units[k]]
    return kept, len(members) - len(kept)
