"""CAUSAL phase — invocation-causality (seam-first) over original + decompiled source (§P3).

The ONE causal pass, run AFTER decompile over BOTH the original members and every decompiled-source
tree, with a compiled/decompiled split stamped on each finding. Consumes the reader-driven typed
decompile→causal channel (``kb.decompile_results``, populated by :func:`record_decompile_results` as
each reader emits) and owns the shared contract reader (:func:`_result_from_finding` → typed
:class:`DecompileResult`) plus its findings-scan FALLBACK (:func:`decompile_results`, used only when
the typed channel is empty — P4/H6) and the outdir→runtime segment helper.
"""

from __future__ import annotations

import posixpath
from pathlib import Path

from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import (
    Confidence,
    ContentCopies,
    DecompileResult,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.domain.phases._shared import _member_target
from autopsy.domain.phases.codesem import _SOURCE_EXTS
from autopsy.domain.phases.findings import _add_findings_priority
from autopsy.domain.ports import DeepReader, Limits
from autopsy.domain.workspace import files as workspace_files

#: Extensions the seam-first causal pass can parse (a tree-sitter grammar exists) — the ORIGINAL
#: source members a work ships PLUS the decompiled outputs (.as from FFDec, .java from JADX/CFR, .cs
#: from ilspycmd/AssetRipper, .ls Lingo from ProjectorRays via the vendored tree-sitter-lingo grammar,
#: .c pseudo-C from Ghidra — the m68k/native decompile, read with the language-pack's C grammar).
#: A decompiled tree with no grammar — HyperTalk ``.txt``, Krakatau ``.j`` bytecode — is a KNOWN causal
#: gap (the structural graph still carries those edges).
#: ``.txt`` because the HyperCard reader persists every recovered HyperTalk script as ``.txt``
#: (``readers/hypercard.py``); ``.mxt`` because ``max_patch`` writes a binary Max patcher back out as
#: text; ``.c`` because the Amiga m68k deep reader writes Ghidra pseudo-C. All three are written and
#: registered on the typed channel, so a suffix missing here means the recovered source is produced
#: and then silently dropped a few lines below.
_CAUSAL_EXTS = _SOURCE_EXTS | frozenset({".java", ".cs", ".ls", ".txt", ".mxt", ".c"})
#: Finding kinds whose ``detail['outdir']`` points at a persisted decompiled-source tree.
_DECOMPILE_KINDS = frozenset({"decompile", "disasm"})


def _runtime_of_outdir(outdir: str) -> str:
    """The ``analysis/<runtime>/<artifact>/`` runtime segment of a decompile outdir (``''`` if none).

    ``reason._analysis_root.analysis_root`` lays every decompiled tree at
    ``<drive>/analysis/<runtime>/<key>/`` — the segment right after ``analysis`` names the runtime
    (``flash``/``java``/``director``/…) without the domain importing the reason layer to ask.
    """
    parts = Path(outdir).parts
    try:
        i = parts.index("analysis")
    except ValueError:
        return ""
    return parts[i + 1] if i + 1 < len(parts) else ""


def _result_from_finding(f: Finding) -> DecompileResult | None:
    """Parse ONE ``decompile``/``disasm`` Finding into a typed :class:`DecompileResult` — the ONE
    place the loose ``detail`` contract is read (P4/H6). Returns ``None`` for a non-decompile finding
    or a decompile finding that carries no ``outdir`` (the caller decides whether that is a coverage
    gap). SHARED by the findings scan (:func:`decompile_results`) and the reader-driven typed channel
    (:func:`record_decompile_results`) so a typed result is byte-for-byte what the scan would derive."""
    if f.kind not in _DECOMPILE_KINDS:
        return None
    detail = f.detail if isinstance(f.detail, dict) else {}
    outdir = detail.get("outdir")
    if not outdir:
        return None
    return DecompileResult(
        from_member=str(detail.get("from") or Path(f.target_path or "").name),
        outdir=str(outdir),
        runtime=_runtime_of_outdir(str(outdir)),
        tool=str(detail.get("tool") or ""),
        report_path=str(detail["report"]) if detail.get("report") else None,
    )


def record_decompile_results(kb: IntakeReport, findings: list[Finding]) -> None:
    """Append the typed :class:`DecompileResult` for every ``decompile``/``disasm`` Finding a deep
    reader just produced onto ``kb.decompile_results`` — the reader-driven typed decompile→causal
    channel (#35, P4). Called by every reader as it hands back its findings, so a reader populates the
    typed channel itself and can't be silently invisible to the causal pass even at emit time. Uses the
    SAME reader as the findings scan, so the typed value matches what the scan produced; a decompile
    finding with no ``outdir`` is skipped here (the scan's coverage-gap path still logs it)."""
    for f in findings:
        dr = _result_from_finding(f)
        if dr is not None:
            kb.decompile_results.append(dr)


def decompile_results(kb: IntakeReport) -> list[DecompileResult]:
    """Parse every ``decompile``/``disasm`` Finding on ``kb.findings`` into a typed
    :class:`DecompileResult` — the FALLBACK contract reader used only when the reader-driven typed
    channel (``kb.decompile_results``) is empty (back-compat: a decompile finding that arrived without
    a typed result). A decompile finding that carries no ``outdir`` is a coverage GAP, logged once on
    the trace, never a silent skip — so a reader that mis-stamped its handback can't quietly vanish."""
    out: list[DecompileResult] = []
    dropped = 0
    for f in kb.findings:
        if f.kind not in _DECOMPILE_KINDS:
            continue
        dr = _result_from_finding(f)
        if dr is None:
            dropped += 1
            continue
        out.append(dr)
    if dropped:
        kb.phase_trace.append(
            f"decompile: {dropped} decompile finding(s) with no outdir — not causal-scanned (coverage gap)"
        )
    return out


def _resolve_seam_against_invoker(invoker: str, seam: str, midx: MemberIndex) -> str | None:
    """A relative seam PATH (``js/theme.js``, ``../assets/x.swf``) resolved against the invoker file's
    OWN directory, then confirmed a real bundle member — recovers the FOLDER a bare basename loses, so
    the causal edge binds to the RIGHT file when the bundle ships several files of the same name (a
    webext has ``js/theme.js`` under many ``platform/*`` trees). Returns the canonical member id, or
    ``None`` when the seam has no path structure (bare name / root-relative / URL) or resolves to no
    member (a same-server dynamic call, left to the endpoint classifier). This is the invoker-relative
    resolution the join CANNOT do — only here is the invoker's location known."""
    core = seam.split("?", 1)[0].split("#", 1)[0].strip().replace("\\", "/")
    if not core or "://" in core or core.startswith("/") or "/" not in core:
        return None
    cand = posixpath.normpath(posixpath.join(posixpath.dirname(invoker), core))
    hit = midx.resolve(cand)
    return str(hit) if hit is not None else None


def _record_causal_gap(
    kb: IntakeReport, decompiled: int, original: int, sample_paths: list[str], limits: Limits
) -> None:
    """Sources the causal pass did NOT scan, as a finding (not a line of trace text)."""
    caps = f"per-tree cap {limits.causal_tree_cap}, original cap {limits.causal_cap}"
    kb.phase_trace.append(
        f"causal: NOT scanned ({caps}): {decompiled} decompiled + {original} original "
        "source(s) — see the coverage-gap finding"
    )
    _add_findings_priority(
        kb,
        [
            Finding(
                kind="coverage-gap",
                layer=Layer.GUEST,
                summary=f"causal: {decompiled} decompiled + {original} original source file(s) "
                f"NOT scanned ({caps})",
                detail={
                    "phase": "causal",
                    "skipped_decompiled": decompiled,
                    "skipped_original": original,
                    "causal_tree_cap": limits.causal_tree_cap,
                    "causal_cap": limits.causal_cap,
                    "sample": sample_paths[:10],
                    # not wired to the path-truncated resume flow: a rerun with a higher
                    # Limits.causal_tree_cap / causal_cap scans the omitted files
                    "handling": "rerun with a higher causal_tree_cap / causal_cap",
                },
                evidence="causal source cap reached",
                source_tool="causal (source cap)",
                confidence=Confidence.HIGH,
            )
        ],
    )


def _reanchor_to_copies(
    found: list[Finding], copies_by_label: dict[str, ContentCopies | None], midx: MemberIndex
) -> list[Finding]:
    """The decompiled-source results of a member read ONCE, re-stated for each byte-identical copy
    that lives in ANOTHER directory (``kb.content_copies``) — there a relative reference names a
    different file, so the copy's causal facts are its own. A relative seam is bound only to a member
    that exists next to the COPY; otherwise it stays as the reader saw it. Copies in the read's own
    directory resolve identically: no duplicate findings — the unified graph links such a copy to the
    read member with an ``identical-to`` edge from ``kb.content_copies``."""
    out: list[Finding] = []
    for f in found:
        d = f.detail if isinstance(f.detail, dict) else {}
        cc = copies_by_label.get(str(d.get("source_file") or ""))
        if cc is None or d.get("source_kind") != "decompiled":
            continue
        home = posixpath.dirname(cc.read_as)
        for copy in cc.copies[1:]:
            here = posixpath.dirname(copy)
            if here == home:
                continue
            detail = {**d, "decompiled_from": copy, "read_as": cc.read_as}
            seam = str(d.get("seam") or "")
            core = seam.split("?", 1)[0].split("#", 1)[0].strip().replace("\\", "/")
            if (
                seam
                and not d.get("host")
                and core
                and "://" not in core
                and not core.startswith("/")
            ):
                cand = posixpath.normpath(posixpath.join(here, core))
                if cand in midx.member_set:
                    detail["seam"] = cand
            out.append(f.model_copy(update={"target_path": copy, "detail": detail}))
    return out


async def _causal_phase(
    kb: IntakeReport,
    workspace: Path,
    members: list[str],
    *,
    deep_reader: DeepReader | None = None,
    limits: Limits | None = None,
) -> int:
    """Invocation-causality (seam-first) — the ONE causal pass, run AFTER decompile over BOTH the
    original members and every decompiled-source tree, with a compiled/decompiled split stamped on
    each finding.

    ``_code_semantics_phase`` runs the STRUCTURAL analyzers (dispatcher/RFI/sink), but the routing
    deep-reader sends ``.js``/``.html``/``.as`` members to the generic content scan — so the generic
    ``causal()`` never fired in-pipeline for them (it only reached ``.php``/``.sh`` via
    ``analyze_source``). This phase calls ``causal_source`` DIRECTLY over one source inventory:
      * ORIGINAL members the work ships (``source_kind='original'``) — the JS/HTML/AS/PHP call-sites;
      * DECOMPILED outputs enumerated from every ``decompile``/``disasm`` finding's ``detail['outdir']``
        (``source_kind='decompiled'`` + the original artifact / runtime / tool as provenance),
        so the seam-path is read off the LIFTED source, keeping compiled and decompiled separate.
    Findings are re-anchored to the owning artifact (so the report graph collapses call-sites onto
    that node) and folded PAST the 8000 backstop. Grammar-less decompile trees (HyperTalk ``.txt``,
    Krakatau ``.j`` bytecode) are a known causal gap. Never raises (charter guard)."""
    limits = limits or Limits()
    if deep_reader is None:
        return 0
    scan = getattr(deep_reader, "causal_scan", None)
    if scan is None:
        return 0

    original_sources: list[tuple[str, str, str, str, str, str]] = []
    decompiled_sources: list[tuple[str, str, str, str, str, str]] = []
    seen_abs: set[str] = set()
    gap_runtimes: set[str] = set()  # decompile trees with files but no grammar (Lingo/HyperTalk/…)

    # 1) original members (JS/HTML/AS/PHP/…) — the latent-bug fix: causal now fires for these too.
    for m in sorted(members):
        if Path(m).suffix.lower() not in _CAUSAL_EXTS:
            continue
        abspath = _member_target(workspace, m)
        if abspath in seen_abs:
            continue
        seen_abs.add(abspath)
        original_sources.append((abspath, m, "original", "", "", ""))

    # 2) decompiled source trees — from the reader-driven typed channel ``kb.decompile_results`` (the
    #    validated decompile→causal contract; a reader populates it at emit time — #35/P4). FALLBACK to
    #    scanning the decompile findings ONLY if that channel is empty (back-compat: a decompile finding
    #    that arrived without a typed result — e.g. an older path — still gets picked up, with the
    #    coverage-gap log). Dedup by outdir so a tree carried by both channels (or by two findings that
    #    share an outdir) is scanned once.
    results = list(kb.decompile_results) or decompile_results(kb)
    copies_by_outdir = {o: cc for cc in kb.content_copies for o in cc.outdirs}
    copies_by_label: dict[str, ContentCopies | None] = {}  # None = ambiguous label, not re-anchored
    seen_outdirs: set[str] = set()
    skipped: list[str] = []  # sources over the cap, NOT scanned (recorded, never silent)
    skipped_dec = 0
    for dr in results:
        if dr.outdir in seen_outdirs:
            continue
        seen_outdirs.add(dr.outdir)
        try:
            files = sorted(workspace_files(Path(dr.outdir)))
        except OSError:
            continue
        before = len(decompiled_sources)
        for p in files:
            if p.suffix.lower() not in _CAUSAL_EXTS:
                continue
            ap = str(p)
            if ap in seen_abs:
                continue
            seen_abs.add(ap)
            if len(decompiled_sources) - before >= limits.causal_tree_cap:
                # Decompiled sources are capped PER TREE, as a runaway guard only (one vendored
                # jar's thousands of classes). The old flat cap shared with original members let
                # the first trees starve the rest — 737 of 1,937 Lingo scripts across 96 distinct
                # movies went unread. The number of trees is already bounded by the deep-read
                # decompile cap; parsing is cheap and deterministic.
                skipped_dec += 1
                skipped.append(ap)
                continue
            try:
                rel = str(p.relative_to(dr.outdir))
            except ValueError:
                rel = p.name
            label = f"{dr.from_member}::{rel}"
            decompiled_sources.append(
                (ap, label, "decompiled", dr.from_member, dr.runtime, dr.tool)
            )
            cc = copies_by_outdir.get(dr.outdir)
            if cc is not None:
                copies_by_label[label] = None if label in copies_by_label else cc
        if len(decompiled_sources) == before and files:  # files but none parseable (grammar gap)
            gap_runtimes.add(dr.runtime or "unknown")

    # Every decompiled tree is scanned (each within its own cap). ORIGINAL members keep the flat cap.
    skipped_orig = max(0, len(original_sources) - limits.causal_cap)
    skipped += [s[0] for s in original_sources[limits.causal_cap :]]
    sources = decompiled_sources + original_sources[: limits.causal_cap]
    if skipped:
        _record_causal_gap(kb, skipped_dec, skipped_orig, skipped, limits)
    if not sources:
        if gap_runtimes:  # record WHY causal produced nothing (no silent coverage gap)
            kb.phase_trace.append(
                "causal: 0 parseable source(s) — decompiled trees are grammar-less: "
                + ", ".join(sorted(gap_runtimes))
            )
        return 0
    try:
        collected = await scan(sources)
    except Exception as exc:  # the whole pass must never crash the pipeline
        kb.phase_trace.append(f"causal: scan failed: {exc}")
        return 0

    # Dedup identical call-sites on one owner. Two finding shapes flow through here now: the causal
    # ENDPOINT nodes (invoker_site/trigger/seam distinguish a site) and — for decompiled trees, whose
    # BEHAVIOUR pass also runs in ``causal_source`` — the per-language behaviours (behaviour_kind/ref
    # distinguish a call). Both key-parts are in the tuple so a decompiler run by TWO tools (java CFR +
    # Vineflower) collapses to one, WITHOUT collapsing distinct behaviours that merely share a mechanism.
    deduped: list[Finding] = []
    seen_sites: set[tuple[object, ...]] = set()
    for f in collected:
        d = f.detail if isinstance(f.detail, dict) else {}
        key = (
            d.get("source_kind"),
            d.get("invoker_site"),
            d.get("trigger"),
            d.get("mechanism"),
            d.get("seam"),
            d.get("behavior_kind"),
            d.get("ref"),
            d.get(
                "host"
            ),  # two behaviours to DIFFERENT hosts (same mechanism, no ref) must survive
            f.target_path,
        )
        if key in seen_sites:
            continue
        seen_sites.add(key)
        deduped.append(f)

    # Copies first, from the reader's ORIGINAL relative seam: the recovery below rewrites the
    # representative's seam IN PLACE to its own folder (``d1/assets/x``), which re-joined under a
    # copy's folder would name nothing (``d2/d1/assets/x``) and leave the copy on d1's file.
    midx = MemberIndex(members)
    moved = _reanchor_to_copies(deduped, copies_by_label, midx)

    # Recover the folder on relative seams: bind ``js/theme.js`` to the invoker's OWN
    # ``platform/mv3/extension/js/theme.js``, not whatever same-named file the join's basename
    # tie-break would pick. Only rewrites when it resolves to a real member; a relative CGI that
    # ships no file stays as-is (the endpoint classifier handles it).
    recovered = 0
    for f in deduped:
        d = f.detail
        if not isinstance(d, dict) or d.get("via") != "seam-causal" or d.get("host"):
            continue
        better = _resolve_seam_against_invoker(
            str(f.target_path or ""), str(d.get("seam") or ""), midx
        )
        if better is not None and better != d.get("seam"):
            d["seam"] = better
            recovered += 1
    if recovered:
        kb.phase_trace.append(
            f"causal: recovered the folder on {recovered} relative seam(s) via invoker-dir resolution"
        )

    if moved:
        kb.phase_trace.append(
            f"causal: {len(moved)} finding(s) re-anchored onto byte-identical copies in other "
            "directories (decompiled once)"
        )
    added = _add_findings_priority(kb, deduped + moved)
    orig = sum(1 for s in sources if s[2] == "original")
    dec = len(sources) - orig
    gap = f"; grammar-less trees skipped: {', '.join(sorted(gap_runtimes))}" if gap_runtimes else ""
    cut = (
        f"; NOT scanned (over cap): {skipped_dec} decompiled + {skipped_orig} original"
        if skipped
        else ""
    )
    kb.phase_trace.append(
        f"causal: scanned {orig} original + {dec} decompiled source(s) → {added} new causal "
        f"finding(s){cut}{gap}"
    )
    return added
