"""Extraction tools (``unpack`` / ``deep_read``) — the ONLY tools that mutate the workspace, and they
invoke EXISTING deterministic code paths only (no shell, no model-supplied commands).

Split out of the former monolithic ``investigate.py`` (module-split P1). ``RunContext`` is bound at
registration time (see :mod:`autopsy.ai.investigate.tools`)."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from autopsy.ai.graph_nav import match_citation
from autopsy.ai.investigate.deps import (
    InvestigationDeps,
    _activity,
    _resolve_jailed,
    _scrub_text,
)
from autopsy.ai.investigate.tools.accumulator import (
    _attach_guidance,
    _checkpoint,
    _merge_findings,
    _untrusted,
)
from autopsy.ai.investigate.tools.navigation import _rel_label
from autopsy.domain.model import Finding, IntakeReport

if TYPE_CHECKING:  # bound at registration time; only the annotations need it
    from pydantic_ai import RunContext  # noqa: TID251

_log = logging.getLogger("autopsy.ai.investigate")


def _produced_paths(new: list[Finding]) -> list[str]:
    """HOST paths the readers persisted (``detail.outdir``/``report_path``) — the tool-result
    manifest the analyst reads next turn via the nav tools."""
    out: set[str] = set()
    for f in new:
        for key in ("outdir", "report_path"):
            v = f.detail.get(key)
            if isinstance(v, str) and v:
                out.add(v)
    return sorted(out)


def _member_manifest(kb: IntakeReport, target: str) -> list[dict[str, object]]:
    """The produced-output records ALREADY in the KB for ``target`` (the repeat-call manifest).

    The KB findings themselves are the record: any finding for this member that names a persisted
    host path (``detail.outdir`` / ``report_path``) — decompile trees, exports, reports. Robust
    against direct reader calls that bypassed the run-graph flag (the findings still landed).
    """
    out: list[dict[str, object]] = []
    for f in kb.findings:
        if (f.target_path or "") != target:
            continue
        paths = {k: v for k in ("outdir", "report_path") if (v := f.detail.get(k))}
        if paths:
            out.append({"kind": f.kind, "summary": f.summary[:160], **paths})
    return out[:12]


async def unpack(ctx: RunContext[InvestigationDeps], member: str) -> dict:
    """Unpack ONE nested archive/installer/disk-image member (magic-gated, existing unpack
    bridge). New members land in the workspace; read them with list_tree/read_slice next."""
    _checkpoint(ctx.deps, f"unpacking {member}")
    f = _resolve_jailed(ctx.deps, member)
    if f is None or not f.is_file():
        _activity(ctx.deps, f"→ no such workspace file: {member}")
        return {"status": "error", "reason": f"no such workspace file: {member}"}
    try:
        from autopsy.static.tools.unpack import unpack as _unpack_tool
    except Exception as exc:  # pragma: no cover — slim build without the tool
        return {"status": "unavailable", "reason": f"unpack tool not importable: {exc}"}
    produced = f.parent / f"{f.name}.unpacked"
    pre_existed = produced.is_dir()  # a re-run extracts INTO the existing tree (merge)
    try:
        # The extractors are BLOCKING subprocess/stdlib work (up to 300-600 s) — run them off
        # the event loop so the agent session's loop (and its wall-clock ticks) stay live.
        new = await asyncio.to_thread(_unpack_tool, str(f), ctx.deps.kb)
    except Exception as exc:
        _log.warning("investigate unpack tool failed on %s: %s", member, exc)
        _activity(ctx.deps, f"→ unpack failed: {str(exc)[:120]}")
        return {"status": "error", "reason": str(exc)[:300]}
    added = _merge_findings(ctx.deps.kb, new)
    if not new and not produced.is_dir():
        # Nothing opened: say so, and where this member's readable output already is — never an
        # "ok" that sends the analyst back to unpack the same file again.
        outputs = [
            _rel_label(ctx.deps, Path(str(m.get("outdir") or m.get("report_path"))))
            for m in _member_manifest(ctx.deps.kb, str(f))
        ]
        _activity(ctx.deps, f"→ {Path(member).name}: not a container, nothing unpacked")
        return _attach_guidance(
            ctx.deps,
            {
                "status": "nothing-unpacked",
                "reason": f"{Path(member).name} is not an archive, installer or disk image the "
                "unpacker opens — calling unpack on it again changes nothing",
                "deep_read_output": outputs,
                "hint": "read the deep-read output listed (list_tree/read_slice on those paths)"
                if outputs
                else "deep_read decompiles a program or movie; read_slice shows its strings",
            },
        )
    _activity(ctx.deps, f"→ unpacked {Path(member).name}: {added} new finding(s)")
    result: dict[str, object] = {
        "status": "ok",
        "new_findings": added,
        "produced": _rel_label(ctx.deps, produced) if produced.is_dir() else None,
        "summaries": [_scrub_text(fi.summary[:160]) for fi in new[:8]],
    }
    if pre_existed and produced.is_dir():
        result["note"] = "merged into existing .unpacked (dest dir pre-existed)"
    return _untrusted(_attach_guidance(ctx.deps, result))


async def deep_read(ctx: RunContext[InvestigationDeps], member: str, force: bool = False) -> dict:
    """Deep-read ONE member via the existing routed deep-readers (ProjectorRays/JADX/ilspycmd/
    FFDec/AssetRipper/Ghidra…). Decompiled output persists under the analysis root (the result
    lists the produced host paths — read them with list_tree/grep/read_slice next); findings
    fold into the KB. A member already deep-read returns its existing manifest instead of
    re-running, and a member whose routed side-car is missing returns a structured
    "unavailable" verdict — pass force=true to override either."""
    _checkpoint(ctx.deps, f"deep-reading {member} (decompile)")
    f = _resolve_jailed(ctx.deps, member)
    if f is None or not f.is_file():
        _activity(ctx.deps, f"→ no such workspace file: {member}")
        return {"status": "error", "reason": f"no such workspace file: {member}"}
    reader = ctx.deps.deep_reader
    if reader is None:
        _activity(ctx.deps, "→ no deep-reader configured")
        return {"status": "unavailable", "reason": "no deep-reader configured"}
    # -- repeat-call guard: run-graph node flag + KB-side manifest (either alone suffices;
    # the manifest also covers direct reader calls that bypassed the graph flag) ----------
    graph = ctx.deps.kb.run_graph
    node = None
    if graph is not None:
        rel = _rel_label(ctx.deps, f).partition(":")[2]
        nid = match_citation(rel, {n.id for n in graph.nodes}) if rel else None
        node = graph.get(nid) if nid else None
    manifest = _member_manifest(ctx.deps.kb, str(f))
    if not force and ((node is not None and node.deep_read) or manifest):
        _activity(ctx.deps, f"→ already deep-read {Path(member).name} — output on disk")
        return _untrusted(
            {
                "status": "already-read",
                "manifest": manifest,
                "hint": "output already on disk — grep/read it; pass force=true to re-run",
            }
        )
    # -- per-runtime availability (the router's map): a routed runtime whose side-car is
    # absent gets a structured verdict up front; force=true still runs the always-on
    # pure-Python half of that reader ---------------------------------------------------
    avail_fn = getattr(reader, "availability", None)
    route_fn = getattr(reader, "route_runtime", None)
    if not force and callable(avail_fn) and callable(route_fn):
        try:
            rt = str(route_fn(str(f), ctx.deps.kb))
            ok, why = avail_fn().get(rt, (True, ""))
        except Exception:  # a probe failure must not block the read itself
            ok, rt, why = True, "", ""
        if not ok:
            _activity(ctx.deps, f"→ {rt} side-car unavailable ({why}) — deferred")
            return {
                "status": "unavailable",
                "reason": f"{rt}: {why}",
                "hint": "force=true still runs the reader's always-on pure-Python half",
            }
    try:
        # The readers' pure-Python halves do BLOCKING multi-MiB reads/parses — run the whole
        # (async) reader on a worker thread with its own event loop so the agent session's
        # loop stays live (the side-car execs inside it are already async).
        new = await asyncio.to_thread(asyncio.run, reader.deep_read_binary(str(f), ctx.deps.kb))
    except Exception as exc:  # a side-car death must not sink the session
        _log.warning("investigate deep_read failed on %s: %s", member, exc)
        _activity(ctx.deps, f"→ deep-read failed: {str(exc)[:120]}")
        return {"status": "error", "reason": str(exc)[:300]}
    added = _merge_findings(ctx.deps.kb, new)
    if node is not None:
        node.deep_read = True  # the run-graph dedup flag (repeat guard above)
    first = _scrub_text(new[0].summary[:120]) if new else ""
    _activity(
        ctx.deps,
        f"→ deep-read {Path(member).name}: {added} finding(s){f' — {first}' if first else ''}",
    )
    return _untrusted(
        _attach_guidance(
            ctx.deps,
            {
                "status": "ok",
                "new_findings": added,
                "produced": [_rel_label(ctx.deps, Path(p)) for p in _produced_paths(new)],
                "summaries": [_scrub_text(fi.summary[:160]) for fi in new[:10]],
            },
        )
    )
