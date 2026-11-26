"""Graph-navigation helpers — shared accessors + citation/scoring primitives over the run graph.

HISTORY: this began as "Stage 3" of the run-graph spec — a standalone LLM identifier that navigated
the DETERMINISTIC run graph (built by ``domain.graph.build_run_graph``) and returned a grounded
identification. That standalone ``identify`` stage is **RETIRED** (see ``domain.pipeline`` — the
single agentic analyst in ``reason.investigate`` supersedes it, folding entry-point selection and
grounded description into one tool loop). The module survives as a **helper library**: its graph
accessors, ``match_citation`` and ``score_entry_candidates`` are imported by ``reason.investigate``
and exposed to the analyst as its graph tools, so the run-graph navigation now happens *inside* the
analyst session rather than as a separate stage.

The design rationale still holds and is why the analyst navigates rather than one-shots a digest
(A/B in ``poc/approach_compare.py``): reading+verifying before committing grounds every claim to a
node id and unwinds nested-runtime stacks (Wineskin→Wine→Director), whereas single-shot hallucinates
citations and mistakes the runtime wrapper for the art. Extra tool calls buy grounding + correctness.

Lives in ``reason/`` (the LLM adapter layer). Uses the OpenAI-compatible gateway from ``Settings.llm``
(alias-only, like the rest of the reason layer). Degrades to ``None`` if the gateway/library is absent
or the loop never reports — the caller keeps the deterministic verdict (charter graceful-degradation).
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from autopsy.ai.throttle import SYNC_LIMITER
from autopsy.ai.tiers import Capability, alias_for
from autopsy.config import Settings
from autopsy.domain.model import IntakeReport
from autopsy.domain.own_records import is_own_record
from autopsy.domain.runtime_graph import NodeRole, RunGraph

_log = logging.getLogger(__name__)
_STEP_BUDGET = 24
#: Roles that can be an artwork's front door. Deliberately NOT RUNTIME/DLL (imported interpreter
#: deps are never the launcher) nor ARCHIVE (you launch a member INSIDE an archive, and the synthetic
#: ``__work__`` bundle node is an ARCHIVE — it must never score as a candidate).
_LAUNCHABLE = {NodeRole.ENTRY, NodeRole.BINARY}


def _is_synthetic(node_id: str) -> bool:
    """Bookkeeping nodes (the ``__work__`` bundle sink, any ``__*`` marker) are not launch targets."""
    return node_id.startswith("__")


def match_citation(citation: str, node_ids: set[str]) -> str | None:
    """Resolve a citation to the node it references, tolerant of verbose formatting. Returns the
    matched node id, or ``None`` if the citation anchors to no real node (a genuine hallucination).

    Tries, in order: exact match; the citation's leading token (``"PLAY.exe get_node: ..."`` →
    ``PLAY.exe``); then the longest node id that appears verbatim anywhere in the citation. Longest
    wins so a specific member id beats a short prefix it contains."""
    c = citation.strip()
    if c in node_ids:
        return c
    head = c.split(":", 1)[0].split()[0] if c else ""
    if head in node_ids:
        return head
    hits = [n for n in node_ids if n and n in c]
    return max(hits, key=len) if hits else None


# ── deterministic scored entry candidates (slice #25, over the real graph) ────
def score_entry_candidates(graph: RunGraph) -> list[dict]:
    """Rank entry candidates over the built graph (run-graph-spec scoring). Signals: intrinsic entry
    field (+4), in-degree 0 = a root (+3, SLEUTH), shallow path (+2), launchable role (+2), plus the
    node's PageRank. Emits the ranked list WITH per-signal provenance — the runner-up is the fallback
    launch path (feeds the runtime-runner ladder).

    Excludes network endpoints and synthetic bookkeeping nodes, and does NOT treat a ``detail.runtime``
    tag as entry evidence — ``build_run_graph`` stamps that on IMPORTED runtime libs, which are the
    opposite of the front door (they'd otherwise flood the candidate list on QuickTime/JRE bundles)."""
    indeg: dict[str, int] = {}
    for e in graph.edges:
        indeg[e.dst] = indeg.get(e.dst, 0) + 1
    out: list[dict] = []
    for n in graph.nodes:
        if n.role is NodeRole.NETWORK or _is_synthetic(n.id):
            continue
        score, why = 0.0, []
        if n.role is NodeRole.ENTRY or n.confidence_tier == 1:
            score += 4
            why.append("intrinsic-entry(+4)")
        if indeg.get(n.id, 0) == 0 and n.role in _LAUNCHABLE:
            score += 3
            why.append("in-degree-0(+3)")
        if len(Path(n.id).parts) <= 2:
            score += 2
            why.append("shallow(+2)")
        if n.role in _LAUNCHABLE:
            score += 2
            why.append("launchable(+2)")
        score += n.rank * 10  # PageRank tiebreak
        if score >= 4:
            out.append(
                {
                    "id": n.id,
                    "score": round(score, 3),
                    "role": n.role.value,
                    "tier": n.confidence_tier,
                    "signals": why,
                }
            )
    out.sort(key=lambda c: -c["score"])
    return out[:10]


# ── member content access (read_member over the workspace) ─────────────────────
def _member_file(workspace: Path, node_id: str) -> Path | None:
    roots = sorted(p for p in workspace.glob("*.unpacked") if p.is_dir())
    root = roots[0] if roots else workspace
    direct = root / node_id
    if direct.is_file():
        return direct
    base = Path(node_id).name
    return next((p for p in root.rglob(base) if p.is_file() and not is_own_record(p)), None)


def graph_accessors(graph: RunGraph, cands: list[dict]) -> dict[str, Any]:
    """The pure graph-query accessors (``entry_candidates`` / ``top_by_rank`` / ``get_node`` /
    ``neighbors``) as plain callables returning JSON-able dicts.

    SHARED tool contract: this loop wraps them as raw OpenAI function-call tools, and the agentic
    investigator (``reason.investigate``) re-exposes the same accessors as its ``query_graph``
    tools — one graph-navigation vocabulary, defined once (agentic-investigation-design.md §4).
    """
    by_id = {n.id: n for n in graph.nodes}
    by_id.update(
        {a: by_id[i] for a, i in graph.member_aliases().items() if a not in by_id and i in by_id}
    )
    out_e: dict[str, list] = {}
    in_e: dict[str, list] = {}
    for e in graph.edges:
        out_e.setdefault(e.src, []).append(e)
        in_e.setdefault(e.dst, []).append(e)

    def _brief(n):
        return {
            "id": n.id,
            "role": n.role.value,
            "tier": n.confidence_tier,
            "rank": round(n.rank * 1000, 2),
            "detail": {k: n.detail[k] for k in list(n.detail)[:8]},
        }

    def entry_candidates(**_):
        return cands

    def top_by_rank(k=10, **_):
        return [_brief(n) for n in sorted(graph.nodes, key=lambda x: -x.rank)[: int(k)]]

    def get_node(id, **_):
        n = by_id.get(id)
        return _brief(n) if n else {"error": "no such node"}

    def neighbors(id, direction="both", limit=25, **_):
        id = by_id[id].id if id in by_id else id  # a folded member's edges are its node's
        res = []
        if direction in ("out", "both"):
            res += [
                {"to": e.dst, "relation": e.relation.value, "tier": e.confidence_tier}
                for e in out_e.get(id, [])[:limit]
            ]
        if direction in ("in", "both"):
            res += [
                {"from": e.src, "relation": e.relation.value, "tier": e.confidence_tier}
                for e in in_e.get(id, [])[:limit]
            ]
        return res[:limit]

    return {
        "entry_candidates": entry_candidates,
        "top_by_rank": top_by_rank,
        "get_node": get_node,
        "neighbors": neighbors,
    }


def _tools(graph: RunGraph, workspace: Path, cands: list[dict]):
    def read_member(id, max_bytes=2000, **_):
        f = _member_file(workspace, id)
        if f is None:
            return {"error": "no file for node"}
        try:
            raw = f.open("rb").read(min(int(max_bytes), 8000))
        except OSError as exc:
            return {"error": str(exc)}
        if any(
            f.suffix.lower() == e
            for e in (
                ".txt",
                ".md",
                ".html",
                ".htm",
                ".xml",
                ".json",
                ".ini",
                ".cfg",
                ".bat",
                ".sh",
                ".command",
                ".plist",
                ".rdf",
                ".js",
                ".desktop",
                ".inf",
            )
        ):
            return {"id": id, "text": raw.decode("utf-8", "replace")}
        return {
            "id": id,
            "strings": [s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e]{5,}", raw)[:80]],
        }

    reg = {**graph_accessors(graph, cands), "read_member": read_member}
    schema = [
        {
            "type": "function",
            "function": {
                "name": "entry_candidates",
                "description": "Deterministically-scored ranked entry candidates with per-signal provenance. START HERE.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "top_by_rank",
                "description": "Top components by PageRank.",
                "parameters": {"type": "object", "properties": {"k": {"type": "integer"}}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_node",
                "description": "Facts for one node id.",
                "parameters": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "neighbors",
                "description": "Graph edges in/out of a node (imports/reads/entry-of/connects).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "direction": {"type": "string", "enum": ["in", "out", "both"]},
                    },
                    "required": ["id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_member",
                "description": "Read a member: text for text files, printable strings for binaries. The ONLY way to see content.",
                "parameters": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}, "max_bytes": {"type": "integer"}},
                    "required": ["id"],
                },
            },
        },
    ]
    return reg, schema


_SYSTEM = """You identify a born-digital ARTWORK from a PRECOMPUTED run-graph. The graph is ground truth.
RULES (museum conservation record — grounding is mandatory):
- Use the tools to inspect. Every claim MUST come from a tool result; NEVER invent a version, endpoint,
  class, or path you did not see. Each entry in ``citations`` MUST be a BARE node id, exactly as
  returned by a tool (e.g. "PLAY.exe" or "assets/main.dcr") — no extra words, no description.
- Pick the ARTWORK'S OWN entry point, NOT a bundled runtime/installer (a JRE/MRJ/QuickTime/Director
  player, a Wine/Wineskin wrapper, an *installer .exe). Prefer an entry referenced by a launcher/HTML
  the work ships, or with an intrinsic entry field, over a generic bundled executable.
- Be decisive on large bundles: after inspecting the top candidates you MUST call report (≤12 tool
  calls). If uncertain, report your best hypothesis with confidence=low. Never end without report."""

_REPORT = {
    "type": "function",
    "function": {
        "name": "report",
        "description": "Final grounded verdict; cite node ids.",
        "parameters": {
            "type": "object",
            "properties": {
                "entry_point": {"type": "string"},
                "runtime": {"type": "string"},
                "what_it_is": {"type": "string"},
                "bundled_runtime_excluded": {"type": "string"},
                "endpoints": {"type": "array", "items": {"type": "string"}},
                "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                "citations": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["entry_point", "runtime", "what_it_is", "confidence", "citations"],
        },
    },
}


def identify(
    kb: IntakeReport, workspace: str | Path, settings: Settings, *, model: str | None = None
) -> dict | None:
    """Run the grounded agentic graph-navigation identifier → a verdict dict (with a grounding block),
    or ``None`` on any failure (no gateway, library missing, no report) so the caller keeps the
    deterministic verdict. Never raises into the pipeline (charter guard)."""
    graph = kb.run_graph
    if graph is None or not graph.nodes:
        return None
    from autopsy.ai.judge import shared_sync_client

    ws = Path(workspace)
    cands = score_entry_candidates(graph)
    reg, schema = _tools(graph, ws, cands)
    node_ids = {n.id for n in graph.nodes}
    mdl = model or alias_for(Capability.NAVIGATE, settings.llm)
    try:
        client = shared_sync_client(settings)
        if client is None:
            return None
        msgs: list[dict[str, Any]] = [
            {"role": "system", "content": _SYSTEM},
            {
                "role": "user",
                "content": f"Artwork bundle: {kb.source.filename}\n"
                f"Deterministic entry candidates (ranked):\n{json.dumps(cands)[:4000]}\nBegin.",
            },
        ]
        tools = [*schema, _REPORT]
        verdict, steps = None, 0
        for _ in range(_STEP_BUDGET):
            steps += 1
            with SYNC_LIMITER.slot():
                r = client.chat.completions.create(  # type: ignore[call-overload]  # messages/tools are dicts (openai accepts at runtime)
                    model=mdl,
                    messages=msgs,
                    tools=tools,
                    tool_choice="auto",
                    temperature=0,
                    max_tokens=1200,
                )
            m = r.choices[0].message
            msgs.append(m.model_dump(exclude_none=True))
            if not m.tool_calls:
                continue
            stop = False
            for tc in m.tool_calls:
                name = tc.function.name
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                if name == "report":
                    verdict, stop = args, True
                    msgs.append({"role": "tool", "tool_call_id": tc.id, "content": "ok"})
                    continue
                res = reg.get(name, lambda **_: {"error": "unknown tool"})(**args)
                msgs.append(
                    {"role": "tool", "tool_call_id": tc.id, "content": json.dumps(res)[:6000]}
                )
            if stop:
                break
    except Exception as exc:  # gateway/transport/loop failure → degrade, keep deterministic verdict
        SYNC_LIMITER.note(exc)  # a 429 here squeezes the shared sync brake too
        _log.warning("graph_nav.identify failed (%s) — keeping deterministic verdict", exc)
        return None
    if verdict is None:
        return None
    cites = verdict.get("citations", []) or []
    entry = verdict.get("entry_point", "")
    # A promotable entry point must be a REAL launchable file member, not merely a graph node: reject
    # the synthetic ``__work__`` sink, network endpoints, and non-bundled runtime imports (a dll name
    # that resolves to no file). Otherwise _identification_to_domain would root the pipeline on a node
    # that can never be launched (codex P1).
    entry_node = graph.get(entry) if entry else None
    entry_launchable = bool(
        entry
        and entry in node_ids
        and not _is_synthetic(entry)
        and (entry_node is None or entry_node.role is not NodeRole.NETWORK)
        and _member_file(ws, entry) is not None
    )
    # Ground each citation TOLERANTLY: a citation is real if it resolves to a node the model saw,
    # even when the model wrote it verbosely ("PLAY.exe get_node: ... deterministic") instead of the
    # bare id. Only a citation that maps to NO node counts as a hallucination — the check verifies the
    # claim is anchored to a real fact, not that the model echoed an exact string (general, not
    # tuned to one model's formatting).
    matched = {c: match_citation(str(c), node_ids) for c in cites}
    verdict["grounding"] = {
        "entry_exists": entry_launchable,
        "entry_in_graph": bool(entry) and entry in node_ids,
        "citations_valid": sum(1 for m in matched.values() if m),
        "citations_hallucinated": [c for c, m in matched.items() if not m],
        "steps": steps,
    }
    return verdict


__all__ = ["graph_accessors", "identify", "match_citation", "score_entry_candidates"]
