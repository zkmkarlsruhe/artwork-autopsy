"""GATES — deterministic done/convergence gates + the researcher-scoping HITL gates (§P3 ``gates.py``).

The static rounds are the external verifier (DESIGN §3.4): :func:`deterministic_done_gate` +
:func:`kb_unchanged` decide done vs done-partial and no-progress. The scope gates hand a decision that
is genuinely undecidable by heuristic to the RESEARCHER — :func:`_network_scope_gate` (which of many
endpoints are artwork-essential) and :func:`_commodity_scope_gate` (artist's own jar vs bundled
dependency) — with durable, ask-once persistence. Headless: no ask → flag + record, never auto-resolve.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable
from typing import TypedDict

from autopsy.domain.behavior import classify_commodity_members
from autopsy.domain.graph import network_edges_resolved_or_flagged
from autopsy.domain.model import (
    Authority,
    Finding,
    IntakeReport,
    Layer,
    NetworkEndpoint,
)
from autopsy.domain.phases._shared import _under_any_root
from autopsy.domain.runtime_graph import NodeRole

#: Default cap on the static-1 all-files pass network endpoints: above this many distinct network
#: endpoints, hand scoping to the researcher (see _network_scope_gate).
_DEFAULT_AUTO_NETWORK_CAP = 10


def deterministic_done_gate(kb: IntakeReport) -> bool:
    """DONE requires DETERMINISTIC corroboration + GRAPH COMPLETENESS (STRUCTURAL_LOOP.md §5):

    1. the entry point was resolved by a header/manifest (authority = deterministic), AND
    2. the dependency graph is closed (no 'open' edges; 'requires-execution' counts as flagged), AND
    3. every important node has been read deeply (or there are none), AND
    4. network edges are resolved-or-flagged, AND
    5. the entry point is NOT inside a subtree that scoping collapsed as an opaque dependency.

    (5) exists because the run that produced it looked complete. On 2026-09-06 the scoping specialist
    collapsed a bundle's whole ``lc475`` tree — 274 files, the entire Mac half of a two-machine
    installation — as "likely a bundled demo/sample", logged the contradiction itself
    (``phases/scope.py``: "entry point … is inside an opaque dependency"), and this gate still
    returned PASS. A report that silently drops half the work and calls itself done is worse than one
    that admits it is partial: the reader has no way to tell. The contradiction was already recorded;
    it just never reached the decision.
    """
    ep = kb.entry_point
    entry_resolved = ep is not None and ep.authority == Authority.DETERMINISTIC
    deps = kb.layers.guest.dependency_graph
    graph_closed = all(d.status in ("closed", "requires-execution") for d in deps)
    graph = kb.run_graph
    # NETWORK nodes can never be deep-read (an external endpoint has no local bytes) — the cartographer
    # overlay marks reached endpoints ``important`` (graph_refine.map_endpoint), so folding them into the
    # deep-read read-list would wedge the gate at DONE_PARTIAL forever. They are governed by ``net_ok``.
    important_read = all(
        n.deep_read or n.id.startswith("__")
        for n in graph.important_nodes()
        if n.role is not NodeRole.NETWORK
    )
    net_ok = network_edges_resolved_or_flagged(graph)
    entry_visible = not _entry_inside_opaque(kb)
    return entry_resolved and graph_closed and important_read and net_ok and entry_visible


def _entry_inside_opaque(kb: IntakeReport) -> bool:
    """Whether the entry point sits inside a subtree scoping collapsed as an opaque dependency.

    Two readings of the same bundle cannot both be right: either the tree holding the entry point is
    the artwork, or it is a bundled dependency to provision in the VM. While that stands unresolved
    the analysis is PARTIAL, and saying so is the point.
    """
    ep = kb.entry_point
    if ep is None:
        return False
    roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    return bool(roots) and _under_any_root(ep.path, roots)


def kb_unchanged(before: int, after: int) -> bool:
    """No-progress circuit-breaker (DESIGN §3.3): true when a full round changed nothing."""
    return before == after


#: Circle-check answer parsing: GO-words win over STOP-words (so "no problem, keep going" continues).
#: An empty / ambiguous answer defaults to CONTINUE — we NEVER stop-by-default (the goal is to solve
#: the work; only an explicit researcher "stop" ends it early).
_GO_WORDS = frozenset(
    {"go", "keep", "continue", "yes", "proceed", "more", "deeper", "further", "on"}
)
_STOP_WORDS = frozenset(
    {"stop", "halt", "enough", "abort", "quit", "finalize", "cease", "no", "done"}
)


def _researcher_stops(answer: str | None) -> bool:
    """Interpret a circle-check reply. Default CONTINUE (never kill): only an explicit stop ends it."""
    toks = set(re.findall(r"[a-z]+", (answer or "").lower()))
    if toks & _GO_WORDS:
        return False
    return bool(toks & _STOP_WORDS)


def _endpoint_host(url: str) -> str:
    """The bare host of an endpoint string, for grouping ('http://www.x.org/a' → 'www.x.org')."""
    s = str(url).strip()
    s = s.split("://", 1)[-1]
    return s.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0] or s[:40]


class _ScopeSummary(TypedDict):
    hosts: int
    text: str


def _endpoint_label(e: NetworkEndpoint) -> str:
    """A URL plus its advisory identity hint (when the cheap prior ran) — what the researcher reads."""
    url = getattr(e, "url", "")
    hint = getattr(e, "hint", "")
    return f"{url} [{hint}]" if hint else url


def _network_scope_summary(endpoints: list[NetworkEndpoint]) -> _ScopeSummary:
    """A digestible 'proper amount' for the researcher: endpoints grouped BY HOST (count + a few
    examples), most-populous first — not a raw dump of hundreds of URLs. Each example carries its
    advisory URL-identity hint (``_url_hint_phase``) so the researcher starts from a warm prior."""
    groups: dict[str, list[NetworkEndpoint]] = {}
    for e in endpoints:
        groups.setdefault(_endpoint_host(getattr(e, "url", "")), []).append(e)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    lines = []
    for host, eps in ordered[:20]:
        examples = "; ".join(_endpoint_label(e) for e in eps[:2])
        more = f" (+{len(eps) - 2} more)" if len(eps) > 2 else ""
        lines.append(f"  {host} — {len(eps)} endpoint(s): {examples}{more}")
    if len(ordered) > 20:
        lines.append(f"  … +{len(ordered) - 20} more host(s)")
    return {"hosts": len(groups), "text": "\n".join(lines)}


def endpoint_discount_reason(e: NetworkEndpoint, *, runtime_hosts: set[str]) -> str:
    """Why this endpoint is NOT an artwork endpoint to pursue — a demotion reason — or ``""`` when it
    IS an artwork candidate. SINGLE SOURCE OF TRUTH for the network-scope gate's threshold discount
    (below) AND the report's judged-vs-recorded split (``report_html``): the two must agree, else the
    report shows in the "judged" table endpoints the gate already discounted (the endpoint-demotion
    miss — runtime-plumbing + XMP-namespace URLs cluttering the artwork table).

    Two demotion classes: definitionally-universal COMMODITY infra (``e.commodity``, deterministic) and
    RUNTIME provisioning (``origin=runtime`` or a host the detected runtime phones home to — the runtime
    fetching its OWN components, never the artwork reaching out). ``runtime_hosts`` is precomputed once
    by the caller (``runtime_provisioning_hosts``)."""
    if getattr(e, "commodity", ""):
        return str(e.commodity)
    origin = str(getattr(e, "origin", "")).strip().lower()
    host = _endpoint_host(getattr(e, "url", "")).lower()
    if origin == "runtime" or (host and host in runtime_hosts):
        return "runtime — the runtime provisioning its own components (not an artwork call)"
    return ""


def runtime_provisioning_hosts(kb: IntakeReport) -> set[str]:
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
    kb: IntakeReport,
    *,
    threshold: int,
    ask: Callable[[str], str | None] | None,
    recall_scope: Callable[[], str | None] | None = None,
    remember_scope: Callable[[str], None] | None = None,
) -> None:
    """When more DISTINCT network endpoints are mined than the automated system should try to judge,
    STOP auto-evaluating and hand the scoping decision to the RESEARCHER (marc's rule: choosing which
    of hundreds of URLs are artwork-essential is not an automated call). Records every endpoint in the
    layer (extraction stays complete), flags the run, and — if a researcher is reachable (blocking
    ``ask``) — asks them to scope with a proper grouped summary. Headless: no ask, so it stays
    unscoped → the analyst records but does NOT auto-resolve (honest partial). Idempotent.

    DURABLE, ASK-ONCE: the researcher's answer is a per-JOB decision, not per-attempt state. The kb is
    rebuilt from scratch on every crash-requeue (``max_attempts``) and each analyst session, so without
    persistence the gate would re-ask the SAME question every time. ``recall_scope`` returns a prior
    durable decision — when present the gate REUSES it (no ask); ``remember_scope`` persists a fresh
    answer so the next attempt/session inherits it. Both optional (headless / tests pass neither).

    RUNTIME-endpoint discount: a runtime provisioning its own components (catalog ``known_endpoints``,
    origin=runtime — e.g. the Director Xtras auto-download host) is NOT an artwork endpoint to scope, so
    it does NOT count toward the threshold. Otherwise a handful of runtime download URLs would trip the
    gate and suppress characterisation of the ONE genuine backend the work reaches (the runtime-download-
    noise case: 9 Macromedia Xtras URLs pushing 3 real endpoints past the cap).

    COMMODITY-endpoint discount: the same logic for definitionally-universal infrastructure (OS/runtime
    auto-update, PKI revocation, time-sync, XML/RDF namespace, telemetry) stamped by
    ``_commodity_endpoint_phase`` — recorded, but not an artwork endpoint to scope, so discounted too."""
    if threshold <= 0 or kb.network_scope_required:
        return
    all_eps = kb.layers.network.endpoints
    runtime_hosts = runtime_provisioning_hosts(kb)

    def _is_discounted(e: NetworkEndpoint) -> bool:
        return bool(endpoint_discount_reason(e, runtime_hosts=runtime_hosts))

    eps = [e for e in all_eps if not _is_discounted(e)]  # artwork-candidate endpoints only
    n = len(eps)
    discounted = len(all_eps) - n
    if n <= threshold:
        if discounted and n:
            kb.phase_trace.append(
                f"network-scope: {len(all_eps)} endpoint(s), {discounted} runtime/commodity "
                f"discounted → {n} artwork endpoint(s) within the auto-eval cap ({threshold})"
            )
        return
    kb.network_scope_required = True
    summary = _network_scope_summary(eps)
    disc_note = f" ({discounted} runtime/commodity discounted)" if discounted else ""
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
    prior = None
    if recall_scope is not None:
        with contextlib.suppress(Exception):
            prior = recall_scope()
    if prior and str(prior).strip():
        # A durable decision from an earlier attempt/session — REUSE it, never re-ask what was answered.
        kb.network_scoped = True
        detail["researcher_scope"] = str(prior).strip()[:500]
        kb.phase_trace.append(
            "network-scope: reusing the researcher's prior scoping decision (not re-asking)"
        )
    elif ask is not None:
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
            if (
                remember_scope is not None
            ):  # persist so a retry/next session inherits it, never re-asks
                with contextlib.suppress(Exception):
                    remember_scope(str(answer).strip())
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


def _commodity_scope_gate(
    kb: IntakeReport, *, ask: Callable[[str], str | None] | None = None
) -> None:
    """The BUNDLED-COMMODITY parallel of :func:`_network_scope_gate` (marc's HITL decision).

    The deterministic scoping signals split a work's bundled files into CONFIDENT commodity — a
    prevalence-hash hit, an auto-opaque vendored subtree, a machine-generated file: clearly not the
    artist's authorship, safe to auto-subtract — and AMBIGUOUS ones: a version-named library artifact
    that is STRUCTURALLY identical to a dependency jar yet could be the artist's OWN versioned jar (a
    gradle app jar ``SurfaceBrowser-1.2.jar``). That "artist's own vs third-party lib" call is
    genuinely undecidable by heuristic — a conservator's judgement. So, exactly like the network-scope
    gate hands endpoint scoping to the researcher, this surfaces the ambiguous jars for confirmation
    (a blocking ``ask`` when wired; headless it just flags + records). The researcher's answer
    OVERRIDES the tag (it was always an extracted signal, not a verdict)."""
    verdicts = classify_commodity_members(kb)
    if not verdicts:
        return
    confident = sorted(m for m, v in verdicts.items() if v.confidence == "confident")
    ambiguous = sorted(m for m, v in verdicts.items() if v.confidence == "ambiguous")
    n, m = len(confident), len(ambiguous)
    if not ambiguous:
        if confident:
            kb.phase_trace.append(
                f"commodity-scope: {n} bundled file(s) auto-subtracted as commodity; 0 ambiguous"
            )
        return
    listing = "\n".join(f"  - {a}" for a in ambiguous[:50])
    kb.phase_trace.append(
        f"commodity-scope: {n} bundled file(s) auto-subtracted as commodity; {m} version-named "
        "jar(s) AMBIGUOUS (could be the artist's own) — researcher confirmation required"
    )
    detail: dict[str, object] = {
        "signal": "commodity-scope",
        "confident_count": n,
        "ambiguous_count": m,
        "ambiguous_members": ambiguous[:200],
    }
    if ask is not None:
        question = (
            f"{n} bundled file(s) are clearly commodity (auto-subtracted). {m} version-named jar(s) "
            "are AMBIGUOUS — structurally a third-party library, but they could be the artist's OWN "
            "versioned jar. Which of these are the AUTHORED work (vs a bundled dependency)?\n\n"
            + listing
        )
        answer = None
        with contextlib.suppress(Exception):
            answer = ask(question)
        if answer and str(answer).strip():
            detail["researcher_scope"] = str(answer).strip()[:500]
            kb.phase_trace.append(
                "commodity-scope: researcher provided authored/commodity guidance"
            )
    kb.findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.GUEST,
            summary=(
                f"{n} bundled file(s) auto-subtracted as commodity; {m} version-named jar(s) are "
                "AMBIGUOUS (could be the artist's own) — a researcher must confirm which are authored"
            ),
            evidence=listing[:2000],
            source_tool="commodity-scope-gate",
            target_path="",
            detail=detail,
        )
    )
