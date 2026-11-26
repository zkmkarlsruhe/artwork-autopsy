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
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    NetworkEndpoint,
    authority_rank,
)
from autopsy.domain.phases._shared import _under_any_root
from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.url_hygiene import (
    cluster_by_template,
    endpoint_host,
    endpoint_template,
    is_endpoint_address,
)

#: Default cap on the static-1 all-files pass network endpoints: above this many distinct network
#: endpoints, hand scoping to the researcher (see _network_scope_gate).
_DEFAULT_AUTO_NETWORK_CAP = 10


def entry_resolved(ep: EntryPoint | None) -> bool:
    """Whether the entry point is settled: read from the bytes, stated by a human, or named by the
    publisher's own shipped documentation. An LLM pick stays a guess — an open question."""
    return ep is not None and authority_rank(ep.authority) >= authority_rank(Authority.PUBLISHER)


def deterministic_done_gate(kb: IntakeReport) -> bool:
    """DONE requires DETERMINISTIC corroboration + GRAPH COMPLETENESS (STRUCTURAL_LOOP.md §5):

    1. the entry point is resolved (:func:`entry_resolved` — header/manifest, human, or the
       publisher's documentation; never an LLM guess), AND
    2. the dependency graph is closed (no 'open' edges; 'requires-execution' counts as flagged), AND
    3. every important node has been read deeply (or there are none), AND
    4. network edges are resolved-or-flagged, AND
    5. the entry point is NOT inside a subtree that scoping collapsed as an opaque dependency, AND
    6. a MANDATORY endpoint review was answered (:func:`mandatory_review_unanswered`).

    (5) exists because the run that produced it looked complete. On 2026-09-06 the scoping specialist
    collapsed a bundle's whole ``lc475`` tree — 274 files, the entire Mac half of a two-machine
    installation — as "likely a bundled demo/sample", logged the contradiction itself
    (``phases/scope.py``: "entry point … is inside an opaque dependency"), and this gate still
    returned PASS. A report that silently drops half the work and calls itself done is worse than one
    that admits it is partial: the reader has no way to tell. The contradiction was already recorded;
    it just never reached the decision.
    """
    ep = kb.entry_point
    resolved = entry_resolved(ep)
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
    reviewed = not mandatory_review_unanswered(kb)
    return resolved and graph_closed and important_read and net_ok and entry_visible and reviewed


def mandatory_review_unanswered(kb: IntakeReport) -> bool:
    """A reader found network-operation sites and MANDATED an endpoint review, and the analysis
    produced neither a recorded endpoint nor an explicit analyst statement about the endpoints.

    The 2026-10-07 regression: a networked Director work (getNetText over a user-built URL) closed
    its session with ``endpoints=0`` and the gate said PASS, so the record called the work offline.
    A review that yields nothing is only an answer when the analyst SAYS what the network does
    (an endpoint note: "the address is typed by the visitor", "no reachable endpoint because …").
    Auto-recorded observations (``observed-unjudged``, notes marked ``auto``) are not that answer.
    """
    if not any(isinstance(f.detail, dict) and f.detail.get("mandate") for f in kb.findings):
        return False
    recorded = any(
        f.kind == "dead-link"
        and isinstance(f.detail, dict)
        and f.detail.get("via") == "investigator"
        and str(f.detail.get("origin") or "") != "observed-unjudged"
        for f in kb.findings
    )
    stated = kb.investigation is not None and any(
        str(n.get("kind")) == "endpoint"
        and not n.get("auto")
        and (text := str(n.get("summary") or "").strip())
        and not is_endpoint_address(text)
        for n in kb.investigation.notes
    )
    return not (recorded or stated)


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


class _ScopeSummary(TypedDict):
    hosts: int
    clusters: int
    text: str
    representatives: list[dict[str, object]]


#: One address per host+path cluster the analyst still reviews when the researcher leaves the
#: scope undecided (a bounded set, not every address).
_MAX_REPRESENTATIVES = 40


def _endpoint_label(e: NetworkEndpoint) -> str:
    """A URL plus its advisory identity hint (when the cheap prior ran) — what the researcher reads."""
    url = getattr(e, "url", "")
    hint = getattr(e, "hint", "")
    return f"{url} [{hint}]" if hint else url


def _network_scope_summary(endpoints: list[NetworkEndpoint]) -> _ScopeSummary:
    """A digestible 'proper amount' for the researcher: endpoints grouped by HOST + PATH TEMPLATE
    (``url_hygiene.endpoint_template`` — ids/coordinates abstracted), count + a few examples,
    most-populous first — not a raw dump of hundreds of URLs. Each example carries its advisory
    URL-identity hint (``_url_hint_phase``) so the researcher starts from a warm prior."""
    clusters = cluster_by_template(endpoints, lambda e: getattr(e, "url", ""))
    lines = []
    for tpl, eps in clusters[:20]:
        examples = "; ".join(_endpoint_label(e) for e in eps[:2])
        more = f" (+{len(eps) - 2} more)" if len(eps) > 2 else ""
        lines.append(f"  {tpl} — {len(eps)} endpoint(s): {examples}{more}")
    if len(clusters) > 20:
        lines.append(f"  … +{len(clusters) - 20} more cluster(s)")
    hosts = {endpoint_host(getattr(e, "url", "")) for e in endpoints}
    # ponytail: first _MAX_REPRESENTATIVES clusters (most populous first); a work with more
    # clusters than that leaves the tail to the researcher — raise the cap if that is ever seen.
    reps = [
        {"url": str(getattr(eps[0], "url", "")), "template": tpl, "count": len(eps)}
        for tpl, eps in clusters[:_MAX_REPRESENTATIVES]
    ]
    return {
        "hosts": len(hosts),
        "clusters": len(clusters),
        "text": "\n".join(lines),
        "representatives": reps,
    }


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
    host = endpoint_host(getattr(e, "url", ""))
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
            # a catalog row may name several hosts ("www.x.com / x.com"): every one counts
            for part in str(d.get("url", "")).split():
                if part != "/" and (host := endpoint_host(part)):
                    hosts.add(host)
    return hosts


def _record_endpoint_clusters(
    kb: IntakeReport, eps: list[NetworkEndpoint], *, n: int, k: int, threshold: int, text: str
) -> None:
    """More endpoints than the cap, but they reduce to ≤ cap host+path-pattern clusters (a grid of
    ``/map/{n}-{n}.html`` pages is ONE thing the work reaches, not hundreds of decisions): proceed
    WITHOUT asking and record the clustering so the analyst judges per cluster and the report can
    show it. Idempotent (one record per run)."""
    if any(f.detail.get("signal") == "network-clusters" for f in kb.findings):
        return
    clusters = cluster_by_template(eps, lambda e: getattr(e, "url", ""))
    kb.phase_trace.append(
        f"network-scope: {n} fetched endpoint(s) reduce to {k} host+path-pattern cluster(s), within "
        f"the auto-eval threshold ({threshold}) — not gated, judged per cluster"
    )
    kb.findings.append(
        Finding(
            kind="note",
            layer=Layer.NETWORK,
            summary=(
                f"{n} network endpoint(s) reduce to {k} host+path-pattern cluster(s) — judge each "
                "cluster once; the verdict applies to every member"
            ),
            evidence=text[:2000],
            source_tool="network-scope-gate",
            target_path="",
            detail={
                "signal": "network-clusters",
                "endpoint_count": n,
                "cluster_count": k,
                "threshold": threshold,
                "clusters": [
                    {
                        "template": tpl,
                        "count": len(members),
                        "examples": [getattr(e, "url", "") for e in members[:3]],
                    }
                    for tpl, members in clusters
                ],
            },
        )
    )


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
    ``_commodity_endpoint_phase`` — recorded, but not an artwork endpoint to scope, so discounted too.

    PATTERN CLUSTERS, not raw URLs: the cap counts host+path-template clusters
    (``url_hygiene.endpoint_template``). Hundreds of URLs on one host differing only in
    ids/coordinates are one decision; when everything reduces to ≤ ``threshold`` clusters the gate
    does not ask and records the clustering (:func:`_record_endpoint_clusters`) instead.

    FETCHED HOSTS ONLY: of the artwork candidates, only endpoints on a host the work FETCHES
    (``classify_network_use(kb).fetched`` — loaded by code or automatically by the page/runtime, the
    same classification the report uses) count and are asked about. A link the user opens or an
    address only named in a document is not a call to revive; those are recorded in the trace and
    the finding as "not gated", never scoped."""
    if threshold <= 0 or kb.network_scope_required:
        return
    from autopsy.domain.network_profile import classify_network_use  # imports this module

    all_eps = kb.layers.network.endpoints
    runtime_hosts = runtime_provisioning_hosts(kb)
    # recomputed here: the commodity-endpoint phase ran after ``project`` stored it
    use = kb.layers.network.network_use = classify_network_use(kb)
    fetched = set(use.fetched)

    def _is_discounted(e: NetworkEndpoint) -> bool:
        return bool(endpoint_discount_reason(e, runtime_hosts=runtime_hosts))

    cands = [e for e in all_eps if not _is_discounted(e)]  # artwork-candidate endpoints
    discounted = len(all_eps) - len(cands)
    eps = [e for e in cands if endpoint_host(e.url) in fetched]
    n = len(eps)
    not_gated = (
        f"{len(use.opened)} opened link host(s) and {len(use.mentioned)} mentioned address host(s) "
        f"not gated ({len(cands) - n} endpoint(s) on hosts the work does not fetch)"
    )
    if use.opened or use.mentioned:
        kb.phase_trace.append(f"network-scope: {not_gated}")
    if n <= threshold:
        if discounted and n:
            kb.phase_trace.append(
                f"network-scope: {len(all_eps)} endpoint(s), {discounted} runtime/commodity "
                f"discounted → {n} fetched endpoint(s) within the auto-eval cap ({threshold})"
            )
        return
    summary = _network_scope_summary(eps)
    k = summary["clusters"]
    if k <= threshold:
        _record_endpoint_clusters(kb, eps, n=n, k=k, threshold=threshold, text=summary["text"])
        return
    kb.network_scope_required = True
    disc_note = f" ({discounted} runtime/commodity discounted)" if discounted else ""
    kb.phase_trace.append(
        f"network-scope: {n} fetched endpoint(s){disc_note} in {k} host+path-pattern cluster(s) "
        f"across {summary['hosts']} host(s) exceed the auto-eval threshold ({threshold}) — "
        "researcher scoping required (NOT auto-evaluated)"
    )
    detail: dict[str, object] = {
        "signal": "network-scope",
        "endpoint_count": n,
        "cluster_count": k,
        "runtime_discounted": discounted,
        "host_count": summary["hosts"],
        "threshold": threshold,
        "representatives": summary["representatives"],
        "opened_not_gated": use.opened[:50],
        "mentioned_not_gated": use.mentioned[:50],
    }
    prior = None
    if recall_scope is not None:
        with contextlib.suppress(Exception):
            prior = recall_scope()
    gated_hosts = sorted({endpoint_host(e.url) for e in eps})
    if prior and str(prior).strip():
        # A durable decision from an earlier attempt/session — REUSE it, never re-ask what was answered.
        kb.network_scoped = True
        detail["researcher_scope"] = str(prior).strip()[:500]
        detail["researcher_scope_decided"] = scope_answer_decides(str(prior), gated_hosts)
        kb.phase_trace.append(
            "network-scope: reusing the researcher's prior scoping decision (not re-asking)"
        )
    elif ask is not None:
        question = (
            f"This work fetches from {n} distinct network endpoint(s) in {k} host+path-pattern "
            f"cluster(s) across {summary['hosts']} host(s) — too many for me to judge which are "
            "artwork-essential vs runtime/incidental. Which should I pursue (e.g. a host, a "
            "cluster, or 'none')?\n\n" + summary["text"]
        )
        answer = None
        with contextlib.suppress(Exception):
            answer = ask(question)
        if answer and str(answer).strip():
            kb.network_scoped = True
            detail["researcher_scope"] = str(answer).strip()[:500]
            detail["researcher_scope_decided"] = scope_answer_decides(str(answer), gated_hosts)
            kb.phase_trace.append(
                "network-scope: researcher provided scoping guidance"
                if detail["researcher_scope_decided"]
                else "network-scope: the researcher does not know — scope left to the files"
            )
            if (
                remember_scope is not None
            ):  # persist so a retry/next session inherits it, never re-asks
                with contextlib.suppress(Exception):
                    remember_scope(str(answer).strip())
    kb.findings.append(
        Finding(
            kind="fidelity_risk",
            layer=Layer.NETWORK,
            # reader words: this line is the report's risk; the gate's counts stay in ``detail``
            summary=(
                f"the work fetches pages from {summary['hosts']} web "
                f"{'host' if summary['hosts'] == 1 else 'hosts'} while it runs ({n} addresses); "
                + (
                    SCOPE_DECIDED_WORDS
                    if detail.get("researcher_scope_decided")
                    else SCOPE_OPEN_WORDS
                )
            ),
            evidence=(summary["text"][:1800] + f"\n{not_gated}"),
            source_tool="network-scope-gate",
            target_path="",
            detail=detail,
        )
    )


#: A trailing placeholder segment an analyst writes for a constructed address (``/{url}``, ``/<URL>``).
#: Not the id tokens :func:`endpoint_template` writes itself (``/items/{n}`` stays an item).
_PLACEHOLDER_TAIL = re.compile(r"(?:/(?:\{(?!(?:n|hex|uuid|v)\})[^/]*\}|<[^/]*>))+$")


def endpoint_identity(url: str) -> str:
    """The host + path a verdict and a representative are matched on: scheme, query, fragment,
    a trailing slash and a trailing placeholder segment dropped (``http://H/a/?q=1``, ``h/a`` and
    ``https://h/a/{url}`` are one address); the host is lowercase, the path keeps its case; ids
    abstracted as in :func:`endpoint_template`."""
    tpl = endpoint_template(url).split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return _PLACEHOLDER_TAIL.sub("", tpl).rstrip("/")


def _literal_path(url: str) -> str:
    """The lowercase path of an address as written (no query, fragment or trailing slash)."""
    path = url.split("://", 1)[-1].partition("/")[2]
    return path.split("?", 1)[0].split("#", 1)[0].rstrip("/").lower()


def representative_verdicts(kb: IntakeReport) -> dict[str, str]:
    """Each network-scope representative's state while the scope is undecided, by its address:
    the origin the analyst recorded for it (``record_endpoint``); ``excluded: <why>`` when it is not
    a fixed address to judge (the work's own site in the copy, a page handed to a server-side
    script, runtime/commodity, or no longer classed as fetched — an install source, a link, a
    mention); ``undetermined`` when the analyst touched it without a verdict (observed only);
    else ``pending``. Matched on :func:`endpoint_identity`; a bare-host representative is covered
    by a verdict anywhere on its host. ``{}`` without a gate or once the researcher decided."""
    # synthesis and network_profile import this module
    from autopsy.domain.commodity_endpoints import is_commodity
    from autopsy.domain.network_profile import classify_network_use
    from autopsy.domain.phases.synthesis import copy_members, fetch_split, scope_decided

    if not kb.network_scope_required or scope_decided(kb):
        return {}
    reps = next(
        (
            f.detail.get("representatives")
            for f in kb.findings
            if isinstance(f.detail, dict) and f.detail.get("signal") == "network-scope"
        ),
        None,
    )
    by_id: dict[str, str] = {}  # identity -> recorded origin ("" = observed, no verdict)
    by_host: dict[str, str] = {}
    for f in kb.findings:
        if f.kind != "dead-link" or not str(f.source_tool).startswith("investigate"):
            continue
        url = str(f.detail.get("url") or "")
        origin = str(f.detail.get("origin") or "")
        origin = "" if origin == "observed-unjudged" else origin
        for key, table in ((endpoint_identity(url), by_id), (endpoint_host(url), by_host)):
            if key and not table.get(key):
                table[key] = origin
    use = classify_network_use(kb)
    _fixed, chosen, own_hosts, _scripts = fetch_split(kb, use.fetched)
    own = {h.lower() for h in own_hosts}
    why = {h.lower(): "a page handed to a server-side script" for h in chosen}
    own_paths = {m.split("/", 1)[1].lower() for m in copy_members(kb) if "/" in m}
    runtime = runtime_provisioning_hosts(kb)
    fetched = {h.lower() for h in use.fetched}
    out: dict[str, str] = {}
    for d in reps if isinstance(reps, list) else []:
        url = str(d.get("url") or "") if isinstance(d, dict) else ""
        if not url:
            continue
        key, host = endpoint_identity(url), endpoint_host(url)
        seen = by_id.get(key) if key in by_id else by_host.get(host) if key == host else None
        if seen:
            out[url] = seen
        elif host in why:
            out[url] = f"excluded: {why[host]}"
        elif host in own and _literal_path(url) in own_paths | {""}:
            out[url] = "excluded: the work's own site (in the copy)"  # an absent path stays open
        elif host in runtime or is_commodity(url):
            out[url] = "excluded: runtime/commodity"
        elif host not in fetched:
            out[url] = "excluded: not fetched (an install source, a link or a mention)"
        else:
            out[url] = "pending" if seen is None else "undetermined"
    return out


def unrecorded_representatives(kb: IntakeReport) -> list[str]:
    """The representatives still ``pending`` (:func:`representative_verdicts`) — the set the
    analyst's "complete" must cover. ``[]`` when there is no gate or the researcher decided."""
    return [u for u, v in representative_verdicts(kb).items() if v == "pending"]


def settle_representatives(kb: IntakeReport) -> int:
    """At the end of the analyst loop: write every representative's state onto the network-scope
    finding (``representative_verdicts``), a still-pending one as ``undetermined`` — handled, not
    judged. Returns how many were left undetermined that way."""
    states = representative_verdicts(kb)
    gate = next((f for f in kb.findings if f.detail.get("signal") == "network-scope"), None)
    if not states or gate is None:
        return 0
    left = sum(v == "pending" for v in states.values())
    gate.detail["representative_verdicts"] = {
        u: "undetermined" if v == "pending" else v for u, v in states.items()
    }
    return left


#: The network-scope risk's closing words, by whether the researcher's reply decided anything.
SCOPE_DECIDED_WORDS = "the researcher named which of these to follow"
SCOPE_OPEN_WORDS = "which of these the work needs is open"
#: A reply that only says the researcher does not know (the blind-run answer "Unknown to the
#: researcher … answer from the contents" is one).
_IGNORANCE = re.compile(
    r"\b(?:unknown|not known|don'?t know|do not know|no idea|unsure|not sure|cannot say"
    r"|can'?t say|no information|answer from)\b",
    re.IGNORECASE,
)


def scope_answer_decides(answer: str, hosts: list[str]) -> bool:
    """Whether a reply to the network-scope question DECIDES something: it names one of the gated
    hosts, or it says something without saying the researcher does not know. A reply is not a
    decision just because it arrived."""
    # ponytail: wording heuristic; a structured scope form is the upgrade if replies get subtler.
    low = str(answer or "").lower()
    if not low.strip():
        return False
    if any(h and h.lower() in low for h in hosts):
        return True
    return not _IGNORANCE.search(low)


def _commodity_scope_gate(
    kb: IntakeReport, *, ask: Callable[[str], str | None] | None = None
) -> None:
    """The BUNDLED-COMMODITY parallel of :func:`_network_scope_gate` (marc's HITL decision).

    The deterministic scoping signals split a work's bundled files into CONFIDENT commodity — a
    prevalence-hash hit, an auto-opaque vendored subtree, a machine-generated file: clearly not the
    artist's authorship, safe to auto-subtract — and AMBIGUOUS ones: a version-named library artifact
    that is STRUCTURALLY identical to a dependency jar yet could be the artist's OWN versioned jar (a
    gradle app jar ``Strata-1.2.jar``). That "artist's own vs third-party lib" call is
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
