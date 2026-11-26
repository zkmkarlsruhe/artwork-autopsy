"""Prompt-lead assembly — the deterministic leads that seed an analyst session (doctrine intact).

Split out of the former monolithic ``investigate.py`` (module-split P1). Framework-free."""

from __future__ import annotations

import json
import re
from pathlib import Path

from autopsy.ai.graph_nav import score_entry_candidates
from autopsy.ai.investigate.deps import InvestigationDeps
from autopsy.domain.model import IntakeReport
from autopsy.domain.own_records import is_own_record
from autopsy.domain.phases.gates import entry_resolved, unrecorded_representatives
from autopsy.domain.phases.synthesis import identity_facts, scope_decided, shipped_documentation
from autopsy.domain.url_hygiene import endpoint_host, endpoint_template

# ── prompt-lead bounds (leads are seeds, not the corpus) ─────────────────────────────────────
_MAX_LEAD_BLOCKS = 12
#: Mandatory-review tag on a line naming only addresses ``network_use`` classes as mentioned.
_NAMED_ONLY = (
    "  [named only: no fetching call found — no verdict needed unless you find the call using it]"
)
_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>()]+", re.I)
_MAX_INDICATOR_LINES = (
    120  # one line per distinct net indicator (cheap; the literal is in the prompt)
)
_MAX_LEAD_BLOCK_CHARS = 400
_MAX_TREE_PROMPT_LINES = 80


def _tree_summary(deps: InvestigationDeps, limit: int = _MAX_TREE_PROMPT_LINES) -> str:
    lines: list[str] = []
    for lbl, root in deps.roots:
        lines.append(f"[{lbl}] {root.name}/")
        for p in sorted(root.rglob("*")):
            if len(lines) >= limit:
                lines.append("… (tree truncated — use list_tree)")
                return "\n".join(lines)
            if p.is_file() and not is_own_record(p):
                lines.append(f"  {lbl}:{p.relative_to(root).as_posix()} ({p.stat().st_size}B)")
    return "\n".join(lines)


def _unreached_members(kb: IntakeReport, cap: int = 15) -> list[str]:
    """Member nodes with NO edge path from the entry node (the design's residual-sweep flag:
    a config file nothing references, a second launcher, a stray payload). Empty when there is
    no graph or no entry node."""
    graph = kb.run_graph
    if graph is None or not graph.nodes:
        return []
    adj: dict[str, list[str]] = {}
    for e in graph.edges:
        adj.setdefault(e.src, []).append(e.dst)
        adj.setdefault(e.dst, []).append(e.src)  # undirected reach: "connected to the entry web"
    entry = next((n.id for n in graph.nodes if n.role.value == "entry"), None)
    if entry is None:
        ep = kb.entry_point.path if kb.entry_point is not None else None
        entry = next((n.id for n in graph.nodes if ep and n.id == ep), None)
    if entry is None:
        return []
    seen = {entry}
    stack = [entry]
    while stack:
        for m in adj.get(stack.pop(), []):
            if m not in seen:
                seen.add(m)
                stack.append(m)
    out = [
        f"{n.id} [{n.role.value}]"
        for n in graph.nodes
        if n.id not in seen
        and not n.id.startswith("__")
        and n.role.value not in ("network", "dll", "runtime")
    ]
    return out[:cap]


#: Code-semantics finding kinds surfaced as SERVER-SIDE / CONTROL-FLOW leads, in RENDER PRIORITY —
#: the crown jewels first (a dispatcher / front controller, a remote-code include, a scrape/fetch, an
#: exec sink), then the many low-signal auth-gate + runtime-version rows. The priority is the fix for
#: a real bug: a bundle with 65 runtime-constraint + 9 behaviour rows pushed the front controller and
#: the remote-file-include PAST the render cap, so the analyst never saw its two most important leads.
#: Kind-keyed → corpus-general (a PHP backend, a shell tool, a Director net-Lingo probe all land here).
_CODESEM_KIND_PRIORITY: dict[str, int] = {
    "control-flow": 0,  # dispatcher / front controller — the routing spine
    "remote-include": 1,  # RFI — include()s remote CODE (a dead host = the work is broken)
    "fetch-mechanism": 2,  # how it pulls content (scrape / API / download) + the host
    "exec-sink": 3,  # shells out to an external command/script
    "runtime-constraint": 4,  # runtime-version ceiling (PHP <= 5.6 etc.)
    "behavior": 5,  # auth gates / curation / misc behaviours
}
#: Kinds whose finding carries a concrete net HOST (``detail['host']``) — the work's OWN net
#: dependencies. Surfaced as artwork-essential endpoints so a restorer sees them even when the
#: network-scope gate parks the hundreds of scraped endpoints.
_CODESEM_NET_KINDS = ("remote-include", "fetch-mechanism")
_MAX_CODESEM_LEAD_ROWS = 60


def _node_id_for_target(target: str | None, node_ids: set[str]) -> str | None:
    """Resolve a finding's absolute ``target_path`` to the run-graph node id it belongs to — the
    CITABLE anchor. Node ids are workspace-relative paths (``bundle/backend/x.php``); a finding's
    target is the absolute on-disk path whose tail IS that node id. Longest tail match wins so a
    specific member beats a shorter path it contains (path-component boundary, never a substring)."""
    if not target:
        return None
    t = str(target).replace("\\", "/")
    hits = [n for n in node_ids if n and (t == n or t.endswith("/" + n))]
    return max(hits, key=len) if hits else None


def _codesem_leads(kb: IntakeReport, node_ids: set[str]) -> list[str]:
    """The SERVER-SIDE / CONTROL-FLOW lead rows from the code-semantics pass — PRIORITIZED (crown
    jewels first), DEDUPED (vendored copies of the same script collapse), and ANCHORED to a citable
    run-graph node id so the analyst can cite it AND the grounding gate accepts it. A bare basename
    (``btn_air.php``) never grounds — node ids are full paths — so the old ``[KIND] basename: prose``
    rows were un-citable by construction; every row now carries ``(cite: <node id>)``. Net-bearing
    findings (a remote include, a scrape) carry their HOST inline so the restorer sees the dependency.
    """
    seen: set[tuple[str, str]] = set()
    rows: list[tuple[int, str]] = []
    for f in kb.findings:
        pri = _CODESEM_KIND_PRIORITY.get(f.kind)
        if pri is None:
            continue
        anchor = _node_id_for_target(f.target_path, node_ids) or (
            Path(f.target_path).name if f.target_path else ""
        )
        key = (f.kind, anchor or f.summary)
        if key in seen:
            continue
        seen.add(key)
        host = str(f.detail.get("host") or "").strip()
        tail = f"  [host: {host}]" if host else ""
        cite = f"  (cite: {anchor})" if anchor else ""
        rows.append((pri, f"- [{f.kind.upper()}] {f.summary}{tail}{cite}"))
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows[:_MAX_CODESEM_LEAD_ROWS]]


def _codesem_member_basenames(kb: IntakeReport) -> set[str]:
    """Basenames of every member a code-semantics finding anchors to. A citation naming one — the
    shape a model emits when it cites a lead by name (``exec-sink:btn_air.php:...``) — anchors to a
    REAL bundle member, so it is grounded, not a hallucination. Scoped to code-semantics members only,
    so the tolerance never blesses an arbitrary bare name the model invented."""
    return {
        Path(f.target_path).name
        for f in kb.findings
        if f.kind in _CODESEM_KIND_PRIORITY and f.target_path
    }


def _deterministic_leads(kb: IntakeReport) -> str:
    """The seed leads: entry point, ranked entry candidates, net-call blocks, capability +
    runtime findings (incl. the catalog's per-runtime ``investigation_hints``)."""
    parts: list[str] = []
    # Cluster mode: the scope gate recorded host+path-pattern clusters → judge once per cluster
    # (projection carries the verdict onto the members only in this mode).
    clustered = any(f.detail.get("signal") == "network-clusters" for f in kb.findings)
    if kb.entry_point is not None:
        parts.append(
            f"Entry point ({kb.entry_point.authority.value}): {kb.entry_point.path} "
            f"[{kb.entry_point.kind}] — {kb.entry_point.evidence}"
        )
    # The entry_point tool's own UNDECIDED case (several stacks / classic applications, nothing on
    # the disc picks one): its per-candidate facts are the judgement's evidence — hand them over.
    for f in kb.findings:
        if f.kind == "entry-candidates" and not entry_resolved(kb.entry_point):
            parts.append(
                f"ENTRY UNDECIDED by the bytes — {f.summary}. Judge the start from these "
                f"per-candidate facts:\n{json.dumps(f.detail, ensure_ascii=False)[:6000]}"
            )
    # The publisher's own Read Me / manual: how to start the work, what it needs, who made it.
    if docs := shipped_documentation(kb, excerpt_chars=3000):
        parts.append(
            "SHIPPED DOCUMENTATION (publisher authority — a period primary source). Use it as "
            "evidence and cite the document; do NOT ask the researcher what it already states; "
            "where it contradicts the bytes, record the conflict instead of choosing silently. "
            "If it says NO documentation was found, do not ask whether a Read Me or manual "
            "shipped — the search is stated; only a passed-over file listed there may overrule it:\n"
            + "\n".join(docs)
        )
    # Who made the work, what it is called, when: the carrier's own strings (volume name, credits
    # text, (c) lines, owner stamps, metadata) — leads for ``research_identity``, not conclusions.
    if ids := identity_facts(kb):
        ask_after = (
            "look the strongest clues up with research_identity and cite what it returns as an "
            "external source with your confidence"
            if kb.identity_research.enabled
            else "answer from these clues, citing them"
        )
        parts.append(
            "IDENTITY CLUES (strings on the carrier with their source member — a bundled player's "
            "credits sit beside the work's; judge which name the artwork). Before asking the "
            f"researcher what the work is, who made it or when, {ask_after}:\n" + "\n".join(ids)
        )
    # The classic-Mac Finder layer (icon positions, custom icons, window rects) — on some discs the
    # Finder state IS the work's surface; the extracted structure goes to the judge, not a verdict.
    layouts = [f for f in kb.findings if f.kind == "finder-layout"]
    if layouts:
        parts.append(
            "FINDER LAYER (classic-Mac Finder metadata, extracted — judge whether the layout is "
            "authored content):\n"
            + "\n".join(f"- {f.summary}" for f in layouts)
            + "\nVolume detail: "
            + json.dumps(
                [f.detail for f in layouts if f.detail.get("scope") == "volume"],
                ensure_ascii=False,
            )[:9000]
        )
    if kb.run_graph is not None and kb.run_graph.nodes:
        cands = score_entry_candidates(kb.run_graph)
        if cands:
            parts.append("Ranked entry candidates (deterministic):\n" + json.dumps(cands)[:3000])
        top = sorted(
            (n for n in kb.run_graph.nodes if not n.id.startswith("__")),
            key=lambda n: getattr(n, "rank", 0.0) or 0.0,
            reverse=True,
        )[:10]
        if top:
            parts.append(
                "Top-ranked graph nodes (orientation — start here):\n"
                + "\n".join(f"- {n.id} [{n.role.value}]" for n in top)
            )
        unreached = _unreached_members(kb)
        if unreached:
            parts.append(
                "UNREACHED by the run graph (residual sweep — unvisited ≠ unimportant; decide "
                "whether each matters):\n" + "\n".join(f"- {u}" for u in unreached)
            )
        # ACTIONABLE unknowns to characterise inline. When the network-scope gate is active (too many
        # endpoints for the automated system → the researcher scopes them), EXCLUDE the external-link
        # kind so it does not flood the characterise lead — those endpoints go through the scope path
        # below. The SPECIFIC kinds (form-submit, backend-call, plugin-invocation) — few and high-value
        # — are always surfaced for inline characterisation.
        actionable = [
            an
            for an in kb.run_graph.nodes
            if an.detail.get("actionable")
            and not an.id.startswith("__")
            and not (kb.network_scope_required and an.detail.get("actionable") == "external-link")
        ]
        # Cluster mode: ONE external-link per host+path-pattern cluster (the graph cap stamped
        # ``cluster``) — the verdict on the representative covers the rest.
        seen_clusters: set[object] = set()
        kept = []
        for an in actionable:
            c = an.detail.get("cluster") if an.detail.get("actionable") == "external-link" else None
            if c is not None and clustered and c in seen_clusters:
                continue
            seen_clusters.add(c)
            kept.append(an)
        actionable = kept
        if actionable:
            arows: list[str] = []
            for an in actionable[:_MAX_INDICATOR_LINES]:
                d = an.detail
                tags = " ".join(
                    str(t)
                    for t in (d.get("actionable"), d.get("method"), d.get("backend_kind"))
                    if t
                )
                ref = f" from {d['referrer']}" if d.get("referrer") else ""
                site = f" @ {str(d['call_site'])[:120]}" if d.get("call_site") else ""
                cl = (
                    f" [stands for cluster {d['cluster']} of {d.get('cluster_size')}]"
                    if d.get("cluster")
                    else ""
                )
                arows.append(
                    f"- {an.id} [{tags}]{cl} source_in_bundle={bool(d.get('source_in_bundle'))}"
                    f"{ref}{site}"
                )
            parts.append(
                "ACTIONABLE UNKNOWNS — thing(s) that DO something / reach out: a form-submit, a backend "
                "call (XHR/fetch/getNetText/getURL), an external-link the work reaches, a plugin "
                "invocation, or a constructed target. CHARACTERISE each INLINE: read the source at its "
                "call_site (read_slice — the backend's own source is IN the bundle wherever "
                "source_in_bundle=True, e.g. a returned .pl/.cgi), decide WHAT it does and whether it is "
                "LOAD-BEARING (its fetch/response/load IS the artwork — a generative-input backend, the "
                "3D-object loader) or incidental (a hit counter, a guestbook, a plugin-download link), "
                "then record a REVIVAL CONTRACT via record_endpoint (trigger, method, what it "
                "returns/loads, how to revive: reimplement / serve-from-archive / stub). Judge "
                "GENERICALLY from the source + call_site — never from the name:\n"
                + "\n".join(arows)
            )
    # Network-scope gate: too many endpoints for the automated system to judge → the researcher
    # scopes. Replace the "judge every endpoint" mandate with the scoping instruction so the analyst
    # does NOT try to evaluate hundreds of URLs (they stay recorded in the network layer/findings).
    if kb.network_scope_required:
        n = len(kb.layers.network.endpoints)
        scope = ""
        reps: list[object] = []
        for f in kb.findings:
            if f.detail.get("signal") == "network-scope":
                c = f.detail.get("endpoint_count")
                n = c if isinstance(c, int) else n  # the FETCHED endpoints the gate counted
                r = f.detail.get("representatives")
                reps = r if isinstance(r, list) else []
                if f.detail.get("researcher_scope"):
                    scope = (
                        f"\nRESEARCHER SCOPE: {f.detail['researcher_scope']}\nPursue ONLY these."
                    )
                break
        if scope and scope_decided(kb):  # a reply saying "unknown" scopes nothing
            parts.append(f"NETWORK SCOPE — {n} endpoint(s); the researcher has scoped them.{scope}")
        else:
            # Undecided (no reply, or "unknown — answer from the contents"): the scope question is
            # still open, but the analyst must not skip the network — it reviews ONE address per
            # host+path cluster (bounded), and its verdict stands for the cluster.
            # a later session lists only the ones still without a recorded verdict
            pending = set(unrecorded_representatives(kb))
            rows = "\n".join(
                f"- {d.get('url')} [cluster {d.get('template')}, {d.get('count')} address(es)]"
                for d in reps
                if isinstance(d, dict) and d.get("url") in pending
            )
            if len(pending) < len(reps):
                rows += f"\n({len(reps) - len(pending)} already handled — their verdicts stand)"
            parts.append(
                f"‼ NETWORK SCOPE — {n} distinct fetched endpoint(s): too many to judge one by one, "
                "and the researcher has not decided which matter. All stay recorded in the network "
                "layer. Review this BOUNDED REPRESENTATIVE SET instead — one address per host+path "
                "cluster: read the code that uses it (grep_sources / read_slice), decide what it is "
                "(the work's own backend, content the work fetches, a page address handed to a "
                "server-side script, a plug-in install source, an incidental link) and "
                "record_endpoint it; the verdict stands for its cluster. Do NOT call resolve_archive "
                "on them. One you cannot judge: record_endpoint it with origin=unknown (it then counts as "
                "undetermined) — an address without a recorded verdict stays open."
                + (f"\n{rows}" if rows else "")
            )
    # Pattern clusters (the gate let many URLs through because they reduce to few host+path templates):
    # judge per CLUSTER, so a grid of N coordinate pages is one verdict, not N.
    for f in kb.findings:
        clusters = f.detail.get("clusters")
        if f.detail.get("signal") == "network-clusters" and isinstance(clusters, list):
            rows = "\n".join(
                f"- {c.get('template')} — {c.get('count')} endpoint(s), e.g. "
                + "; ".join(map(str, c.get("examples") or []))
                for c in clusters[:_MAX_INDICATOR_LINES]
                if isinstance(c, dict)
            )
            parts.append(
                f"NETWORK ENDPOINT CLUSTERS — {f.summary}. Judge each CLUSTER once from a "
                "representative (record_endpoint on one example); the verdict covers its members:\n"
                + rows
            )
            break
    # MANDATORY network-endpoint review (conservation MUST): ONE line per DISTINCT network indicator
    # — the matched literal is IN the prompt (the agent sees every URL/net-op, incl. .dir seed URLs,
    # and read_slices ``source`` only for surrounding code). A missed endpoint = an unrestorable work.
    # A line whose every address is only MENTIONED (``network_use``: no fetching call resolved) and
    # that shows no net-op is TAGGED, not dropped: ``mentioned`` holds a doc's usage example AND an
    # unresolved binary seed URL alike, so the analyst gives a verdict only on finding the call.
    from autopsy.readers.net_probe import NET_CALL_PATTERNS

    net_ops = [p for ps in NET_CALL_PATTERNS.values() for p in ps]
    mentioned = set(kb.layers.network.network_use.mentioned)

    def _named_only(line: str) -> bool:
        hosts = {endpoint_host(u) for u in _URL_RE.findall(line)}
        return bool(hosts) and hosts <= mentioned and not any(p.search(line) for p in net_ops)

    for f in kb.findings:
        if kb.network_scope_required:
            break  # scoping gate active — the per-indicator mandate is replaced by the message above
        mandate = f.detail.get("mandate")
        lines = f.detail.get("indicator_lines")
        if not (mandate and isinstance(lines, list) and lines):
            continue
        note = ""
        if clustered:  # one row per URL pattern; lines without a URL (net-ops) all stay
            shown, seen_tpl = [], set[str]()
            for r in lines:
                tpls = {endpoint_template(u) for u in _URL_RE.findall(str(r.get("line", "")))}
                if not tpls or tpls - seen_tpl:  # keep a line that names any unseen pattern
                    shown.append(r)
                    seen_tpl |= tpls
            note = f" ({len(lines) - len(shown)} more on an already-shown URL pattern: one verdict per cluster)"
            lines = shown
        rows = "\n".join(
            f"  {r.get('source', '?')} @{r.get('offset', '?')}: {str(r.get('line', ''))[:_MAX_LEAD_BLOCK_CHARS]}"
            + (_NAMED_ONLY if _named_only(str(r.get("line", ""))) else "")
            for r in lines[:_MAX_INDICATOR_LINES]
        )
        total = f.detail.get("indicator_total", "?")
        parts.append(
            f"‼ MANDATORY NETWORK REVIEW — {total} indicator site(s) → {len(lines)} distinct{note}:\n"
            f"{mandate}\nEvery distinct network indicator (JUDGE each; read_slice <source> for code):\n"
            f"{rows}\nIf the review yields NO address (it is typed by the visitor, built at run time, "
            "or the sites are not network use), say so: note_finding(kind='endpoint', summary=<what "
            "the network code does and why no address is recorded>). A review with neither an "
            "endpoint nor that statement leaves the analysis partial."
        )
    caps = [
        f"- {f.summary}"
        for f in kb.findings
        if f.detail.get("signal") == "capability" and not f.detail.get("net_call_blocks")
    ][:10]
    if caps:
        parts.append("Capability findings:\n" + "\n".join(caps))
    hints: list[str] = []
    for f in kb.findings:
        if f.kind == "runtime-suggestion":
            h = str(f.detail.get("investigation_hints") or "").strip()
            rt = str(f.detail.get("runtime") or f.detail.get("module_id") or "runtime")
            if h:
                hints.append(f"[{rt}] {h}")
    if hints:
        parts.append("Per-runtime investigation hints (catalog):\n" + "\n".join(hints[:5]))
    # SERVER-SIDE / CONTROL-FLOW leads from the code-semantics pass — PRIORITIZED (dispatcher / RFI /
    # scrape / exec-sink first), DEDUPED, and each ANCHORED to a citable node id (``cite:``) so the
    # analyst's citation grounds instead of being dropped as a hallucination. The net-bearing rows
    # (a remote include, a scrape — carrying ``host:``) are the work's OWN net dependencies: record
    # each via record_endpoint as artwork-essential EVEN under the network-scope gate (that gate parks
    # the hundreds of SCRAPED endpoints, not these code-declared ones — a dead backend is often WHY the
    # work is broken).
    cs_node_ids = {n.id for n in kb.run_graph.nodes} if kb.run_graph is not None else set()
    cs_rows = _codesem_leads(kb, cs_node_ids)
    if cs_rows:
        parts.append(
            "SERVER-SIDE / CONTROL FLOW (code-semantics — cite the `cite:` node id shown; read_slice "
            "it to confirm, then judge + record). The `host:` rows are the artwork's OWN net "
            "dependencies — record each as an artwork-essential endpoint, gate or no gate:\n"
            + "\n".join(cs_rows)
        )
    if kb.run_graph is not None and kb.run_graph.nodes:
        klass: dict[str, int] = {}
        for node in kb.run_graph.nodes:
            if node.role.value == "network":
                c = str(node.detail.get("endpoint_class", "unclassified"))
                klass[c] = klass.get(c, 0) + 1
        if klass and (len(klass) > 1 or "code-declared" in klass):
            parts.append(
                "ENDPOINT PROVENANCE (deterministic prior — do NOT treat scraped data as deps):\n"
                + ", ".join(f"{k}: {v}" for k, v in sorted(klass.items()))
                + "\nCODE-DECLARED = the work's real dependencies; DATA-SCRAPED = hosts that once "
                "appeared in results (content, not hosts to serve); BOILERPLATE = DTD/namespace noise."
            )
    return "\n\n".join(parts) or "(no deterministic leads — start from list_tree + the graph)"
