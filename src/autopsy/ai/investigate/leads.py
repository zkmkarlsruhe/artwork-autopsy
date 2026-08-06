"""Prompt-lead assembly — the deterministic leads that seed an analyst session (doctrine intact).

Split out of the former monolithic ``investigate.py`` (module-split P1). Framework-free."""

from __future__ import annotations

import json
from pathlib import Path

from autopsy.ai.graph_nav import score_entry_candidates
from autopsy.ai.investigate.deps import InvestigationDeps
from autopsy.domain.model import IntakeReport

# ── prompt-lead bounds (leads are seeds, not the corpus) ─────────────────────────────────────
_MAX_LEAD_BLOCKS = 12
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
            if p.is_file():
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
    if kb.entry_point is not None:
        parts.append(
            f"Entry point ({kb.entry_point.authority.value}): {kb.entry_point.path} "
            f"[{kb.entry_point.kind}] — {kb.entry_point.evidence}"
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
                arows.append(
                    f"- {an.id} [{tags}] source_in_bundle={bool(d.get('source_in_bundle'))}{ref}{site}"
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
        for f in kb.findings:
            if f.detail.get("signal") == "network-scope" and f.detail.get("researcher_scope"):
                scope = f"\nRESEARCHER SCOPE: {f.detail['researcher_scope']}\nPursue ONLY these."
                break
        if kb.network_scoped and scope:
            parts.append(f"NETWORK SCOPE — {n} endpoint(s); the researcher has scoped them.{scope}")
        else:
            parts.append(
                f"‼ NETWORK SCOPE — {n} distinct endpoint(s): TOO MANY to auto-judge. They are already "
                "recorded in the network layer for the researcher. Do NOT try to judge them all and do "
                "NOT call resolve_archive on them — the researcher decides which are artwork-essential. "
                "Note this as an open item and move on to the rest of the work."
            )
    # MANDATORY network-endpoint review (conservation MUST): ONE line per DISTINCT network indicator
    # — the matched literal is IN the prompt (the agent sees every URL/net-op, incl. .dir seed URLs,
    # and read_slices ``source`` only for surrounding code). A missed endpoint = an unrestorable work.
    for f in kb.findings:
        if kb.network_scope_required:
            break  # scoping gate active — the per-indicator mandate is replaced by the message above
        mandate = f.detail.get("mandate")
        lines = f.detail.get("indicator_lines")
        if not (mandate and isinstance(lines, list) and lines):
            continue
        rows = "\n".join(
            f"  {r.get('source', '?')} @{r.get('offset', '?')}: {str(r.get('line', ''))[:_MAX_LEAD_BLOCK_CHARS]}"
            for r in lines[:_MAX_INDICATOR_LINES]
        )
        total = f.detail.get("indicator_total", "?")
        parts.append(
            f"‼ MANDATORY NETWORK REVIEW — {total} indicator site(s) → {len(lines)} distinct:\n"
            f"{mandate}\nEvery distinct network indicator (JUDGE each; read_slice <source> for code):\n"
            f"{rows}"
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
