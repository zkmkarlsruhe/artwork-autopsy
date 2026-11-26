"""Compose the 3-layer KB artifact from an IntakeReport (DESIGN §6.1).

PURE transform: ``IntakeReport`` -> the markdown KB docs + the same manifest. No I/O — bytes are
written via the ``Storage`` / ``KBSink`` ports by callers. The "possible KB" IS the deliverable
KB (DESIGN §3 continuity): this promotes the accumulated state, it does not re-derive it.

Doc layout (DESIGN §6.1):
    00-overview · 10-file-tree · 20-layer-host · 30-layer-guest · 40-layer-network
    50-fidelity-risks · 60-provenance   (+ manifest.json = the IntakeReport itself)
"""

from __future__ import annotations

from autopsy.domain.behavior import behavior_diagram_mermaid
from autopsy.domain.model import Finding, IntakeReport, KBBundle, KBDoc, Layer
from autopsy.domain.model.layers import risk_basis_label
from autopsy.domain.runbook import base_vm_label
from autopsy.domain.runtime_graph import NodeRole, RunGraph
from autopsy.domain.url_hygiene import cluster_by_template
from autopsy.textutil import readable_text

#: Disclosure carried by every report. A conservator weighing a finding about their collection has
#: to know how the instrument was made — stating it only in the repository README would reach the
#: people who read code, not the people who read verdicts. Kept short here; the long form (why this
#: way, and what the design does about the risk) lives in the README and on the project site.
AI_BUILT_NOTE = (
    "> **How this tool was built:** the analysis software behind this report was written by AI "
    "agents, directed by a conservator, because the alternative was no tool at all — media-art "
    "conservation has an enormous surface and a tiny workforce. Findings are extracted "
    "deterministically and carry their evidence, so every claim here can be checked against the "
    "artwork itself. Treat this report as a starting point for conservation work, never as a "
    "verdict."
)


def _overview_md(kb: IntakeReport) -> str:
    ep = kb.entry_point
    ep_line = (
        f"**Entry point:** `{ep.path}` ({ep.kind}, authority={ep.authority}, confidence={ep.confidence})"
        if ep
        else "**Entry point:** _unresolved_"
    )
    return (
        f"# Overview — {kb.job_id}\n\n"
        f"**Verdict:** {kb.verdict or '_pending_'}\n\n"
        f"**Work kind:** {kb.work_kind or '_unknown_'}\n\n"
        f"**Status:** {kb.status} · **Confidence:** {kb.confidence}\n\n"
        f"{ep_line}\n\n"
        f"{AI_BUILT_NOTE}\n"
    )


def _file_tree_md(kb: IntakeReport) -> str:
    lines = ["# File tree\n", kb.structure.tree_summary or "_(no tree summary)_", "\n## Formats\n"]
    for fmt in kb.structure.formats:
        lines.append(
            f"- **{fmt.format}** (`{fmt.puid or '?'}` · {fmt.mime or '?'}) x{fmt.count} — "
            f"validity={fmt.validity}; {fmt.evidence} [{fmt.source_tool}]"
        )
    if kb.structure.unknown:
        lines.append("\n## Unknown\n")
        lines += [f"- {u}" for u in kb.structure.unknown]
    if kb.structure.fork_carriers:
        lines.append("\n## Resource-fork carriers (do not flatten — DESIGN §9.1)\n")
        lines += [f"- {f}" for f in kb.structure.fork_carriers]
    return "\n".join(lines) + "\n"


def _host_md(kb: IntakeReport) -> str:
    h = kb.layers.host
    return (
        "# Layer 1 — HOST / machine\n\n"
        f"- Base VM: {base_vm_label(h) if h.base_os else '_unknown_'}\n"
        f"- Work code arch: {h.arch or '_unknown_'}\n"
        f"- Display: {h.display or '_unknown_'}\n"
        f"- Resolution: {h.resolution or '_unknown_'}\n"
        f"- Peripherals: {', '.join(h.peripherals) or '_none recorded_'}\n"
    )


def _guest_md(kb: IntakeReport) -> str:
    g = kb.layers.guest
    lines = [
        "# Layer 2 — GUEST / application\n",
        f"- Runtime: {', '.join(g.runtime) or '_unknown_'}",
        f"- Entry point: `{g.entry_point or '?'}`",
        "\n## Dependency graph\n",
    ]
    for dep in g.dependency_graph:
        lines.append(f"- `{dep.from_}` needs {dep.needs} — status={dep.status}; {dep.evidence}")
    return "\n".join(lines) + "\n"


def _network_md(kb: IntakeReport) -> str:
    n = kb.layers.network
    lines = ["# Layer 3 — NETWORK / service\n"]
    # One line per host+path-pattern cluster (ids/coordinates abstracted), not one per URL.
    for tpl, eps in cluster_by_template(n.endpoints, lambda e: e.url):
        status = ", ".join(sorted({e.status for e in eps}))
        handling = ", ".join(sorted({e.handling for e in eps}))
        label = eps[0].url if len(eps) == 1 else f"{tpl} — {len(eps)} endpoints, e.g. {eps[0].url}"
        lines.append(f"- {label} — status={status}; handling={handling}")
    if not n.endpoints:
        lines.append("_No outbound endpoints detected._")
    return "\n".join(lines) + "\n"


def _fidelity_md(kb: IntakeReport) -> str:
    lines = ["# Fidelity risks (identity-defining — DESIGN §6.1 Part B #1)\n"]
    for fr in kb.fidelity_risks:
        lines.append(
            f"- {risk_basis_label(fr.basis)}**[{fr.layer}] {fr.property}** — {fr.note} "
            f"(verify_in_rvmc={fr.verify_in_rvmc}; {fr.evidence})"
        )
    if not kb.fidelity_risks:
        lines.append("_None recorded._")
    if kb.generic_risks:
        lines.append("\n## Generic risks for this runtime family (not observed in this work)\n")
        lines += [f"- [{fr.layer}] {fr.note} ({fr.evidence})" for fr in kb.generic_risks]
    return "\n".join(lines) + "\n"


def _provenance_md(kb: IntakeReport) -> str:
    tools = sorted({f.source_tool for f in kb.findings})
    lines = [
        "# Provenance\n",
        f"- Source: `{kb.source.key}` ({kb.source.filename}, {kb.source.members} members)",
        f"- Copy role: **{kb.source.copy_role}** (access-copy vs master always stated — DESIGN §6)",
        f"- Tools used: {', '.join(tools) or '_none_'}",
        "\n## Guesses (every guess flagged — DESIGN §6 field rule)\n",
    ]
    for g in kb.guesses:
        lines.append(f"- {g.claim} (confidence={g.confidence}; basis: {g.basis})")
    if not kb.guesses:
        lines.append("_No outstanding guesses._")
    return "\n".join(lines) + "\n"


#: Per-role Mermaid node shape (kept ASCII-safe for any markdown renderer).
_MERMAID_SHAPE: dict[NodeRole, tuple[str, str]] = {
    NodeRole.ENTRY: ("([", "])"),  # stadium — the front door
    NodeRole.BINARY: ("[", "]"),
    NodeRole.DLL: ("[/", "/]"),
    NodeRole.RUNTIME: ("[[", "]]"),  # subroutine — a runtime
    NodeRole.CONFIG: ("[(", ")]"),  # cylinder — config/data store
    NodeRole.DATA: ("[(", ")]"),
    NodeRole.ASSET: ("(", ")"),
    NodeRole.PAGE: (">", "]"),  # flag — an HTML page in the net.art page graph
    NodeRole.ARCHIVE: ("[/", "\\]"),
    NodeRole.NETWORK: ("{{", "}}"),  # hexagon — external endpoint
}


def _mermaid_id(node_id: str) -> str:
    """A Mermaid-safe identifier (alphanumerics + underscore) for a node id."""
    safe = "".join(c if c.isalnum() else "_" for c in node_id)
    return f"n_{safe}" if safe and not safe[0].isalpha() else (safe or "n_x")


def run_diagram_mermaid(graph: RunGraph) -> str:
    """Render the RunGraph as a Mermaid ``flowchart`` string (STRUCTURAL_LOOP.md artifact).

    A real "how this artwork runs" picture for the rvmc handoff: nodes shaped by role, edges
    labelled by relation. Uses the ``mermaidjs`` fence language in the markdown doc (Outline rule).
    """
    lines = ["flowchart LR"]
    for n in graph.nodes:
        if n.id.startswith("__"):
            continue
        open_b, close_b = _MERMAID_SHAPE.get(n.role, ("[", "]"))
        label = readable_text(n.label or n.id).replace('"', "'")
        star = "*" if n.important else ""
        lines.append(f'    {_mermaid_id(n.id)}{open_b}"{label}{star}"{close_b}')
    for e in graph.edges:
        if e.src.startswith("__") or e.dst.startswith("__"):
            continue
        lines.append(f"    {_mermaid_id(e.src)} -- {e.relation.value} --> {_mermaid_id(e.dst)}")
    return "\n".join(lines)


def _run_graph_md(kb: IntakeReport) -> str:
    """The run-diagram KB doc: the Mermaid diagram + the structured node/edge tables."""
    graph = kb.run_graph
    out = [
        "# Run graph (STRUCTURAL_LOOP.md)\n",
        "A directed graph of the artwork's components — built deterministically, read deeply on the",
        "important (`*`) nodes. This is the structural object the manifest layers are projected from.\n",
        "## Diagram\n",
        "```mermaidjs",
        run_diagram_mermaid(graph),
        "```\n",
        "## Nodes\n",
    ]
    for n in graph.nodes:
        if n.id.startswith("__"):
            continue
        flags = []
        if n.important:
            flags.append("important")
        if n.deep_read:
            flags.append("deep-read")
        out.append(f"- `{n.id}` — **{n.role}** {('(' + ', '.join(flags) + ')') if flags else ''}")
    out.append("\n## Edges\n")
    for e in graph.edges:
        if e.src.startswith("__") or e.dst.startswith("__"):
            continue
        out.append(
            f"- `{e.src}` --{e.relation}--> `{e.dst}`" + (f" ({e.evidence})" if e.evidence else "")
        )
    return "\n".join(out) + "\n"


def _behavior_map_md(kb: IntakeReport) -> str:
    """The behavior-map KB doc: the Mermaid diagram + the semantic node/edge tables (understand-layer).

    The SEMANTIC view of what the work does (layered on the structural run graph): components,
    behaviours, media assets, runtime dependencies, endpoints — each carrying provenance so a
    conservator can see whether a claim was parsed statically (default) or observed running (``!``).
    """
    bmap = kb.behavior_map
    out = [
        "# Behavior map (understand-layer)\n",
        "The SEMANTIC map of what this artwork DOES — lifted deterministically from the findings +",
        "run graph. Nodes are shaped by kind; `!` marks a runtime-observed claim, `?` a recorded",
        "conflict. The understand doc narrates over this map.\n",
        "## Diagram\n",
        "```mermaidjs",
        behavior_diagram_mermaid(bmap),
        "```\n",
        "## Nodes\n",
    ]
    for n in bmap.nodes:
        sources = ", ".join(sorted({p.source for p in n.provenance})) or "?"
        line = f"- `{n.id}` — **{n.kind.value}** ({n.confidence.value}; from {sources})"
        if n.summary:
            line += f" — {n.summary}"
        out.append(line)
        for c in n.conflicts:
            out.append(f"    - CONFLICT: {c}")
    out.append("\n## Edges\n")
    for e in bmap.edges:
        out.append(
            f"- `{e.src}` --{e.relation.value}--> `{e.dst}`"
            + (f" ({e.summary})" if e.summary else "")
        )
    if not bmap.nodes:
        out.append("_(empty — no entry point / findings to lift)_")
    return "\n".join(out) + "\n"


def _dependencies_md(kb: IntakeReport) -> str:
    """The DEPENDENCY MANIFEST doc — what the artwork brings with it (bundled / required / network)."""
    from autopsy.domain.inventory import dependency_manifest

    deps = dependency_manifest(kb)
    if not deps:
        return (
            "# Dependencies\n\nNo bundled runtimes, required runtimes, or network endpoints found."
        )
    lines = [
        "# Dependencies — what the artwork brings with it",
        "",
        "A conservator's provisioning list: bundled runtimes/installers the work SHIPS, the runtimes "
        "it REQUIRES, and the servers it phones home to. Each is a proposal for a human to confirm.",
    ]
    by_class: dict[str, list[dict[str, object]]] = {}
    for d in deps:
        by_class.setdefault(d["class"], []).append(d)
    titles = {
        "bundled": "Bundled (shipped inside the work)",
        "required": "Required runtimes",
        "network": "Network endpoints (phones home)",
    }
    for cls in ("bundled", "required", "network"):
        rows = by_class.get(cls)
        if not rows:
            continue
        lines += ["", f"## {titles[cls]}"]
        for d in rows:
            if cls == "bundled":
                lines.append(
                    f"- **{d['name']}** ({d['kind']}, {d['members']} file(s)) — `{d['root']}` "
                    f"— {d['confidence']} confidence, judged by {d['judged_by']}"
                )
            elif cls == "required":
                vm = f" → base VM: {d['base_vm']}" if d.get("base_vm") else ""
                lines.append(f"- **{d['name']}**{vm}")
            else:
                lines.append(f"- {d['name']} — {d.get('status', '')}; {d.get('handling', '')}")
    return "\n".join(lines)


def _restoration_md(kb: IntakeReport) -> str:
    """The RESTORATION INVENTORY doc — machines, devices, firmware, MIDI, gaps, from the code."""
    from autopsy.domain.inventory import restoration_inventory

    items = restoration_inventory(kb)
    if not items:
        return (
            "\n".join(
                [
                    "# Restoration inventory",
                    "",
                    "No equipment beyond a standard computer was found in the code.",
                    *_context_md(kb),
                ]
            )
            + "\n"
        )
    lines = [
        "# Restoration inventory",
        "",
        "What a restoration has to provide, read from the work's own files. Quantities come from the",
        "number of objects in the code that drive each device; 'not in bundle' marks what the code",
        "addresses but the submitted files do not contain.",
        "",
        "| Item | Quantity | Status | Basis |",
        "|---|---|---|---|",
    ]
    for i in items:
        lines.append(f"| {i['item']} | {i['quantity']} | {i['status']} | {i['basis']} |")
    from autopsy.domain.system_graph import system_graph_dot

    dot = system_graph_dot(kb)
    if dot:
        lines += ["", "## The work as a system", "", "```dot", dot.rstrip(), "```"]
    return "\n".join(lines + _context_md(kb)) + "\n"


def _context_md(kb: IntakeReport) -> list[str]:
    from autopsy.domain.inventory import context_material, context_notice

    material = context_material(kb)
    if material:
        return [
            "",
            "## Context material",
            "",
            "Submitted with the work, not part of it (the bundle's `context/` folder):",
            "",
            *(f"- `{m['path']}`: {m['what']}" for m in material),
        ]
    notice = context_notice(kb)
    return ["", "## Context material", "", notice] if notice else []


def _assets_md(kb: IntakeReport) -> str:
    """The ASSET CATALOGUE doc — the work's OWN media/data, grouped by kind."""
    from autopsy.domain.inventory import asset_catalogue

    cat = asset_catalogue(kb)
    if not cat:
        return (
            "# Asset catalogue\n\nNo catalogued assets (deterministic format-ID found nothing yet)."
        )
    total = sum(len(v) for v in cat.values())
    lines = [
        "# Asset catalogue — what is in the piece",
        "",
        f"The work's own media/data ({total} item(s)), grouped by kind — bundled dependencies and "
        "machine-generated files are excluded (see the Dependencies doc).",
    ]
    for kind, items in cat.items():
        lines += ["", f"## {kind} ({len(items)})"]
        for it in items[:200]:
            lines.append(f"- `{it['path']}` — {it['format']}")
        if len(items) > 200:
            lines.append(f"- … and {len(items) - 200} more")
    return "\n".join(lines)


def _artist_hand_md(kb: IntakeReport) -> str:
    """The ARTIST'S HAND doc — comments, author/copyright, contact strings harvested from the source
    (the art-historian layer: the artist's own words + provenance)."""
    notes = [f for f in kb.findings if f.kind == "artist-note"]
    if not notes:
        return (
            "# The artist's hand\n\nNo comments or author strings harvested yet (source not "
            "decompiled, or none present)."
        )
    by_kind: dict[str, list[Finding]] = {}
    for f in notes:
        by_kind.setdefault(str(f.detail.get("note_kind", "note")), []).append(f)
    lines = [
        "# The artist's hand — the human layer",
        "",
        "The artist's own words harvested from the (decompiled + original) source: code comments, "
        "author/copyright strings, and contact URLs/emails. Raw evidence for an art-historical "
        "reading — verbatim, not interpreted.",
    ]
    titles = {
        "comment": "Comments (the artist's notes in the code)",
        "copyright": "Authorship / copyright",
        "contact": "Contact / URLs",
    }
    for kind in ("comment", "copyright", "contact"):
        rows = by_kind.get(kind)
        if not rows:
            continue
        lines += ["", f"## {titles[kind]} ({len(rows)})"]
        for f in rows[:200]:
            text = readable_text(str(f.detail.get("text", "")).replace("\n", " "))
            lines.append(f"- {text}  \n  <sub>`{readable_text(f.target_path or '')}`</sub>")
        if len(rows) > 200:
            lines.append(f"- … and {len(rows) - 200} more")
    return "\n".join(lines)


def build_kb(kb: IntakeReport) -> KBBundle:
    """Render the full KB doc bundle + manifest from an ``IntakeReport`` (DESIGN §6.1)."""
    docs = [
        KBDoc(name="00-overview.md", title="Overview", body=_overview_md(kb)),
        KBDoc(name="10-file-tree.md", title="File tree", body=_file_tree_md(kb)),
        KBDoc(name="20-layer-host.md", title="Host layer", body=_host_md(kb), layer=Layer.HOST),
        KBDoc(name="30-layer-guest.md", title="Guest layer", body=_guest_md(kb), layer=Layer.GUEST),
        KBDoc(name="35-dependencies.md", title="Dependencies", body=_dependencies_md(kb)),
        KBDoc(
            name="37-restoration-inventory.md",
            title="Restoration inventory",
            body=_restoration_md(kb),
            layer=Layer.HOST,
        ),
        KBDoc(
            name="40-layer-network.md",
            title="Network layer",
            body=_network_md(kb),
            layer=Layer.NETWORK,
        ),
        KBDoc(name="45-run-graph.md", title="Run graph", body=_run_graph_md(kb)),
        KBDoc(name="50-fidelity-risks.md", title="Fidelity risks", body=_fidelity_md(kb)),
        KBDoc(name="55-assets.md", title="Asset catalogue", body=_assets_md(kb)),
        KBDoc(name="65-artist-hand.md", title="The artist's hand", body=_artist_hand_md(kb)),
        KBDoc(name="75-behavior-map.md", title="Behavior map", body=_behavior_map_md(kb)),
        KBDoc(name="60-provenance.md", title="Provenance", body=_provenance_md(kb)),
    ]
    return KBBundle(docs=docs, manifest=kb)
