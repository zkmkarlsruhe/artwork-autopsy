"""Deterministic BehaviorMap builder + a Mermaid renderer (understand-layer design, MVP slice 2).

``build_behavior_map(kb)`` LIFTS the accumulated Findings + the structural RunGraph into the semantic
:class:`~autopsy.domain.behavior_map.BehaviorMap` — the highest-value first slice: it needs NO LLM
and runs in ``--no-llm`` (deterministic, so the archival record never depends on a model). Because
every analyze module funnels through Findings + the run graph, this is the union of ALL modules for
free. A module MAY additionally emit a richer ``finding.detail['map'] = {nodes, edges}`` side-output;
those are folded in here too (the post-MVP seam, wired now so a module can start using it).

PURE domain logic — NO framework import (charter). Idempotent: re-running on the same KB yields the
same map (``upsert``/``link`` dedup + merge), so a runtime observation re-run folds in cleanly.

The lift (understand-layer design "The behavior map"):
  * ``entry_point``                      -> a root ``component`` that ``invokes`` a main ``behavior``;
  * ``runtime`` / ``runtime-suggestion`` -> ``runtime-dependency`` nodes + ``depends-on`` edges;
  * ``dependency`` (signal=capability)   -> ``behavior`` nodes (what it DOES: opens sockets, fetches
                                            URLs) + ``invokes``; network-reaching ones seed an endpoint;
  * RunGraph ``imports`` edges           -> ``runtime-dependency`` (linked lib) + ``depends-on``;
  * RunGraph ``network`` + ``dead-link`` -> ``network-endpoint`` + ``talks-to``;
  * RunGraph ``asset``                   -> ``media-asset`` + ``renders``;
  * RunGraph ``config``/``data``+``reads``-> ``state-store`` + ``reads``;
  * ``fidelity_risk``                    -> annotates the behavior (guest) / output (host) it concerns.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from autopsy.domain.behavior_map import (
    BehaviorMap,
    BehaviorNode,
    BehaviorNodeKind,
    BehaviorRelation,
    Provenance,
)
from autopsy.domain.graph import canon_runtime
from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.model.layers import risk_basis_label
from autopsy.domain.network_profile import human_network_denial
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.scoping import (
    CommoditySignal,
    commodity_signal,
    coordinate_matches_work,
    detect_opaque_subtrees,
    is_authored_anchor,
    is_under_opaque,
    is_vendor_manifest,
    sole_bundle_root,
)
from autopsy.domain.url_hygiene import is_endpoint_address, mechanism_opens
from autopsy.textutil import readable_text

#: The synthetic id of the artwork's primary behaviour node (what the work DOES, at a glance).
_MAIN_BEHAVIOR = "behavior:main"
#: The synthetic id of the primary rendered-output node (a fidelity host-risk anchor).
_DISPLAY_OUTPUT = "output:display"


def _file_id(member: str) -> str:
    """The stable behavior-node id for a FILE-role node anchored to member path ``member``.

    File-role identity is the MEMBER, not ``{kind}:{member}``: the kind (component / media-asset /
    state-store / …) is a PROMOTABLE ATTRIBUTE (``BehaviorMap.upsert`` promotes via ``_KIND_RANK``),
    NOT part of the id. Every file-role lifter keys on this ONE namespace, so a member seen as a
    component by one pass and as a data-read / media asset by another MERGES into a single node with
    the strongest kind — duplicate (component+state / component+asset) twins are impossible BY
    CONSTRUCTION. Behaviours (multiple per file) and non-file nodes (endpoints/runtimes/capabilities)
    keep their own kind-prefixed namespaces. The member is the same canonical run-graph id every other
    lifter resolves via :func:`_member_for_target`, so behavior-map and run-graph share ONE id space."""
    return f"file:{member}"


#: Back-compat alias — ``_component_id`` reads intent at the entry-point / import call sites (the node
#: IS a component there) while sharing the unified file-role id space.
_component_id = _file_id


def _observed(f: Finding) -> Literal["static", "runtime"]:
    """Whether a finding was parsed statically or OBSERVED at runtime (rvmc observation write-back)."""
    if str(f.detail.get("observed")) == "runtime" or "rvmc" in f.source_tool.lower():
        return "runtime"
    return "static"


# ---------------------------------------------------------------------------
# The builder
# ---------------------------------------------------------------------------


def build_behavior_map(kb: IntakeReport) -> BehaviorMap:
    """Lift ``kb``'s Findings + RunGraph into a semantic :class:`BehaviorMap` (deterministic, no LLM).

    Idempotent — safe to re-run each round / after a runtime observation write-back (merge/dedup).
    """
    bmap = BehaviorMap()
    graph = kb.run_graph

    root_id = _lift_entry_point(kb, bmap)
    _lift_runtimes(kb, bmap, root_id)
    _lift_capabilities(kb, bmap, root_id)
    _lift_imports(graph, bmap)
    _lift_network(kb, graph, bmap, root_id)
    _lift_assets_and_state(graph, bmap, root_id)
    _lift_fidelity_risks(kb, bmap, root_id)
    _fold_detail_maps(kb, bmap)
    _fold_derived_casts(kb, bmap)
    _lift_code_semantics(kb, bmap, root_id)
    _lift_artist_notes(kb, bmap)
    # Cross-module linker (blackboard weld): resolve each hop's outbound reference to the component
    # another module registered, turning the per-format fragments into one connected chain.
    from autopsy.domain.behavior_linker import link_behavior_map

    link_behavior_map(kb, bmap)
    _drop_context(bmap)
    _tag_commodity(kb, bmap)
    _connect_bundled(kb, bmap, root_id)
    return bmap


def _drop_context(bmap: BehaviorMap) -> None:
    """Context material (the bundle's ``context/`` folder: device disks, manuals, photos) is not part
    of the work: its file nodes and their edges leave the behaviour map."""
    from autopsy.domain.inventory import is_context

    gone = {n.id for n in bmap.nodes if n.source_refs and all(is_context(r) for r in n.source_refs)}
    if gone:
        bmap.nodes = [n for n in bmap.nodes if n.id not in gone]
        bmap.edges = [e for e in bmap.edges if e.src not in gone and e.dst not in gone]


def _connect_bundled(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> int:
    """Attach every still-orphan BUNDLED FILE member to the work root via a ``bundles`` edge —
    CONTAINMENT, not a behavioural claim. The evidence is run-graph membership (the file was unpacked
    FROM the archive); the edge is deliberately distinct from ``renders`` so a bundled-but-runtime-
    loaded asset (whose loader isn't statically resolvable) is honestly connected WITHOUT the
    doctrine-forbidden false "the work renders this". Only file-member node kinds that actually
    correspond to a run-graph member are touched — behaviours/endpoints and synthetic nodes are left
    alone — and only if still orphan after linking. Idempotent; additive."""
    from autopsy.domain.behavior_map import BehaviorNodeKind, BehaviorRelation

    if not root_id or bmap.get(root_id) is None:
        return 0
    bundlable = {
        BehaviorNodeKind.MEDIA_ASSET,
        BehaviorNodeKind.OUTPUT,
        BehaviorNodeKind.STATE_STORE,
    }
    graph = kb.run_graph
    linked = {e.src for e in bmap.edges} | {e.dst for e in bmap.edges}
    added = 0
    for node in list(bmap.nodes):
        if node.id in linked or node.id == root_id or node.kind not in bundlable:
            continue
        # evidence: a source_ref that IS a real run-graph member AND that this node represents (guards
        # against a node merely OWNED by a member — only the file's own node is "bundled").
        member = next(
            (
                r
                for r in (node.source_refs or [])
                if graph.get(r) is not None and (r in node.id or Path(r).name in node.id)
            ),
            None,
        )
        if member is None:
            continue
        bmap.link(
            root_id,
            node.id,
            BehaviorRelation.BUNDLES,
            summary=f"ships {node.label or Path(member).name}",
            evidence=f"bundled member {member} (unpacked from the archive)",
        )
        added += 1
    return added


#: Finding kinds that only the artist's OWN component/source carries — a member bearing one is
#: authored by definition and is EXEMPT from the commodity tag (so the work's own launcher / backend
#: is never subtracted even if it happens to look like a versioned artifact).
_AUTHORED_FINDING_KINDS: frozenset[str] = frozenset(
    {
        "control-flow",
        "behavior",
        "exec-sink",
        "remote-include",
        "fetch-mechanism",
        "artist-note",
        "director-cast",
    }
)

#: Node kinds anchored to a file member (or a bundled-dependency label) that CAN be commodity. An
#: endpoint / external-service is judged by the network-scope gate, not this file-prevalence signal.
_COMMODITY_TAGGABLE = frozenset(
    {
        BehaviorNodeKind.COMPONENT,
        BehaviorNodeKind.MEDIA_ASSET,
        BehaviorNodeKind.STATE_STORE,
        BehaviorNodeKind.RUNTIME_DEPENDENCY,
    }
)


def _researcher_authored(kb: IntakeReport) -> set[str]:
    """Members a conservator DECLARED authored via the commodity-scope gate's researcher override.

    The gate (``_commodity_scope_gate``) surfaces the AMBIGUOUS version-named jars and records the
    researcher's free-text answer in ``detail['researcher_scope']`` alongside the scoped member list.
    That answer is a HUMAN verdict ("Strata-1.2.jar is the artist's own"), so any ambiguous
    member whose id/basename the answer names OVERRIDES the heuristic commodity tag → authored. Match is
    conservative: only over the gate's own ambiguous set (never a free-for-all substring hunt)."""
    graph = kb.run_graph
    out: set[str] = set()
    for f in kb.findings:
        if f.source_tool != "commodity-scope-gate":
            continue
        answer = f.detail.get("researcher_scope")
        if not isinstance(answer, str) or not answer.strip():
            continue
        low = answer.lower()
        members = f.detail.get("ambiguous_members")
        for m in members if isinstance(members, list) else []:
            ms = str(m)
            base = ms.rsplit("/", 1)[-1]
            if ms.lower() in low or (base and base.lower() in low):
                out.add(_member_for_target(graph, ms))
    return out


def _authored_members(kb: IntakeReport, *, code_is_authored: bool = True) -> set[str]:
    """The members EXEMPT from the commodity signal — authored by definition: the resolved entry point
    and any member carrying an authored-behaviour finding. Normalised to canonical run-graph ids so a
    deep reader's absolute path matches. Shared by the tag pass and the commodity-scope gate.

    ``code_is_authored=False`` drops the behaviour-finding exemption: a vendored library's decompiled
    code yields behaviour findings too, so a question ABOUT that code (whose fetch is it?) must not
    use them to call the library authored."""
    graph = kb.run_graph
    authored: set[str] = set()
    if kb.entry_point is not None:
        authored.add(_member_for_target(graph, kb.entry_point.path))
    for f in kb.findings if code_is_authored else ():
        if f.kind in _AUTHORED_FINDING_KINDS and f.target_path:
            authored.add(_member_for_target(graph, f.target_path))
    # HUMAN override: a conservator's authored verdict from the commodity-scope gate wins over heuristics.
    authored |= _researcher_authored(kb)
    return authored


#: MANIFEST keys whose presence marks a jar as a THIRD-PARTY published artifact by its own provenance
#: declaration (an OSGi bundle id / a JPMS module name / a named vendor) — the "vendor manifest"
#: content signal now lives in ``domain.scoping`` (:func:`is_vendor_manifest`), the single source shared
#: with the entry-point picker so both agree on what counts as a self-declared library.


def _jar_content_index(kb: IntakeReport) -> dict[str, tuple[str | None, bool]]:
    """Per-jar-member CONTENT signal from ``java_fingerprint``'s ``metadata`` findings:
    ``member-id -> (maven_coordinate | None, vendor_manifest?)``. The self-declared Maven coordinate +
    manifest are what make the library-vs-artwork call content-based (grounded in the jar internals),
    not filename-based. Keyed on the canonical run-graph member id (the finding ``target_path``)."""
    graph = kb.run_graph
    idx: dict[str, tuple[str | None, bool]] = {}
    for f in kb.findings:
        if f.kind != "metadata" or not f.target_path:
            continue
        member = _member_for_target(graph, f.target_path)
        coord = f.detail.get("maven_coordinate")
        manifest = f.detail.get("manifest")
        vendor = is_vendor_manifest(manifest if isinstance(manifest, dict) else {})
        # ACCUMULATE, never clobber: a jar member gets a ``metadata`` finding from BOTH Tika (bulk, no
        # coordinate) and java_fingerprint (the coordinate). Order is not guaranteed (the priority-cap
        # fold appends identity findings late), so a blank Tika finding must not erase a known coordinate.
        this_coord = str(coord) if isinstance(coord, str) and coord else None
        prev_coord, prev_vendor = idx.get(member, (None, False))
        idx[member] = (this_coord or prev_coord, vendor or prev_vendor)
    return idx


def classify_commodity_members(
    kb: IntakeReport, *, code_is_authored: bool = True
) -> dict[str, CommoditySignal]:
    """Deterministic commodity verdict per run-graph FILE member — the SHARED source of truth for the
    behavior-map tag and the commodity-scope gate (so both agree on what is confident vs ambiguous).

    CONTENT-primary: a jar's self-declared Maven coordinate / vendor manifest (from ``java_fingerprint``)
    decides library-vs-artwork; the filename is only the fallback for a BARE jar. A jar whose coordinate
    names the WORK itself is exempt (the artist's own published jar). Applies the entry-point +
    authored-finding EXEMPTION and the authored-anchor name hint. Returns ``member-id -> CommoditySignal``
    for every commodity member (a member ABSENT is authored / not commodity). Generic throughout —
    the jar's OWN declaration + prevalence + structure, never a hardcoded library name."""
    graph = kb.run_graph
    # PATH-bearing members only: detect_opaque_subtrees / sole_bundle_root reason over workspace-relative
    # POSIX paths, so a NETWORK node (its id is an endpoint host, not a path) would corrupt the subtree
    # density/ancestry detection. Filter endpoints out before scoping.
    members = [
        n.id for n in graph.nodes if not n.id.startswith("__") and n.role is not NodeRole.NETWORK
    ]
    subtrees = detect_opaque_subtrees(members)
    bundle_root = sole_bundle_root(members)
    authored = _authored_members(kb, code_is_authored=code_is_authored)
    content = _jar_content_index(kb)
    out: dict[str, CommoditySignal] = {}
    for m in members:
        if m in authored:
            continue
        coord, vendor = content.get(m, (None, False))
        # The artist's OWN published jar — a coordinate whose artifactId names the work — is authored.
        if coord and coordinate_matches_work(coord, bundle_root):
            continue
        gn = graph.get(m)
        sha = (gn.digest or None) if gn is not None else None  # the node's content digest
        verdict = commodity_signal(
            m,
            under_opaque=is_under_opaque(m, subtrees),
            sha256=sha,
            maven_coordinate=coord,
            vendor_manifest=vendor,
            authored_anchor=is_authored_anchor(m, bundle_root),
            prevalence=kb.member_prevalence.get(m, 0),
        )
        if verdict is not None:
            out[m] = verdict
    return out


def _tag_commodity(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Tag GENERICALLY-COMMODITY nodes so downstream can SUBTRACT the bundled third-party layer.

    autopsy doctrine (commodity-vs-authored): a bundled runtime/library ships WITH the work but is not
    the artist's authorship. Before this pass the behavior map treated every bundled jar/dll as an
    authored ``component`` (byte-buddy / antlr / guava as first-class parts, even the entry point).
    The deterministic ``domain.scoping`` signals EXTRACT the commodity layer GENERICALLY — a
    content-prevalence hash, an auto-opaque vendored subtree, a version-named library artifact, a
    machine-generated file — NEVER a hardcoded name or a per-kind rule. This stamps each matching
    file-backed node ``detail['commodity']=True`` (+ signal / reason / CONFIDENCE); a ``confident``
    node may be auto-subtracted downstream, an ``ambiguous`` one is left in the authored structure for
    the researcher (the commodity-scope gate surfaces it). Still an extracted signal, not a verdict.

    The resolved ENTRY POINT and any member carrying an authored-behaviour finding are EXEMPT (authored
    by definition), so the work's own launcher / jar is never mis-subtracted."""
    graph = kb.run_graph
    by_member = classify_commodity_members(
        kb
    )  # canonical file-member verdicts (exemptions applied)
    # PATH-bearing members only (see classify_commodity_members) — endpoints must not enter scoping.
    members = [
        n.id for n in graph.nodes if not n.id.startswith("__") and n.role is not NodeRole.NETWORK
    ]
    graph_members = set(members)
    subtrees = detect_opaque_subtrees(members)
    bundle_root = sole_bundle_root(members)
    authored = _authored_members(kb)

    for node in bmap.nodes:
        if node.kind not in _COMMODITY_TAGGABLE:
            continue
        # The anchored member (a component/asset/state) or the bare dependency LABEL (a lib jar
        # projected into layers.guest.runtime as ``antlr-2.7.7.jar`` with no path to test).
        member = _member_for_target(graph, node.source_refs[0]) if node.source_refs else node.label
        if not member or member in authored:
            continue
        if member in graph_members:
            # AUTHORITATIVE shared verdict; absent = authored / not commodity (incl. a jar whose Maven
            # coordinate names the work) → do NOT re-classify, or the content exemption would be lost.
            verdict = by_member.get(member)
        else:
            # A LABEL-only node (a bare runtime label absent from the graph) — classify directly with
            # the same primitives (no jar-content available for a bare label; name/structure only).
            verdict = commodity_signal(
                member,
                under_opaque=is_under_opaque(member, subtrees),
                authored_anchor=is_authored_anchor(member, bundle_root),
            )
        if verdict is not None:
            node.detail["commodity"] = True
            node.detail["commodity_signal"] = verdict.signal
            node.detail["commodity_reason"] = verdict.reason
            # confident → downstream may AUTO-SUBTRACT; ambiguous → a version-named jar that could be
            # the artist's own — left in the authored structure, surfaced by the commodity-scope gate.
            node.detail["commodity_confidence"] = verdict.confidence


#: Human-input device classification for a handler/trigger event token. Ordered: the first family
#: whose token appears in the (lowercased) event wins — ``keyboard`` before ``mouse`` so ``keypress``
#: is a key, not a mouse-press. A token matching NOTHING (``enterFrame`` / ``load`` / ``idle`` /
#: ``startMovie`` / a frame label) is NOT human input → ``None`` → no interaction edge (lifecycle noise
#: never enters the map). Substring match, so ``onMouseUp`` / ``mouseUp`` / ``on(release)`` all resolve.
_INPUT_DEVICE_TOKENS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("key",), "keyboard"),
    (("touch", "pointer", "swipe", "tap", "gesture"), "pointer/touch"),
    (
        ("mouse", "click", "rollover", "mouseover", "press", "release", "drag", "wheel", "hover"),
        "mouse",
    ),
    (("submit", "change", "input", "focus", "blur"), "form-control"),
)


def input_device(event: str | None) -> str | None:
    """The human-input device a handler/trigger event reads (``mouse`` / ``keyboard`` / …), or ``None``
    if the trigger is not human input (a lifecycle/frame/load event). See ``_INPUT_DEVICE_TOKENS``."""
    if not event:
        return None
    e = event.strip().lower()
    for tokens, device in _INPUT_DEVICE_TOKENS:
        if any(t in e for t in tokens):
            return device
    return None


def _wire_input(bmap: BehaviorMap, effect_id: str, event: str, prov: list[Provenance]) -> bool:
    """If ``event`` is a human-input trigger, upsert its ``input:{device}`` node and link the effect
    ``--triggered-by--> input`` (the interaction map). Returns True iff an input edge was made."""
    from autopsy.domain.behavior_map import BehaviorNodeKind, BehaviorRelation

    device = input_device(event)
    if device is None:
        return False
    input_id = f"input:{device}"
    bmap.upsert(
        input_id,
        BehaviorNodeKind.INPUT_DEVICE,
        label=device,
        summary=f"{device} input the work reads from the visitor",
        layer=Layer.GUEST,
        confidence=Confidence.HIGH,
        provenance=prov,
    )
    bmap.link(
        effect_id,
        input_id,
        BehaviorRelation.TRIGGERED_BY,
        summary=f"triggered by {event}",
        confidence=Confidence.HIGH,
        provenance=prov,
        evidence=f"effect sits in the {event} handler",
    )
    return True


def _lift_interaction(
    f: Finding,
    bmap: BehaviorMap,
    owner_ref: str,
    prov: list[Provenance],
    root_id: str | None,
) -> None:
    """Lift ONE ``interaction`` finding (a per-lang ``interactions()`` join: an input handler wired to
    the effect it drives) into ``owner --invokes--> effect --triggered-by--> input``. Drops the finding
    if it has no classified effect or a non-human trigger — a handler that DOES nothing is not mapped."""
    from autopsy.domain.behavior_map import BehaviorNodeKind, BehaviorRelation

    ekind = str(f.detail.get("effect_kind") or "")
    event = str(f.detail.get("input_event") or f.detail.get("trigger") or "")
    if not ekind or input_device(event) is None:
        return
    tgt = f.target_path or ""
    target = str(f.detail.get("effect_target") or f.detail.get("mechanism") or ekind)
    eid = f"behavior:{ekind}:{tgt}:{target}"
    bmap.upsert(
        eid,
        BehaviorNodeKind.BEHAVIOR,
        label=f"{ekind}: {target}",
        summary=f.summary,
        layer=Layer.GUEST,
        confidence=f.confidence,
        provenance=prov,
        source_refs=[owner_ref] if owner_ref else None,
        detail=dict(f.detail),
    )
    comp_id = _file_id(owner_ref) if owner_ref else ""
    invoker = comp_id if (comp_id and bmap.get(comp_id) is not None) else root_id
    if invoker and invoker != eid:
        bmap.link(invoker, eid, BehaviorRelation.INVOKES, summary=f"exhibits {ekind}")
    _wire_input(bmap, eid, event, prov)


def _lift_code_semantics(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Lift code-semantics Findings (dispatcher / behaviour / RFI / runtime-constraint) into the
    behavior map so the understand doc narrates what the backend DOES — not just its files.

    Human-input handlers are joined to their effects here: a finding whose ``detail['trigger']`` names
    a human-input event (a click/keypress) gets an ``input-device`` node + a ``triggered-by`` edge from
    the effect it drives — the interaction map. A bare ``interaction`` handler that drives NOTHING is
    dropped as noise (every interactive work has a mouseUp handler; the signal is what it DOES)."""
    from autopsy.domain.behavior_map import BehaviorNodeKind, BehaviorRelation

    for f in kb.findings:
        prov = [Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))]
        tgt = f.target_path or ""
        # The owning member as the CANONICAL run-graph id (deep readers report absolute/prefixed paths)
        # — the behavior node's source_refs must match the ``file:{normalized}`` id _lift_component
        # creates, or the linker's _owning_component fallback resolves to a component node that does not
        # exist and the stranded ref never welds.
        owner_ref = _member_for_target(kb.run_graph, tgt) if tgt else ""
        if f.kind == "control-flow":
            nid = f"behavior:dispatcher:{tgt}"
            bmap.upsert(
                nid,
                BehaviorNodeKind.BEHAVIOR,
                label="dispatcher/front-controller",
                summary=f.summary,
                layer=Layer.GUEST,
                confidence=f.confidence,
                provenance=prov,
                detail={"routes": f.detail.get("routes")},
            )
            if root_id:
                bmap.link(
                    root_id, nid, BehaviorRelation.INVOKES, summary="routes requests to handlers"
                )
        elif f.kind == "behavior":
            bk = str(f.detail.get("behavior_kind", "behavior"))
            # An ``interaction`` join (input handler -> effect) is its OWN lift: it becomes the
            # interaction map (input-device + triggered-by), NOT a floating behaviour node. A bare
            # handler with no effect is dropped inside _lift_interaction (noise).
            if bk == "interaction":
                _lift_interaction(f, bmap, owner_ref, prov, root_id)
                continue
            # A purely DESCRIPTIVE behaviour ABOUT a media asset (a QuickTime ``media-track`` /
            # ``interactive`` inventory with no outbound host/ref) is a PROPERTY of that .mov/.wav, not
            # a component action. Fold it ONTO the asset node — a richer summary + a detail note —
            # instead of a floating behaviour node the linker can never weld (it has nothing to weld TO).
            asset_id = _file_id(owner_ref) if owner_ref else ""
            asset = bmap.get(asset_id) if asset_id else None
            outbound = any(f.detail.get(k) for k in ("host", "url", "ref", "argv_script"))
            if (
                asset is not None
                and asset.kind is BehaviorNodeKind.MEDIA_ASSET
                and not outbound
                and bk in ("media-track", "interactive")
            ):
                bmap.upsert(
                    asset_id,
                    BehaviorNodeKind.MEDIA_ASSET,
                    label=asset.label,
                    summary=f.summary,  # higher-confidence media summary enriches the asset node
                    layer=Layer.GUEST,
                    confidence=f.confidence,
                    provenance=prov,
                    source_refs=[owner_ref],
                    detail={f"behaviour:{bk}": f.summary},
                )
                continue
            # Preserve detail (behavior_kind / url / host / ref / argv_script) AND the owning member
            # (source_refs): the cross-module linker's stranded-ref weld reads the outbound ref off
            # detail and resolves its OWNER via source_refs — dropping either strands the reference.
            nid = f"behavior:{bk}:{tgt}"
            bmap.upsert(
                nid,
                BehaviorNodeKind.BEHAVIOR,
                label=bk,
                summary=f.summary,
                layer=Layer.GUEST,
                confidence=f.confidence,
                provenance=prov,
                source_refs=[owner_ref] if owner_ref else None,
                detail=dict(f.detail),
            )
            # Weld the OWNER -> this behaviour (``invokes``): the behaviour was found IN that member's
            # code, so the component that IS the member exhibits it (evidence-based, like the dispatcher
            # branch above). Prefer the member's own component node; else the work root. The linker may
            # ALSO weld the behaviour -> its endpoint (outbound ref) — this is the other half so the
            # node never floats. Gated on a real target (a payload-only map finding has none).
            if tgt:
                comp_id = _file_id(owner_ref) if owner_ref else ""
                invoker = comp_id if (comp_id and bmap.get(comp_id) is not None) else root_id
                if invoker and invoker != nid:
                    bmap.link(invoker, nid, BehaviorRelation.INVOKES, summary=f"exhibits {bk}")
            # A causal navigation/behaviour whose enclosing handler is a human-input event (click →
            # go to movie) becomes an interaction edge: effect --triggered-by--> input-device.
            _wire_input(bmap, nid, str(f.detail.get("trigger") or ""), prov)
        elif f.kind == "remote-include":
            host = str(f.detail.get("host") or "")
            nid = f"endpoint:{host}" if host else f"behavior:rfi:{tgt}"
            bmap.upsert(
                nid,
                BehaviorNodeKind.NETWORK_ENDPOINT,
                label=host or "remote-include",
                summary=f.summary,
                layer=Layer.NETWORK,
                confidence=f.confidence,
                provenance=prov,
            )
        elif f.kind == "fetch-mechanism":
            # How the work PULLS content (screen-scrape / API / download) + the concrete host it hits.
            # A code-declared net dependency (a dead source host is often WHY the work is broken), so it
            # rides as a NETWORK_ENDPOINT the understand doc narrates — not just a file. Host-keyed so a
            # single source (google.de scraped by several tools) collapses to one endpoint node.
            host = str(f.detail.get("host") or "")
            nid = f"endpoint:{host}" if host else f"behavior:fetch:{tgt}"
            bmap.upsert(
                nid,
                BehaviorNodeKind.NETWORK_ENDPOINT,
                label=host or "fetch-mechanism",
                summary=f.summary,
                layer=Layer.NETWORK,
                confidence=f.confidence,
                provenance=prov,
                detail={"mechanism": f.detail.get("mechanism"), "tool": f.detail.get("tool")},
            )
            # Attribute the fetch to the member that DECLARES it (getnews.sh), not the entry root —
            # so the chain reads front -> handler -> fetcher -> host, not entry -> host.
            fsrc = _lift_component(kb.run_graph, bmap, tgt) if tgt else root_id
            if fsrc:
                # a link / window.open hands the address to the visitor: opened, not fetched
                opens = mechanism_opens(str(f.detail.get("mechanism") or ""))
                verb = "opens it (a link)" if opens else "fetches content"
                bmap.link(fsrc, nid, BehaviorRelation.TALKS_TO, summary=verb)
            # click/keypress → fetch(url): the causal ``trigger`` names the enclosing input handler.
            _wire_input(bmap, nid, str(f.detail.get("trigger") or ""), prov)
        elif f.kind == "exec-sink":
            # The backend shells out to an external command/script (shell_exec/exec/system → getX.sh).
            # A defining behaviour of the work's server side, so the understand doc names it.
            # Preserve behavior_kind + ref so the linker's stranded-ref weld can resolve the shelled-out
            # script (getX.sh) to its component: _stranded_ref keys on behavior_kind in {exec,shells-out}
            # + argv_script/ref — without behavior_kind the exec sink is never welded to its script.
            argv = f.detail.get("argv_script")
            bmap.upsert(
                f"behavior:exec:{tgt}",
                BehaviorNodeKind.BEHAVIOR,
                label="shells out",
                summary=f.summary,
                layer=Layer.GUEST,
                confidence=f.confidence,
                provenance=prov,
                source_refs=[owner_ref] if owner_ref else None,
                detail={
                    "behavior_kind": "exec",
                    "sink": f.detail.get("sink"),
                    "command": f.detail.get("command"),
                    "argv_script": argv,
                    "ref": argv,
                },
            )
            esrc = _lift_component(kb.run_graph, bmap, tgt) if tgt else root_id
            if esrc:
                bmap.link(
                    esrc,
                    f"behavior:exec:{tgt}",
                    BehaviorRelation.INVOKES,
                    summary="runs an external command",
                )
        elif f.kind == "runtime-constraint":
            interp = str(f.detail.get("interpreter", "runtime"))
            bmap.upsert(
                f"runtime-dependency:{interp}",
                BehaviorNodeKind.RUNTIME_DEPENDENCY,
                label=interp,
                summary=f.summary,
                layer=Layer.GUEST,
                confidence=f.confidence,
                provenance=prov,
                detail={"max_version": f.detail.get("max_version")},
            )


def _fold_derived_casts(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Fold a carved DERIVATIVE (e.g. a Director cast carved out of a projector) into its parent.

    ``director_cast`` carves the embedded movie into its own member so ProjectorRays can read it — but
    that movie is NOT a second work: it's the INSIDE of the projector. This is a DIFFERENT concern from
    the file-role id unification (which collapses one member's component+asset+state twins): here TWO
    distinct members (the carved cast and its parent projector) must read as one work. Left alone the
    carved member surfaces as a separate ``component`` (its net-Lingo findings hang off it), reading as
    "a second thing." So: re-point every edge on the carved member onto the parent (the projector),
    then keep the carved member itself as a ``media-asset`` the parent RENDERS, tagged ``derived_from``
    the parent — one work, its inner cast shown as derived (GENERAL: any ``derived_from`` finding).

    Under the unified file-role id space the carved member is ONE node (``file:<carved>``); we demote
    its kind to ``media-asset`` and hang a single ``renders`` off the parent, rather than dropping a
    now-separate component and re-linking a separate asset node (the pre-unification shape)."""
    graph = kb.run_graph
    # carved member id → parent (projector) member id, from the director-cast findings.
    derived: dict[str, str] = {}
    for f in kb.findings:
        if f.kind == "director-cast" and f.target_path:
            carved = str(f.detail.get("carved") or "")
            if not carved:
                continue
            carved_id = _member_for_target(graph, carved)
            parent_id = _member_for_target(graph, f.target_path)
            if carved_id != parent_id:
                derived[carved_id] = parent_id
    if not derived:
        return
    for carved_id, parent_id in derived.items():
        carved_nid, parent_nid = _file_id(carved_id), _file_id(parent_id)
        carved_node = bmap.get(carved_nid)
        if carved_node is None or bmap.get(parent_nid) is None:
            continue
        # Re-point the carved member's behaviour edges onto the parent projector (one work — the cast is
        # the INSIDE of the projector), dropping self-loops / exact dups.
        for e in bmap.edges:
            if e.src == carved_nid:
                e.src = parent_nid
            if e.dst == carved_nid:
                e.dst = parent_nid
        bmap.edges = [e for e in bmap.edges if e.src != e.dst]
        _dedup_edges(bmap)
        # Keep the carved member as a DERIVED media-asset the parent renders (not a separate component).
        carved_node.kind = BehaviorNodeKind.MEDIA_ASSET
        carved_node.detail["derived_from"] = parent_id
        bmap.link(
            parent_nid,
            carved_nid,
            BehaviorRelation.RENDERS,
            summary=f"carved from {Path(parent_id).name} (embedded cast)",
            provenance=[Provenance(source="director_cast", from_finding="director-cast")],
        )


def _dedup_edges(bmap: BehaviorMap) -> None:
    """Drop duplicate (src, dst, relation) edges after a re-point (keeps the first)."""
    seen: set[tuple[str, str, str]] = set()
    kept = []
    for e in bmap.edges:
        key = (e.src, e.dst, e.relation.value)
        if key in seen:
            continue
        seen.add(key)
        kept.append(e)
    bmap.edges = kept


def _lift_entry_point(kb: IntakeReport, bmap: BehaviorMap) -> str | None:
    """The entry point -> a root ``component`` that ``invokes`` the work's main ``behavior``."""
    ep = kb.entry_point
    if ep is None:
        return None
    # Normalise the entry member to the canonical run-graph id (as _lift_component does) so the entry
    # component is ONE node — not a raw-``ep.path`` twin beside the normalised one the other lifts key
    # on (which split the welded chain across two index.html nodes).
    root_id = _component_id(_member_for_target(kb.run_graph, ep.path))
    prov = Provenance(source="entry_point", from_finding="entry-point", observed="static")
    verdict = kb.verdict or f"{ep.kind} launched by {Path(ep.path).name}"
    bmap.upsert(
        root_id,
        BehaviorNodeKind.COMPONENT,
        label=Path(ep.path).name,
        summary=verdict,
        layer=Layer.GUEST,
        confidence=Confidence.HIGH,
        provenance=[prov],
        source_refs=[ep.path],
        detail={"entry_kind": ep.kind},
    )
    bmap.upsert(
        _MAIN_BEHAVIOR,
        BehaviorNodeKind.BEHAVIOR,
        label=kb.work_kind or "runs",
        summary=verdict,
        layer=Layer.GUEST,
        confidence=Confidence.MEDIUM,
        provenance=[Provenance(source="behavior-lift", observed="static")],
        source_refs=[ep.path],
    )
    bmap.link(
        root_id,
        _MAIN_BEHAVIOR,
        BehaviorRelation.INVOKES,
        summary="the entry point drives the work",
        confidence=Confidence.HIGH,
        provenance=[prov],
        evidence=ep.evidence,
    )
    return root_id


def _lift_runtimes(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Runtimes -> ``runtime-dependency`` nodes + ``depends-on`` edges (what the work needs to run).

    Sources both the PROJECTED canonical runtime list (``layers.guest.runtime``) and the raw
    ``runtime`` / ``runtime-suggestion`` Findings (so a module's own name + evidence + provenance ride
    along, and a runtime OBSERVED at runtime folds in with ``observed='runtime'``).
    """

    # A runtime has ONE canonical identity. The same runtime otherwise splits into several
    # ``depends-on`` nodes because each source phrases it differently ("director" / "Macromedia/Adobe
    # Director & Shockwave" / "classic_mac" / "Classic Mac OS (forks / HyperCard / carriers)" …). Key
    # EVERY runtime node on the shared ``canon_runtime`` (module_ids + labels collapse to one name), so
    # the projection and the findings land on the SAME node.
    def _emit(name: object, *, provenance: Provenance, base_vm: object = None) -> None:
        if not (isinstance(name, str) and name):
            return  # a non-str runtime (an LLM returning a LIST) never spawns a node
        label = canon_runtime(name)
        dep_id = f"runtime:{label}"
        bmap.upsert(
            dep_id,
            BehaviorNodeKind.RUNTIME_DEPENDENCY,
            label=label,
            summary=f"requires the {label} runtime",
            layer=Layer.GUEST,
            confidence=Confidence.HIGH,
            provenance=[provenance],
            detail={"base_vm": base_vm} if base_vm else None,
        )
        if root_id is not None:
            bmap.link(
                root_id,
                dep_id,
                BehaviorRelation.DEPENDS_ON,
                summary=f"needs {label}",
                confidence=Confidence.HIGH,
                provenance=[provenance],
            )

    for rt in kb.layers.guest.runtime:
        _emit(rt, provenance=Provenance(source="runtime-projection", observed="static"))
    for f in kb.findings:
        if f.kind not in ("runtime", "runtime-suggestion"):
            continue
        # NODE creation needs a CANONICAL runtime KEY (module_id or a runtime name). A prose-only
        # finding with neither (an LLM's "X is a classic Mac application entry point") does NOT spawn a
        # node — it corroborates; its prose still lives as a Finding.
        name = f.detail.get("runtime") or f.detail.get("module_id")
        _emit(
            name,
            provenance=Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f)),
            base_vm=f.detail.get("base_vm"),
        )


def _lift_capabilities(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Capability findings -> ``behavior`` nodes (what the work DOES) + ``invokes`` edges.

    This is the fix for the "the report ignores the inner workings" gap: a deep reader that fingerprints
    a behavioural CAPABILITY (network I/O, URL-fetching, an HTTP client, a browser bridge) emits a
    ``dependency`` finding tagged ``detail['signal']=='capability'``. Those never reached the behavior
    map (only ``runtime`` findings did), so a net-art work read its sockets/Net-Lingo strings yet the
    write-up still said "network: none". Lift them by the STRUCTURED ``signal`` field (not by string-
    matching prose — general, works for any capability a reader adds).

    A capability flagged ``detail['reaches_network']`` ALSO seeds a ``network-endpoint`` placeholder +
    a ``talks-to`` edge, so the network layer reflects "reaches the network (endpoint computed at
    runtime — not statically resolved)" instead of a false "no endpoints".
    """
    denial = human_network_denial(kb.findings)
    for f in kb.findings:
        if f.kind != "dependency" or f.detail.get("signal") != "capability":
            continue
        if (
            denial
            and f.detail.get("reaches_network")
            and f.detail.get("via") == "content-scan net_probe"
        ):
            # a network capability guessed from strings, against the conservator's "no network":
            # the human statement wins (DETERMINISTIC > HUMAN > guess); no node, no placeholder endpoint
            continue
        label = str(f.detail.get("identified") or f.summary)
        cap_id = f"capability:{label}"
        prov = Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        note = str(f.detail.get("note") or "")
        # Normalise the finding's target_path (deep readers report an ABSOLUTE workspace path) to the
        # workspace-RELATIVE run-graph member id, so the capability hangs off the SAME component node
        # as the entry-point lift instead of spawning a duplicate absolute-path component (which
        # surfaced as a second bogus top-level node in the map).
        member = _member_for_target(kb.run_graph, f.target_path) if f.target_path else None
        bmap.upsert(
            cap_id,
            BehaviorNodeKind.BEHAVIOR,
            label=label,
            summary=(note or f"the work has capability: {label}"),
            layer=f.layer,
            confidence=f.confidence,
            provenance=[prov],
            source_refs=[member] if member else None,
            detail={"capability": True, "reaches_network": bool(f.detail.get("reaches_network"))},
        )
        src_id = _lift_component(kb.run_graph, bmap, member) if member else root_id
        if src_id is not None:
            bmap.link(
                src_id,
                cap_id,
                BehaviorRelation.INVOKES,
                summary=f.summary,
                confidence=f.confidence,
                provenance=[prov],
                evidence=f.evidence,
            )
        # A network-reaching capability means the work talks to the network even when NO literal
        # endpoint was extracted (net-art computes URLs in code / the Director cast). Seed a
        # placeholder endpoint so the network layer isn't falsely empty.
        if f.detail.get("reaches_network") and src_id is not None:
            ep_id = _upsert_endpoint(
                bmap,
                "(endpoint computed at runtime — not statically resolved)",
                status="capability-only",
                f=f,
            )
            bmap.link(
                src_id,
                ep_id,
                BehaviorRelation.TALKS_TO,
                summary=f"reaches the network via {label}",
                confidence=f.confidence,
                provenance=[prov],
                evidence=f.evidence,
            )


def _lift_imports(graph: RunGraph, bmap: BehaviorMap) -> None:
    """RunGraph ``imports`` edges -> a ``runtime-dependency`` (the linked lib) + ``depends-on``."""
    for e in graph.edges:
        if e.relation is not EdgeRelation.IMPORTS:
            continue
        dep_id = f"lib:{e.dst}"
        dst = graph.get(e.dst)
        summary = (
            f"links {e.dst}"
            if dst is None or not dst.detail.get("runtime")
            else f"links {e.dst} ({dst.detail['runtime']})"
        )
        bmap.upsert(
            dep_id,
            BehaviorNodeKind.RUNTIME_DEPENDENCY,
            label=e.dst,
            summary=summary,
            layer=Layer.GUEST,
            confidence=Confidence.HIGH,
            provenance=[
                Provenance(source="run-graph", from_finding="dependency", observed="static")
            ],
            source_refs=[e.dst],
        )
        src_id = _lift_component(graph, bmap, e.src)
        bmap.link(
            src_id,
            dep_id,
            BehaviorRelation.DEPENDS_ON,
            summary=f"imports {e.dst}",
            confidence=Confidence.HIGH,
            provenance=[
                Provenance(source="run-graph", from_finding="dependency", observed="static")
            ],
            evidence=e.evidence,
        )


def _lift_network(
    kb: IntakeReport, graph: RunGraph, bmap: BehaviorMap, root_id: str | None
) -> None:
    """RunGraph ``network`` nodes + ``dead-link`` findings -> ``network-endpoint`` + ``talks-to``."""
    for n in graph.network_nodes():
        _upsert_endpoint(bmap, n.id, status=str(n.detail.get("status") or "likely-dead"))
    for e in graph.edges:
        if e.relation is not EdgeRelation.CONNECTS:
            continue
        src_id = _lift_component(graph, bmap, e.src)
        bmap.link(
            src_id,
            f"endpoint:{e.dst}",
            BehaviorRelation.TALKS_TO,
            summary=f"reaches {e.dst}",
            confidence=Confidence.MEDIUM,
            provenance=[Provenance(source="run-graph", from_finding="network", observed="static")],
            evidence=e.evidence,
        )
    # dead-link findings (deep_text / module deep-readers) — a talks-to from the referencing member,
    # or (when unattributable) from the root component.
    for f in kb.findings:
        if f.kind != "dead-link":
            continue
        url = str(f.detail.get("url") or f.summary)
        if not is_endpoint_address(url):  # "none" is no endpoint — never draw a talks-to to it
            continue
        ep_id = _upsert_endpoint(
            bmap, url, status=str(f.detail.get("status") or "likely-dead"), f=f
        )
        dl_src = _lift_component(graph, bmap, f.target_path) if f.target_path else root_id
        if dl_src is not None:
            bmap.link(
                dl_src,
                ep_id,
                BehaviorRelation.TALKS_TO,
                summary=f"reaches {url}",
                confidence=f.confidence,
                provenance=[
                    Provenance(
                        source=f.source_tool, from_finding="dead-link", observed=_observed(f)
                    )
                ],
                evidence=f.evidence,
            )


def _lift_assets_and_state(graph: RunGraph, bmap: BehaviorMap, root_id: str | None) -> None:
    """RunGraph asset nodes -> ``media-asset`` (rendered); config/data -> ``state-store`` (read).

    Isolated members are seeded from node roles; ``reads`` edges then wire the concrete src->dst
    relation (``renders`` for a media asset, ``reads`` for a state store).
    """
    for n in graph.nodes:
        if n.id.startswith("__"):
            continue
        if n.role is NodeRole.ASSET:
            # SEED the asset node only — do NOT assert ``root --RENDERS--> asset`` here. A bundled
            # asset with no read/render evidence is not proof the work renders it; the RENDERS edge
            # is emitted below ONLY from a concrete ``reads``-edge (the evidence-backed path).
            _upsert_asset(bmap, n.id, n.label)
        elif n.role in (NodeRole.CONFIG, NodeRole.DATA):
            _upsert_state(bmap, n.id, n.label)

    for e in graph.edges:
        if e.relation is not EdgeRelation.READS:
            continue
        dst = graph.get(e.dst)
        role = dst.role if dst is not None else NodeRole.DATA
        src_id = _lift_component(graph, bmap, e.src)
        if role is NodeRole.ASSET:
            a_id = _upsert_asset(bmap, e.dst, dst.label if dst else "")
            bmap.link(
                src_id,
                a_id,
                BehaviorRelation.RENDERS,
                summary=f"renders {e.dst}",
                provenance=[
                    Provenance(source="run-graph", from_finding="reads", observed="static")
                ],
                evidence=e.evidence,
            )
        else:
            s_id = _upsert_state(bmap, e.dst, dst.label if dst else "")
            bmap.link(
                src_id,
                s_id,
                BehaviorRelation.READS,
                summary=f"reads {e.dst}",
                provenance=[
                    Provenance(source="run-graph", from_finding="reads", observed="static")
                ],
                evidence=e.evidence,
            )


def _lift_fidelity_risks(kb: IntakeReport, bmap: BehaviorMap, root_id: str | None) -> None:
    """Fidelity risks ANNOTATE the behaviour (guest) / output (host) they concern (identity-defining)."""
    for fr in kb.fidelity_risks:
        note = f"[{fr.layer.value}] {fr.property}: {fr.note}"
        note = risk_basis_label(fr.basis) + note  # the digest reads the prefix back
        if fr.layer is Layer.HOST:
            # The node SUMMARY stays neutral: a fidelity risk is a catalog-template HYPOTHESIS
            # (conditional, per-runtime boilerplate), and a risk text in the summary gets narrated
            # as observed behavior ("emulating CRT phosphor" — a real narration). The risk
            # itself travels ONLY in the risk annotation (_annotate_risk below), which the digest
            # renders explicitly marked.
            bmap.upsert(
                _DISPLAY_OUTPUT,
                BehaviorNodeKind.OUTPUT,
                label="rendered display",
                summary="primary rendered output",
                layer=Layer.HOST,
                confidence=Confidence.MEDIUM,
                provenance=[
                    Provenance(source="fidelity", from_finding="fidelity_risk", observed="static")
                ],
            )
            _annotate_risk(bmap.get(_DISPLAY_OUTPUT), note)
            if root_id is not None:
                bmap.link(
                    root_id,
                    _DISPLAY_OUTPUT,
                    BehaviorRelation.RENDERS,
                    summary=fr.property,
                    provenance=[Provenance(source="fidelity", observed="static")],
                    evidence=fr.evidence,
                )
        else:
            _annotate_risk(bmap.get(_MAIN_BEHAVIOR), note)


def _fold_detail_maps(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Fold any module ``finding.detail['map'] = {nodes, edges}`` side-output into the map.

    The richer, post-MVP seam (understand-layer design): a module contributes semantic nodes/edges
    directly (e.g. java: "this component captures a webcam via QTJava and renders full-screen").
    Malformed contributions are skipped defensively — a bad module payload never sinks the lift.
    """
    for f in kb.findings:
        payload = f.detail.get("map")
        if not isinstance(payload, dict):
            continue
        prov = Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        raw_nodes = payload.get("nodes")
        if isinstance(raw_nodes, list):
            for nd in raw_nodes:
                if not isinstance(nd, dict):
                    continue
                nid = str(nd.get("id") or "")
                if not nid:
                    continue
                kind = _coerce_kind(nd.get("kind"))
                if kind is None:  # invalid kind → SKIP (don't fabricate a false ``component``)
                    continue
                nd_detail = nd.get("detail")
                bmap.upsert(
                    nid,
                    kind,
                    label=str(nd.get("label", "")),
                    summary=str(nd.get("summary", "")),
                    layer=_coerce_layer(nd.get("layer")),
                    confidence=_coerce_confidence(nd.get("confidence")),
                    provenance=[prov],
                    source_refs=[str(r) for r in nd.get("source_refs", []) if r]
                    if isinstance(nd.get("source_refs"), list)
                    else None,
                    detail=nd_detail if isinstance(nd_detail, dict) else None,
                )
        raw_edges = payload.get("edges")
        if isinstance(raw_edges, list):
            for ed in raw_edges:
                if not isinstance(ed, dict):
                    continue
                src = str(ed.get("src") or "")
                dst = str(ed.get("dst") or "")
                if not src or not dst:
                    continue
                relation = _coerce_relation(ed.get("relation"))
                if (
                    relation is None
                ):  # invalid relation → SKIP (don't fabricate a false ``invokes``)
                    continue
                bmap.link(
                    src,
                    dst,
                    relation,
                    summary=str(ed.get("summary", "")),
                    confidence=_coerce_confidence(ed.get("confidence")),
                    provenance=[prov],
                    evidence=str(ed.get("evidence", "")),
                )


# ---------------------------------------------------------------------------
# Small upsert helpers (consistent id schemes so contributions merge, not duplicate)
# ---------------------------------------------------------------------------


def _member_index(graph: RunGraph) -> MemberIndex:
    """The graph's canonical member-id index (:class:`MemberIndex`), built ONCE over the member-backed
    (non-NETWORK) node ids and cached on the graph. Rebuilt only when the node count drifts, so the
    per-finding ``_member_for_target`` calls don't re-tokenise the whole node set each time (that would
    be O(findings x nodes) — the same trap the findings/reads/linker passes hit)."""
    if graph._member_index_cache is None or graph._member_index_len != len(graph.nodes):
        graph._member_index_cache = MemberIndex(
            (n.id for n in graph.nodes if n.role is not NodeRole.NETWORK),
            aliases=graph.member_aliases(),
        )
        graph._member_index_len = len(graph.nodes)
    return graph._member_index_cache


def _member_for_target(graph: RunGraph, target_path: str) -> str:
    """Resolve a finding's ``target_path`` (often an ABSOLUTE workspace path, a ``.unpacked/``-prefixed
    path, or a decompiled ``from::rel`` id) to the canonical workspace-relative member id, so behavior-map
    components key on ONE id space (no absolute-vs-relative duplicate). Delegates to the ONE structural
    resolver (:meth:`MemberIndex.resolve` — exact → path → basename, never fuzzy); an unresolved target
    keeps its bare basename as a stable id (the historical miss-contract). See docs/design H3/P1."""
    return _member_index(graph).resolve_or_basename(target_path)


#: Authored-note kinds surfaced as ANNOTATION nodes (the substantive human text). copyright/contact
#: are short provenance strings — they live in the report's artist-hand section, not the graph.
_ANNOTATION_NOTE_KINDS = {"description", "comment"}


def _lift_artist_notes(kb: IntakeReport, bmap: BehaviorMap) -> None:
    """Surface the ARTIST's authored notes as ANNOTATION nodes, each edged (``describes``) to the
    component it documents — the art-historian layer, IN the behaviour graph. A Director behaviour's
    ``getBehaviorDescription`` becomes a paper-note attached to that behaviour's script. Idempotent.
    """
    graph = kb.run_graph
    for i, f in enumerate(kb.findings):
        if f.kind != "artist-note":
            continue
        nk = str(f.detail.get("note_kind", ""))
        if nk not in _ANNOTATION_NOTE_KINDS:
            continue
        text = str(f.detail.get("text", "")).strip()
        src = str(f.detail.get("source_file") or f.target_path or "")
        if not text or not src:
            continue
        member = _member_for_target(graph, src)
        comp = _lift_component(graph, bmap, member)
        translation = str(f.detail.get("translation", "")).strip()
        anno_id = f"annotation:{member}#{i}"
        bmap.upsert(
            anno_id,
            BehaviorNodeKind.ANNOTATION,
            label=(translation or text)[:48],  # the readable gist; full text + original in summary
            summary=text if not translation else f"{text}  —  (LLM: {translation})",
            layer=Layer.GUEST,
            confidence=Confidence.HIGH,
            provenance=[Provenance(source="artist-hand", from_finding=nk, observed="static")],
            source_refs=[member],
            detail={"text": text, "translation": translation, "note_kind": nk},
        )
        bmap.link(
            anno_id,
            comp,
            BehaviorRelation.DESCRIBES,
            summary="the artist's own note",
            provenance=[Provenance(source="artist-hand", observed="static")],
            evidence=str(f.evidence or ""),
        )


def _lift_component(graph: RunGraph, bmap: BehaviorMap, member: str) -> str:
    """Get-or-create the ``component`` node for a member (the entry maps to the root).

    ALWAYS normalises ``member`` to the canonical workspace-relative run-graph id first — deep readers
    report absolute / prefixed paths, and keying components on the raw string spawned duplicate
    component nodes for the SAME file (absolute vs relative vs unpacked-prefixed). Centralised here so
    every caller (capabilities, network, reads/renders) shares one id space."""
    member = _member_for_target(graph, member)
    cid = _component_id(member)
    node = graph.get(member)
    bmap.upsert(
        cid,
        BehaviorNodeKind.COMPONENT,
        label=node.label if node is not None else Path(member).name,
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return cid


def _upsert_endpoint(bmap: BehaviorMap, url: str, *, status: str, f: Finding | None = None) -> str:
    """Get-or-create a ``network-endpoint`` node for ``url``."""
    ep_id = f"endpoint:{url}"
    prov = (
        Provenance(source=f.source_tool, from_finding=f.kind, observed=_observed(f))
        if f is not None
        else Provenance(source="run-graph", from_finding="network", observed="static")
    )
    bmap.upsert(
        ep_id,
        BehaviorNodeKind.NETWORK_ENDPOINT,
        label=url,
        summary=f"reaches {url} ({status})",
        layer=Layer.NETWORK,
        confidence=Confidence.MEDIUM,
        provenance=[prov],
        source_refs=[url],
        detail={"status": status},
    )
    return ep_id


def _upsert_asset(bmap: BehaviorMap, member: str, label: str) -> str:
    a_id = _file_id(member)
    bmap.upsert(
        a_id,
        BehaviorNodeKind.MEDIA_ASSET,
        label=label or Path(member).name,
        summary=f"media asset {label or Path(member).name}",
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return a_id


def _upsert_state(bmap: BehaviorMap, member: str, label: str) -> str:
    s_id = _file_id(member)
    bmap.upsert(
        s_id,
        BehaviorNodeKind.STATE_STORE,
        label=label or Path(member).name,
        summary=f"config/data store {label or Path(member).name}",
        layer=Layer.GUEST,
        provenance=[Provenance(source="run-graph", observed="static")],
        source_refs=[member],
    )
    return s_id


def _annotate_risk(node: BehaviorNode | None, note: str) -> None:
    """Record an identity-defining fidelity risk on ``node.detail['fidelity_risks']`` (typed-safe)."""
    if node is None:
        return
    existing = node.detail.get("fidelity_risks")
    items: list[str] = [str(x) for x in existing] if isinstance(existing, list) else []
    if note not in items:
        items.append(note)
    node.detail["fidelity_risks"] = items


# ---------------------------------------------------------------------------
# Coercion for the richer detail['map'] seam (defensive — a bad module payload never crashes)
# ---------------------------------------------------------------------------


def _coerce_kind(value: object) -> BehaviorNodeKind | None:
    """A valid node kind, or ``None`` for a malformed one (the caller SKIPS it — never defaults to a
    real ``component``, which would fabricate a false semantic node from a bad module payload)."""
    try:
        return BehaviorNodeKind(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_relation(value: object) -> BehaviorRelation | None:
    """A valid relation, or ``None`` for a malformed one (the caller SKIPS it — never defaults to a
    real ``invokes`` edge, which would fabricate a false semantic relation from a bad payload)."""
    try:
        return BehaviorRelation(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_layer(value: object) -> Layer | None:
    if value is None:
        return None
    try:
        return Layer(str(value).strip().lower())
    except ValueError:
        return None


def _coerce_confidence(value: object) -> Confidence:
    try:
        return Confidence(str(value).strip().lower())
    except ValueError:
        return Confidence.MEDIUM


# ---------------------------------------------------------------------------
# Mermaid renderer (reuses the kb.run_diagram_mermaid pattern)
# ---------------------------------------------------------------------------


#: Per-kind Mermaid node shape (kept ASCII-safe for any markdown renderer), mirroring kb._MERMAID_SHAPE.
_MERMAID_SHAPE: dict[BehaviorNodeKind, tuple[str, str]] = {
    BehaviorNodeKind.COMPONENT: ("([", "])"),  # stadium — a runnable component
    BehaviorNodeKind.BEHAVIOR: ("[[", "]]"),  # subroutine — something it DOES
    BehaviorNodeKind.MEDIA_ASSET: ("(", ")"),  # rounded — a media asset
    BehaviorNodeKind.INPUT_DEVICE: (">", "]"),  # asymmetric — an input
    BehaviorNodeKind.OUTPUT: ("[/", "/]"),  # parallelogram — an output surface
    BehaviorNodeKind.NETWORK_ENDPOINT: ("{{", "}}"),  # hexagon — an external endpoint
    BehaviorNodeKind.EXTERNAL_SERVICE: ("{{", "}}"),
    BehaviorNodeKind.RUNTIME_DEPENDENCY: ("[(", ")]"),  # cylinder — a runtime/lib dependency
    BehaviorNodeKind.STATE_STORE: ("[(", ")]"),
    BehaviorNodeKind.ANNOTATION: ("[/", "\\]"),  # trapezoid — the artist's own note
}


def _mermaid_id(node_id: str) -> str:
    """A Mermaid-safe identifier (alphanumerics + underscore) for a node id."""
    safe = "".join(c if c.isalnum() else "_" for c in node_id)
    return f"n_{safe}" if safe and not safe[0].isalpha() else (safe or "n_x")


def behavior_diagram_mermaid(bmap: BehaviorMap) -> str:
    """Render the BehaviorMap as a Mermaid ``flowchart`` (reuses the ``run_diagram_mermaid`` pattern).

    Nodes shaped by kind, edges labelled by relation. Uses the ``mermaidjs`` fence in the doc.
    """
    lines = ["flowchart LR"]
    for n in bmap.nodes:
        open_b, close_b = _MERMAID_SHAPE.get(n.kind, ("[", "]"))
        label = readable_text(n.label or n.id).replace('"', "'")
        runtime_flag = "!" if any(p.observed == "runtime" for p in n.provenance) else ""
        conflict_flag = "?" if n.conflicts else ""
        lines.append(
            f'    {_mermaid_id(n.id)}{open_b}"{label}{runtime_flag}{conflict_flag}"{close_b}'
        )
    for e in bmap.edges:
        lines.append(f"    {_mermaid_id(e.src)} -- {e.relation.value} --> {_mermaid_id(e.dst)}")
    return "\n".join(lines)


__all__ = ["behavior_diagram_mermaid", "build_behavior_map"]
