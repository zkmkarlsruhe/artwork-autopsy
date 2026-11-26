"""Synthesis: project the built RunGraph back into the manifest fields (STRUCTURAL_LOOP.md step 5).

Populates ``layers`` (guest deps/runtime/entry, host arch/.NET + base-VM class, network endpoints),
the ``verdict``/``work_kind``, and seeds/dedups ``fidelity_risks`` — the runtime/base-VM
recommendation logic. Framework-free (``domain/`` charter).
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from pathlib import Path
from typing import Any, Literal, cast

from autopsy.domain.commodity_endpoints import classify as classify_commodity_endpoint
from autopsy.domain.evidence_when import Evidence, display_facts, finder_layout_authored
from autopsy.domain.graph._common import _under_any
from autopsy.domain.model import (
    Authority,
    Dependency,
    FidelityRisk,
    Finding,
    HostRequirement,
    IntakeReport,
    Layer,
    NetworkEndpoint,
)
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole, RunGraph
from autopsy.domain.scoping import WORK_PROVIDED_KINDS, is_library_artifact_name
from autopsy.domain.url_hygiene import cluster_by_template, endpoint_host, is_endpoint_address


def _needs_unresolved(graph: RunGraph, dst: str) -> bool:
    """Whether the needed lib node ``dst`` was classified UNRESOLVED at build time (see
    :func:`autopsy.domain.graph.edges._dependency_resolution`). A missing node is treated as
    unresolved (defensive)."""
    node = graph.get(dst)
    return node is None or node.detail.get("resolution") == "unresolved"


def project(kb: IntakeReport) -> None:
    """Project ``kb.run_graph`` into the currently-empty manifest fields (DESIGN §6.1). MUTATES kb.

    Populates:
      * ``layers.guest.dependency_graph`` <- ``imports`` + ``reads`` edges;
      * ``layers.guest.runtime``          <- ``runtime`` nodes;
      * ``layers.guest.entry_point``      <- the entry node;
      * ``layers.network.endpoints``      <- ``network`` nodes;
      * ``layers.host.*``                 <- PE/toolchain facts (arch, .NET);
      * ``suggestions`` inputs (runtime nodes feed ``build_suggestions``);
      * ``verdict`` / ``work_kind``       <- a concise deterministic synthesis;
      * dedups ``fidelity_risks``.

    Idempotent: rebuilds the projected fields from the graph each call (so re-projecting after a
    round does not duplicate edges/endpoints).
    """
    graph = kb.run_graph

    # -- guest: entry point + dependency graph (imports + reads) --
    if kb.entry_point is not None:
        kb.layers.guest.entry_point = kb.entry_point.path

    deps: list[Dependency] = []
    by_src: dict[str, list[str]] = {}
    reads_by_src: dict[str, list[str]] = {}
    for e in graph.edges:
        if e.relation is EdgeRelation.IMPORTS:
            by_src.setdefault(e.src, []).append(e.dst)
        elif e.relation is EdgeRelation.READS:
            reads_by_src.setdefault(e.src, []).append(e.dst)
    for src, needs in sorted(by_src.items()):
        # A dependency is CLOSED only when every needed lib actually resolves (bundled / a known
        # runtime / an OS-provided system DLL). An UNKNOWN lib that is none of those is unaccounted
        # for -> the dep stays OPEN, so the done-gate's graph_closed check is no longer vacuous.
        unresolved = any(_needs_unresolved(graph, dst) for dst in needs)
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(needs),
                status="open" if unresolved else "closed",
                evidence="PE/ELF imports (binary_parse)",
            )
        )
    for src, reads in sorted(reads_by_src.items()):
        deps.append(
            Dependency(
                from_=src,
                needs=sorted(reads),
                status="closed",
                evidence="reads referenced member (cross-reference)",
            )
        )
    kb.layers.guest.dependency_graph = deps

    # -- guest: runtime list from runtime nodes + runtime-dispatch findings --
    # RUNTIME-role graph nodes come from PE-import signals (qtmlclient.dll -> QuickTime, jvm.dll ->
    # Java, …). But the format/extension/magic-byte runtimes named by ``runtime-dispatch`` (Director
    # from a .dir/RIFX, Java from a .jar/MANIFEST, QuickTime from a .mov/moov) never link to a PE
    # import, so they must be folded in here too — otherwise a Director projector or a Java+
    # QuickTime bundle reports an EMPTY runtime list (FIX 1).
    # REQUIRES-GATE (commodity subtraction). Two structural exclusions, both generic:
    #  (a) a runtime evidenced from a member INSIDE a wrapper/opaque subtree is provided BY the
    #      wrapper (Wine's Mono/.NET, GStreamer, Firefox inside a Wineskin .app) — it is already
    #      represented by the wrapper's single opaque runtime node, not the artwork's own engine.
    #      The wrapper's OWN opaque node (detail['opaque']) is kept.
    #  (b) a runtime whose name is itself a bundled LIBRARY artifact filename (``antlr-2.7.7.jar``)
    #      is a dependency shipped WITH the work — present, not an engine to provision.
    #  (c) a node under OUR ``analysis/`` output (decompiled source, a cast dump) is an analysis
    #      PRODUCT, whatever role the cartographer mapped it with — never a requirement.
    _opaque_roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    runtimes = {
        canon_runtime(str(n.detail.get("runtime") or n.label))
        for n in graph.nodes
        if n.role is NodeRole.RUNTIME
        and not _is_analysis_output(n.id)
        and (bool(n.detail.get("opaque")) or not _under_any(n.id, _opaque_roots))
        # the work's own installer / system additions are delivered by the work, not provisioned
        and n.detail.get("kind") not in WORK_PROVIDED_KINDS
    }
    runtimes |= _runtimes_from_findings(kb, _opaque_roots)
    runtimes = {r for r in runtimes if not is_library_artifact_name(r)}
    kb.layers.guest.runtime = sorted(runtimes)

    # -- host: arch / .NET from PE toolchain findings (guest-binary facts inform the host pick) --
    _project_host(kb)

    # -- host: refine the base-VM class from the runtime/host nodes (e.g. Windows + OpenGL -> XP) --
    _project_base_vm(kb)

    # -- network: endpoints from network nodes + endpoint-shaped findings --
    # project() rebuilds this layer from scratch on EVERY call (once deterministically, then again
    # after each analyst session). Two per-endpoint annotations therefore have to be re-applied here
    # or they are silently lost on the re-projection that follows the analyst loop:
    #   * the advisory identity ``hint`` (LLM-derived, can't be recomputed in pure domain) — carried
    #     forward from the prior layer by url;
    #   * the deterministic ``commodity`` demotion note — re-stamped below.
    # This was the endpoint-demotion miss: ``_commodity_endpoint_phase`` stamped the pre-analyst
    # layer, then the analyst loop's ``project(kb)`` wiped it, so OS-update/PKI/telemetry endpoints
    # (download.macromedia.com, swscan.apple.com, …) reached the report un-demoted.
    prior_hint = {e.url: e.hint for e in kb.layers.network.endpoints if getattr(e, "hint", "")}
    # Judged endpoint findings (the investigator's dead-links, runtime-known phone-homes) carry
    # URLs the graph's content-mining never sees — constructed-at-runtime or catalog-known
    # endpoints have no verbatim string inside any member (live run). One finding per url: a JUDGED
    # one (origin set) beats an unjudged mining hit, else the first seen.
    judged: dict[str, Finding] = {}
    for f in kb.findings:
        if f.layer is not Layer.NETWORK or f.kind != "dead-link":
            continue
        url = str(f.detail.get("url") or "").strip()
        if is_endpoint_address(url) and (
            url not in judged or (f.detail.get("origin") and not judged[url].detail.get("origin"))
        ):
            judged[url] = f
    # A graph network node carries the judged contract too — taking only its status dropped the
    # analyst's origin/transport for every endpoint the content-mining had also found.
    endpoints = [
        _judged_endpoint(n.id, judged.get(n.id), n.detail.get("status"))
        for n in graph.network_nodes()
    ]
    seen_urls = {e.url for e in endpoints}
    endpoints += [_judged_endpoint(u, f, None) for u, f in judged.items() if u not in seen_urls]
    # Cluster mode (the scope gate recorded ``network-clusters``: the analyst was told to judge each
    # host+path-pattern cluster ONCE): carry an unambiguous per-cluster verdict onto its unjudged
    # members, so the other 700 grid pages are not left with no origin/transport contract.
    # The undecided network-scope gate asks the same (one representative per cluster).
    if any(f.detail.get("signal") in ("network-clusters", "network-scope") for f in kb.findings):
        unjudged = {"", "unknown", "observed-unjudged"}
        for _tpl, members in cluster_by_template(endpoints, lambda ep: ep.url):
            contracts = {
                (ep.origin, ep.transport, ep.target_date, ep.wildcard_dns, ep.clean_content)
                for ep in members
                if ep.origin not in unjudged
            }
            if len(members) < 2 or len(contracts) != 1:  # none judged, or judged inconsistently
                continue
            (origin, transport, target_date, wildcard_dns, clean_content) = contracts.pop()
            for ep in members:
                if ep.origin in unjudged:
                    ep.origin, ep.transport, ep.target_date = origin, transport, target_date
                    ep.wildcard_dns, ep.clean_content = wildcard_dns, clean_content
    # Re-apply the per-endpoint annotations that survive re-projection: deterministic commodity
    # demotion (corpus-independent) + the carried-forward advisory hint. DEMOTE never delete — the
    # endpoint stays in the layer; the report/scope-gate read ``commodity`` to discount it.
    for ep in endpoints:
        if not getattr(ep, "commodity", ""):
            note = classify_commodity_endpoint(ep.url)
            if note:
                ep.commodity = note
        if not getattr(ep, "hint", "") and ep.url in prior_hint:
            ep.hint = prior_hint[ep.url]
    kb.layers.network.endpoints = endpoints
    kb.layers.network.network_use = classify_network_use(kb)

    # -- verdict / work_kind: concise deterministic synthesis --
    _project_verdict(kb)

    # -- fidelity risks: re-derived from the findings every projection (nothing else writes them):
    # catalog notes only where their ``when:`` evidence holds, reader risks grouped, NBA gaps on
    # the entry's run path; everything untriggered goes to ``generic_risks`` (the annex) --
    kb.fidelity_risks = []
    kb.generic_risks = []
    _seed_fidelity_risks(kb, Evidence(kb))
    _seed_nba_fidelity_risks(kb)
    kb.fidelity_risks = _dedup_fidelity(kb)


def _judged_endpoint(url: str, f: Finding | None, node_status: object) -> NetworkEndpoint:
    """One network-layer endpoint: the url + the judged contract of its dead-link finding, if any."""
    d = f.detail if f is not None else {}
    origin = str(d.get("origin") or "")
    if d.get("constructed"):
        origin = (origin + " constructed-at-runtime").strip()
    return NetworkEndpoint(
        url=url,
        status=str(node_status or d.get("status") or "likely-dead"),
        handling=str(d.get("handling") or "proxy/serve-from-archive"),
        origin=origin,
        # Carry the transport contract through instead of dropping it (the raw-socket-transport miss):
        # rvmc reads transport/target_date/wildcard_dns/clean_content off the manifest.
        transport=str(d.get("transport") or ""),
        target_date=str(d.get("target_date") or ""),
        wildcard_dns=bool(d.get("wildcard_dns")),
        clean_content=bool(d.get("clean_content")),
    )


def _is_analysis_output(node_id: str) -> bool:
    """A graph id under the decompile-output root (``analysis/…`` or the cartographer's
    ``analysis:…`` label form) — produced BY the autopsy, not shipped with the work."""
    return re.split(r"[/:]", node_id, maxsplit=1)[0] == "analysis"


#: Substring (lowercased) in a ``runtime-dispatch`` label -> the canonical runtime name surfaced in
#: ``layers.guest.runtime``. First match wins; an unmatched label is passed through verbatim.
_RUNTIME_CANON: tuple[tuple[str, str], ...] = (
    ("director", "Director/Shockwave"),
    ("shockwave", "Director/Shockwave"),
    ("authorware", "Authorware"),
    ("flash", "Flash"),
    ("quicktime", "QuickTime"),
    ("java", "Java"),
    ("vrml", "VRML/Cosmo"),
    ("cosmo", "VRML/Cosmo"),
    ("x3d", "X3D"),
    # the browser plug-in (EOL 2016) only when a label says so; a standalone/WebGL build is "Unity"
    ("unity web player", "Unity Web Player"),
    ("unity", "Unity"),
    # "Classic Mac OS" must precede "hypercard": the classic_mac module's label is
    # "Classic Mac OS (forks / HyperCard / carriers)", so a bare "hypercard" substring match would
    # mislabel EVERY classic-Mac work (a PPC APPL application, not a stack) as "HyperCard". A genuine
    # HyperCard stack (.hc → "HyperCard stack", no "mac os" substring) still canonicalizes below.
    ("hyperstudio", "HyperStudio"),
    # Mac OS X native (Mach-O) is NOT classic Mac — matched before the bare "mac os" needle.
    ("mac os x", "Mac OS X native"),
    ("macosx", "Mac OS X native"),
    ("classic mac", "Classic Mac OS"),
    ("mac os", "Classic Mac OS"),
    ("hypercard", "HyperCard"),
    ("palm os", "Palm OS"),
    (".net", ".NET Framework"),
)


def canon_runtime(label: str) -> str:
    """Map a runtime label OR module_id to its canonical short runtime name — the ONE canonicaliser
    shared by the projection and the behavior-map lift, so a runtime never splits into several
    ``depends-on`` nodes ("director" / "Macromedia/Adobe Director & Shockwave" / "classic_mac" /
    "Classic Mac OS (forks / HyperCard / carriers)" all collapse). Underscores are treated as spaces
    so a module_id (``classic_mac``) matches the same needle as its display name. Unmatched → verbatim.
    """
    low = label.lower().replace("_", " ")
    for needle, canon in _RUNTIME_CANON:
        if needle in low:
            return canon
    return label


#: Backwards-compatible private alias (older call sites).
_canon_runtime = canon_runtime


#: A catalog FAMILY label listing its member languages: ``Interpreted script (Perl / Python / …)``.
_FAMILY_LABEL = re.compile(r"^(?P<name>[^()]+?)\s*\((?P<opts>[^()]*/[^()]*)\)$")
#: Code-semantics language ids written differently in a family label.
_LANG_WORD = {"bash": "shell", "sh": "shell", "zsh": "shell", "ksh": "shell"}


def specific_runtime_label(kb: IntakeReport, label: str) -> str:
    """``label`` narrowed to the languages the work's code is actually in, for readers.

    A catalog family (``Interpreted script (Perl / Python / Ruby / shell / Tcl / Lua)``) names
    every language its module covers; the code-semantics readers record which one each member is
    (``via: code-semantics-<lang>``). The family's options the code shows are kept (``Perl
    (interpreted script)``); a label that is no family, or whose options no reader saw, is returned
    unchanged. The projected runtime list keeps the catalog label — it is a key, not prose."""
    m = _FAMILY_LABEL.match(label)
    if m is None:
        return label
    options = {o.strip().lower(): o.strip() for o in m["opts"].split("/")}
    found: list[str] = []
    for f in kb.findings:
        via = str(f.detail.get("via") or "") if isinstance(f.detail, dict) else ""
        lang = via.removeprefix("code-semantics-") if via.startswith("code-semantics-") else ""
        name = options.get(_LANG_WORD.get(lang, lang))
        if name and name not in found:
            found.append(name)
    return f"{' / '.join(found)} ({m['name'].strip().lower()})" if found else label


def _runtimes_from_findings(kb: IntakeReport, opaque_roots: list[str] | None = None) -> set[str]:
    """Canonical runtime names from ``runtime-dispatch`` ``runtime`` findings (extension/magic/applet).

    These are the legacy-art runtimes that are named by FORMAT, not by a PE import — Director
    (.dir/RIFX), Java (.jar/MANIFEST/CAFEBABE), QuickTime (.mov/moov), Flash, Authorware, VRML —
    so they never appear as a RUNTIME graph node and would otherwise be lost (FIX 1).

    ``opaque_roots`` (requires-gate): a runtime finding whose source member sits inside a wrapper/
    opaque subtree is the wrapper's internal engine (provided by the wrapper), not the artwork's —
    skip it so a Wineskin prefix's Mono/GStreamer/Firefox don't inflate the "requiring …" list.
    """
    roots = opaque_roots or []
    out: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        if f.target_path and _under_any(f.target_path, roots):
            continue
        label = str(f.detail.get("runtime") or "")
        if label:
            out.add(_canon_runtime(label))
    return out


def _project_host(kb: IntakeReport) -> None:
    host = kb.layers.host
    is_pe = False
    is_dotnet = False
    machine: object = None
    for f in kb.findings:
        if f.kind == "toolchain" and f.detail.get("format") == "pe":
            is_pe = True
            is_dotnet = is_dotnet or bool(f.detail.get("is_dotnet"))
            machine = f.detail.get("machine") or machine
    if is_pe:
        if host.base_os is None:
            host.base_os = "windows"
        if host.arch is None:
            # PE machine 0x14c = i386, 0x8664 = x64.
            if machine in (0x14C, 332):
                host.arch = "x86"
            elif machine in (0x8664, 34404):
                host.arch = "x64"
    if is_dotnet and ".NET Framework" not in kb.layers.guest.runtime:
        kb.layers.guest.runtime = sorted({*kb.layers.guest.runtime, ".NET Framework"})
    if host.arch is None:
        host.arch = _arch_from_findings(kb)
    host.requirements = _host_requirements(kb)
    req = {r.property: r for r in host.requirements}
    if "resolution" in req or "colour depth" in req:
        host.resolution = req["resolution"].value if "resolution" in req else None
        host.display = req["colour depth"].value if "colour depth" in req else None
    elif host.resolution is None:
        host.resolution, host.display = _display_from_findings(kb)
    for p in _peripherals_from_findings(kb) + [str(link["text"]) for link in midi_links(kb)]:
        if p not in host.peripherals:
            host.peripherals.append(p)


def midi_links(kb: IntakeReport) -> list[dict[str, object]]:
    """MIDI links between the work's machines: a listener (a player's control file names its channel
    and notes) matched to the code that sends on that channel. Inferred from both sides' own files;
    replaces what would otherwise be guessed as a network connection."""
    listens = [f for f in kb.findings if f.kind == "midi-listen"]
    emits = [f for f in kb.findings if f.kind == "midi-emit"]
    out: list[dict[str, object]] = []
    for lf in listens:
        ch = lf.detail.get("channel")
        raw_notes = lf.detail.get("notes")
        notes = list(raw_notes) if isinstance(raw_notes, list) else []
        raw_map = lf.detail.get("key_map")
        key_map = [k for k in raw_map if isinstance(k, dict)] if isinstance(raw_map, list) else []
        senders = []
        played: dict[str, list[int]] = {}
        for ef in emits:
            outputs = ef.detail.get("outputs")
            for o in outputs if isinstance(outputs, list) else []:
                if not isinstance(o, dict) or any(
                    "notein" in str(x) for x in o.get("note_from") or []
                ):
                    continue  # a notein -> noteout pass-through forwards another machine's notes
                # the work's settings outrank the patch's constants (an unconfigured default)
                if ch not in (o.get("configured_channels") or o.get("channels") or []):
                    continue
                sent = [int(n) for n in o.get("notes") or [] if int(n) > 0]
                if sent and len(notes) == 2 and not any(notes[0] <= n <= notes[1] for n in sent):
                    continue  # notes the listener does not accept: not this link
                senders.append(
                    f"{ef.detail.get('from')} {o.get('patcher', '')} '{o.get('object')}'"
                )
                for n in sent:
                    for k in key_map:
                        lo, hi = k.get("keys") or [0, -1]
                        if lo <= n <= hi:
                            played.setdefault(str(k.get("sample")), []).append(n)
        if not senders:
            continue
        player = str(lf.detail.get("player") or "")
        same = next(
            (
                o
                for o in out
                if (o["channel"], o["player"], o["senders"]) == (ch, player, senders[:6])
            ),
            None,
        )
        if (
            same is not None
        ):  # a copy of the same disk / control file: one link, both listeners named
            same["listener"] = f"{same['listener']}, {lf.detail.get('from')}"
            continue
        rng = f", notes {notes[0]}-{notes[1]}" if len(notes) == 2 else ""
        plays = ", ".join(
            f"{smp} (note {'/'.join(map(str, sorted(set(ns))))})" for smp, ns in played.items()
        )
        if plays:
            rng += f"; plays {plays}"
        out.append(
            {
                "channel": ch,
                "listener": str(lf.detail.get("from")),
                "player": player,
                "senders": senders[:6],
                "samples": sorted(played),
                "plays": plays,
                "_tail": rng,
            }
        )
    for o in out:
        sent_by = list(o["senders"]) if isinstance(o["senders"], list) else []
        o["text"] = (
            f"MIDI link on channel {o['channel']}: {sent_by[0]}"
            + (f" (+{len(sent_by) - 1})" if len(sent_by) > 1 else "")
            + f" -> {o['player'] or 'player'} {o['listener']}{o.pop('_tail')}"
        )
    return out


def work_hardware(kb: IntakeReport) -> dict[tuple[str, str], list[Finding]]:
    """The work's ``hardware`` findings grouped by (bus label, device label).

    The OS's own drivers (a whole-disk bundle's ``System Folder``: Apple CD-ROM, printer drivers)
    and members inside a wrapper subtree are the platform, not the work, and stay out.
    """
    roots = [r.root for r in kb.opaque_subtrees if r.opaque]
    extensions = _extension_files(kb)
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in kb.findings:
        if f.kind != "hardware":
            continue
        path = f.target_path or ""
        if "/System Folder/" in f"/{path}" or (path and _under_any(path, roots)):
            continue
        if not _drives_peripheral(f) or _data_fork(path) in extensions:
            continue
        labels = f.detail.get("device_labels") or []
        device = str(labels[0]) if isinstance(labels, list) and labels else ""
        bus = str(f.detail.get("bus_label") or f.detail.get("bus") or "?")
        groups.setdefault((bus, device), []).append(f)
    return groups


#: Mac file types of an authoring tool's extension library: a HyperStudio NBA file is the
#: catalogue a stack copies an action from, and the stack that uses one carries its own copy (scanned
#: in its own right). Shipped beside the stacks it says nothing about the work's hardware.
# ponytail: NBAs only (the case measured); add a type when another tool's library shows up.
_EXTENSION_TYPES = frozenset({"NBAs"})


def _data_fork(path: str) -> str:
    """The data-fork path of an AppleDouble ``._name`` sidecar (``path`` itself otherwise)."""
    head, _, name = path.rpartition("/")
    return f"{head}/{name[2:]}" if name.startswith("._") else path


def _extension_files(kb: IntakeReport) -> set[str]:
    return {
        _data_fork(f.target_path)
        for f in kb.findings
        if f.target_path
        and isinstance(f.detail, dict)
        and f.detail.get("type_code") in _EXTENSION_TYPES
    }


def _drives_peripheral(f: Finding) -> bool:
    """Whether a 68k ``hardware`` finding shows the code driving a device, not merely linking the
    OS call: two or more trap words (a call site), a serial driver opened by name, a device string,
    or a known device. One ``_SCSIDispatch`` in a Director projector is the engine's own disk/CD
    code (2026-10-13: "SCSI custom hardware" on all six projectors of a CD-ROM). Findings from
    other readers (a Max patch's ``serial`` object, an Amiga ``*.device``) carry no trap count and
    stand as they are."""
    d = f.detail if isinstance(f.detail, dict) else {}
    if "traps" not in d:
        return True
    return bool(
        int(str(d.get("traps") or 0)) >= 2
        or d.get("driver_names")
        or d.get("device_strings")
        or d.get("devices")
    )


def hardware_users(found: list[Finding]) -> list[str]:
    """The distinct members (by name) behind one bus/device group, sorted."""
    return sorted({str(f.detail.get("target")) for f in found if f.detail.get("target")})


def _peripherals_from_findings(kb: IntakeReport) -> list[str]:
    """``host.peripherals`` from the readers' ``hardware`` findings, one line per bus/device.

    Before this, peripherals came only from what a human typed at intake: a work whose code calls
    the SCSI Manager seven times (a 1994 installation's custom camera analyser) reported no hardware at
    all. Grouped by (bus, device) so twenty copies of one external name the device once.
    """
    out = []
    for (bus, device), found in work_hardware(kb).items():
        users = hardware_users(found)
        head = f"{bus} device: {device}" if device else bus
        out.append(f"{head} (used by {', '.join(users[:6])})" if users else head)
    return out


def _as_dict(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _as_list(v: object) -> list[Any]:
    return v if isinstance(v, list) else []


def _size(wh: tuple[int, int]) -> str:
    return f"{wh[0]}x{wh[1]}"


def _host_requirements(kb: IntakeReport) -> list[HostRequirement]:
    """The machine settings the work's own files declare, each with where it was read: screen size
    (Director stage / HyperStudio card / an authored Finder layout — the largest wins, the screen
    must hold it), colour depth, the application's memory partition (``SIZE``), the requirement
    sentences of its shipped documentation, and the volume name its references are written against.
    Re-derived every projection; nothing is guessed — an unread value is simply absent."""
    facts = display_facts(kb)
    out: list[HostRequirement] = []
    screens: list[tuple[tuple[int, int], str]] = []
    if stage := facts.get("stage"):
        other = "".join(f"; {w}x{h} in {n}" for (w, h), n in facts.get("stage_other", [])[:4])
        screens.append(
            (
                stage[0],
                f"Director movie config (stage rect): {stage[1]} of {stage[2]} movies{other}",
            )
        )
    if card := facts.get("card"):
        screens.append((card[0], f"HyperStudio card size: {card[1]} of {card[2]} stacks"))
    authored = finder_layout_authored(kb)
    vols = [
        f.detail
        for f in kb.findings
        if f.kind == "finder-layout" and f.detail.get("scope") == "volume"
    ]
    if authored:
        for d in vols:
            scr = _as_dict(d.get("screen"))
            fit = str(scr.get("smallest_standard_fit") or "")
            if re.fullmatch(r"\d+x\d+", fit):
                w, h = (int(n) for n in fit.split("x"))
                ext = _as_list(scr.get("extent"))  # [v, h]
                reach = f" (icons and windows reach {ext[1]}x{ext[0]} px)" if len(ext) == 2 else ""
                screens.append(
                    ((w, h), f"stored Finder layout of volume '{d.get('volume')}'{reach}")
                )
    entry_stage = _entry_stage(kb)
    if entry_stage is not None and stage:
        # A started work shows its entry movie's stage: that is the display it needs. The Finder
        # extent stays a layout hint (the desktop the icons are arranged on), not a requirement.
        hints = [s for s in screens[1:] if s[0] != entry_stage]
        screens = [
            (
                entry_stage,
                f"Director stage of the entry movie ({Path(kb.entry_point.path).name})"  # type: ignore[union-attr]
                f"; {screens[0][1]}",
            )
        ]
        hint = "".join(f"; layout hint, not a requirement: {_size(w)} from {s}" for w, s in hints)
        screens[0] = (screens[0][0], screens[0][1] + hint)
    if screens:
        (wh, src) = max(screens, key=lambda s: s[0][0] * s[0][1])
        others = sorted({f"{_size(o)} ({osrc.split(':')[0]})" for o, osrc in screens if o != wh})
        out.append(
            HostRequirement(
                property="resolution",
                value=_size(wh),
                source=src + (f"; also {', '.join(others)}" if others else ""),
            )
        )
    if depth := facts.get("depth"):
        out.append(
            HostRequirement(
                property="colour depth",
                value=f"{depth[0]}-bit ({2 ** depth[0]} colours)"
                if depth[0] <= 8
                else f"{depth[0]}-bit",
                source=f"Director movie config (bit depth): {depth[1]} of {depth[2]} movies",
            )
        )
    elif authored and any(
        "icl8" in _as_list(_as_dict(x).get("types"))
        for d in vols
        for x in _as_list(_as_dict(d.get("custom_icons")).get("by_design"))
    ):
        out.append(
            HostRequirement(
                property="colour depth",
                value="at least 8-bit (256 colours)",
                source="stored Finder layout: the custom icons carry 8-bit families (icl8)",
            )
        )
    out += _memory_requirements(kb)
    out += _documented_requirements(kb)
    out += _volume_name_requirement(kb, vols)
    return out


def _entry_stage(kb: IntakeReport) -> tuple[int, int] | None:
    """The stage size of the entry's own movie (a projector's carved ``.director-cast-N`` movies,
    the most common size among them, or the entry movie itself); ``None`` without an entry or when
    no stage was read for it."""
    if kb.entry_point is None:
        return None
    entry = kb.entry_point.path.split(".director-cast-", 1)[0].strip("/")
    sizes: Counter[tuple[int, int]] = Counter()
    for f in kb.findings:
        w, h = f.detail.get("stage_width"), f.detail.get("stage_height")
        own = str(f.target_path or "").split(".director-cast-", 1)[0].strip("/")
        if (
            isinstance(w, int)
            and isinstance(h, int)
            and w > 0
            and h > 0
            and own
            and (own == entry or own.endswith("/" + entry) or entry.endswith("/" + own))
        ):
            sizes[(w, h)] += 1
    return sizes.most_common(1)[0][0] if sizes else None


def _memory_requirements(kb: IntakeReport) -> list[HostRequirement]:
    """The memory partition each classic-Mac application asks for (``SIZE``), the entry's first."""
    ep = (kb.entry_point.path if kb.entry_point else "").split(".director-cast-", 1)[0]
    apps: dict[str, dict[str, object]] = {}
    for f in kb.findings:
        mem = f.detail.get("memory_kb")
        if f.kind == "runtime" and isinstance(mem, dict) and f.target_path:
            # a fork-only application keeps its ``._name`` carrier path: name the application
            path = Path(f.target_path)
            if path.name.startswith("._"):
                path = path.with_name(path.name[2:])
            apps.setdefault(path.as_posix(), mem)
    if not apps:
        return []

    def _line(path: str, mem: dict[str, object]) -> str:
        return f"{Path(path).name}: {mem.get('preferred')} KB preferred, {mem.get('minimum')} KB minimum ({mem.get('resource')})"

    order = sorted(
        apps,
        key=lambda p: (not (ep and (p == ep or p.endswith("/" + ep) or ep.endswith("/" + p))), p),
    )
    first = apps[order[0]]
    rest = [_line(p, apps[p]) for p in order[1:] if apps[p] != first][:5]
    return [
        HostRequirement(
            property="memory",
            value=f"{first.get('preferred')} KB partition ({first.get('minimum')} KB minimum)",
            source=f"SIZE resource: {_line(order[0], first)}"
            + (f"; differs: {'; '.join(rest)}" if rest else ""),
        )
    ]


#: "<package word> <version>" — QuickTime 1.6.1, SoundManager 3.0.
_PACKAGE_VERSION_RE = re.compile(r"([A-Za-z]+) ?(\d+(?:\.\d+)+)\b")
#: Shipped-documentation requirement kinds that become host requirements.
_DOC_KINDS = ("os", "ram", "software")


def _documented_requirements(kb: IntakeReport) -> list[HostRequirement]:
    """Requirement sentences of the shipped documentation (``authored_docs``): every non-negated
    RAM line, software lines that state a requirement, and OS lines that state one or name versions. One line per
    statement — the same OS versions in a second language are not repeated."""
    out: list[HostRequirement] = []
    seen: set[object] = set()
    for f in kb.findings:
        if f.kind != "authored-documentation":
            continue
        for r in _as_list(f.detail.get("requirements")):
            if not isinstance(r, dict) or r.get("negated"):
                continue
            kinds = [k for k in r.get("kinds") or [] if k in _DOC_KINDS]
            if not r.get("requirement") and not _PACKAGE_VERSION_RE.search(str(r.get("sentence"))):
                # a software name in prose ("a Java applet shows up as a monkey") is the work's
                # subject, not something it needs: software counts where a sentence states a
                # requirement or names a version ("Install Player 1.6.1 first")
                kinds = [k for k in kinds if k != "software"]
            os_versions = tuple(
                sorted(
                    f"{o.get('family')}:{v}"
                    for o in r.get("os") or []
                    if isinstance(o, dict)
                    for v in o.get("versions") or []
                )
            )
            if not kinds or (kinds == ["os"] and not (r.get("requirement") or os_versions)):
                continue
            sentence = " ".join(str(r.get("sentence") or "").split())
            if not sentence:
                continue
            key: object = sentence.lower()
            if kinds == ["os"] and os_versions:
                key = ("os", os_versions)
            elif kinds[0] == "software" and (
                pkgs := frozenset((w.lower(), v) for w, v in _PACKAGE_VERSION_RE.findall(sentence))
            ):
                # the same packages + versions restated in a later sentence: said once
                if any(isinstance(k, frozenset) and pkgs <= k for k in seen):
                    continue
                key = pkgs
            if key in seen:
                continue
            seen.add(key)
            out.append(
                HostRequirement(
                    property=kinds[0],
                    value=sentence[:240],
                    source=f"shipped documentation {f.detail.get('path') or f.target_path}",
                )
            )
    return out[:8]


def _volume_name_requirement(
    kb: IntakeReport, vols: list[dict[str, object]]
) -> list[HostRequirement]:
    """Keep the volume name when the work's references are absolute Mac paths written against it
    (``<volume>:folder:file``) — renaming the volume (or copying the files elsewhere) breaks them."""
    for d in vols:
        name = str(d.get("volume") or "")
        if not name:
            continue
        prefix = name.lower() + ":"
        hits = [
            f
            for f in kb.findings
            if f.kind == "file-reference"
            and any(
                str(p).lower().startswith(prefix)
                for key in ("mac_paths", "references")
                for p in _as_list(f.detail.get(key))
            )
        ]
        if hits:
            return [
                HostRequirement(
                    property="volume name",
                    value=name,
                    source=f"{len(hits)} member(s) reference absolute paths '{name}:…'",
                )
            ]
    return []


def _fork_owner(path: str) -> str:
    """The file a resource-fork carrier belongs to (``dir/._name`` -> ``dir/name``)."""
    head, _, name = path.rpartition("/")
    name = name[2:] if name.startswith("._") else name
    return f"{head}/{name}" if head else name


def _arch_from_findings(kb: IntakeReport) -> str | None:
    """The processor architecture the READERS already established, PE or not.

    The PE branch above only knows x86/x64, so a work for any other machine reported
    ``Arch: unknown`` in the host chapter while every one of its findings carried the answer:
    ``mac_resource`` decides 68k vs ppc from the CODE/cfrg resource types, ``amiga_hunk`` reports
    m68k. Several architectures in one bundle is a FACT about the work (a two-machine installation
    is Mac 68k plus Amiga m68k), so they are all named rather than a majority picked.
    """
    seen: dict[str, int] = {}
    # A PowerPC (or fat) application also carries CODE resources (a fat build's 68k half, or the
    # stub that says "needs a PowerPC"); their disassembly is not a second CPU the work needs.
    ppc_apps = {
        _fork_owner(f.target_path)
        for f in kb.findings
        if f.kind == "runtime" and f.detail.get("arch") == "ppc" and f.target_path
    }
    for f in kb.findings:
        arch = f.detail.get("arch")
        if f.kind == "code-map" and _fork_owner(f.target_path or "") in ppc_apps:
            continue
        if isinstance(arch, str) and arch and arch != "unknown":
            seen[arch] = seen.get(arch, 0) + 1
    if not seen:
        return None
    # m68k and 68k are the same processor under two reader vocabularies — say it once.
    if "m68k" in seen and "68k" in seen:
        seen["68k"] += seen.pop("m68k")
    return ", ".join(sorted(seen, key=lambda a: (-seen[a], a)))


def _display_from_findings(kb: IntakeReport) -> tuple[str | None, str | None]:
    """``(resolution, display)`` from the image findings — the geometry the work was made for.

    Identity-defining rather than decorative: the same frames at the wrong geometry or without
    interlace are a different work, and a revival has to reproduce the mode. Taken from the DOMINANT
    geometry across the bundle's images (an artwork's own frames outnumber stray icons), with the
    display note carried from whatever mode flags the reader reported (Amiga CAMG: hires/lace/HAM).
    """
    geometries: dict[tuple[int, int], int] = {}
    modes: dict[tuple[int, int], list[str]] = {}
    for f in kb.findings:
        w, h = f.detail.get("width"), f.detail.get("height")
        if not isinstance(w, int) or not isinstance(h, int) or w < 16 or h < 16:
            continue
        key = (w, h)
        geometries[key] = geometries.get(key, 0) + 1
        found = f.detail.get("display_modes")
        if isinstance(found, list) and found and key not in modes:
            modes[key] = [str(m) for m in found]
    if not geometries:
        return None, None
    top = max(geometries, key=lambda k: (geometries[k], k[0] * k[1]))
    resolution = f"{top[0]}x{top[1]}"
    if geometries[top] > 1:
        resolution += f" ({geometries[top]} images)"
    display = "+".join(modes[top]) if top in modes else None
    return resolution, display


def _imported_dlls(kb: IntakeReport) -> set[str]:
    """All DLL/library names (lowercased basenames) imported by the work's binaries."""
    dlls: set[str] = set()
    for f in kb.findings:
        if f.kind != "dependency":
            continue
        needs = f.detail.get("needs")
        if isinstance(needs, list):
            dlls.update(Path(str(n)).name.lower() for n in needs)
    return dlls


#: Runtime module id → PLATFORM family (the axis the MODULE owns; the ERA comes from metadata). A
#: browser/plugin runtime replays in a period (or modern) browser; a native/engine runtime replays
#: on a period Windows; classic-Mac/HyperCard on Mac; DOS in DOSBox. Kept separate from the era so
#: ``platform x year`` composes the base VM (DESIGN §9.1 — the conservator's period prior).
_MODULE_FAMILY: dict[str, str] = {
    "modern_web": "browser",
    "web_html": "browser",
    "firefox_extension": "browser",
    "flash": "browser",
    "pulse3d": "browser",
    "vrml_x3d": "browser",
    "quicktime": "browser",
    "java": "browser",  # applet/web-era default; a bare desktop JAR falls through to the era bands
    "safari_extension": "osx",
    "native_pe": "windows",
    "dotnet": "windows",
    "director": "windows",
    "authorware": "windows",
    "scummvm_engine": "windows",
    "unity": "windows",
    "dos": "dos",
    "classic_mac": "mac",
    "hypercard": "mac",
}

#: When a work spans families (e.g. a browser+Safari extension), the era is banded off the PRIMARY
#: (most-modern-capable) family; the composition conflict flag already records the multi-target nature.
_FAMILY_PRIORITY: tuple[str, ...] = ("browser", "windows", "osx", "mac", "dos")


def _platform_family(kb: IntakeReport) -> str | None:
    """The PLATFORM family across the dispatched runtime modules (era-agnostic), or None."""
    fams = {
        _MODULE_FAMILY[mid]
        for f in kb.findings
        if f.kind == "runtime"
        and isinstance((mid := str(f.detail.get("module_id") or "")), str)
        and mid in _MODULE_FAMILY
    }
    for fam in _FAMILY_PRIORITY:
        if fam in fams:
            return fam
    return None


def _context_year(kb: IntakeReport) -> int | None:
    """The conservator's period prior: the earliest 4-digit year in the HUMAN ``year`` finding.

    Accepts a bare year, a range ('2011-2012'), or free text ('c. 2010'); the EARLIEST year is the
    authoring era. Returns None when no year context was supplied.
    """
    for f in kb.findings:
        if f.kind != "year":
            continue
        raw = str(f.detail.get("year") or f.summary or "")
        years = [int(y) for y in re.findall(r"(?:19|20)\d{2}", raw)]
        if years:
            return min(years)
    return None


def _era_base_vm(family: str, year: int) -> str | None:
    """Combine PLATFORM family x ERA (year) → a base-VM class. The period prior, made concrete."""
    if family == "dos":
        return "dosbox"
    if family in ("mac", "osx"):
        return "mac-os-9" if year < 2001 else "osx-legacy"
    if family == "browser":
        # A period browser replays on its era's desktop OS; only a contemporary work wants modern.
        if year >= 2017:
            return "modern-browser"
        if year >= 2009:
            return "windows-7"
        if year >= 2001:
            return "windows-xp"
        return "windows-98"
    if family == "windows":
        if year < 1996:
            return "windows-3.1"
        if year < 2001:
            return "windows-98"
        if year <= 2008:
            return "windows-xp"
        return "windows-7"
    return None


def _project_base_vm(kb: IntakeReport) -> None:
    """Refine ``layers.host.base_os`` into a base-VM CLASS from the runtime/host nodes (DESIGN §6.3).

    A bare ``windows`` from the PE header is sharpened to a concrete base-VM class using the
    deterministic runtime evidence — e.g. Windows + OpenGL/DirectX-era graphics (a classic
    late-90s/2000s native GL artwork) -> ``windows-xp`` (the Win-XP-class base VM rvmc would pick).
    Only refines a generic/empty value; a HUMAN-supplied or already-specific ``base_os`` is kept.
    """
    host = kb.layers.host
    # A specific pick (already a class, e.g. 'windows-xp', or a human prior) is left untouched.
    if host.base_os and host.base_os not in ("windows", "windows-nt"):
        return
    osx = _macosx_base_vm(kb)
    _project_code_base_vm(kb, osx)
    _apply_documented_os(kb, osx)


def _project_code_base_vm(kb: IntakeReport, osx: tuple[str | None, str] | None) -> None:
    """The base-VM pick from the bundle's own code and the runtime catalog."""
    host = kb.layers.host
    # Mach-O code pins the EXECUTION ENVIRONMENT (Mac OS X, at a minimum version) more precisely than
    # a year band or a module default. It decides when it is the work's platform: the entry point is
    # the OS X bundle, or nothing else (no PE, no classic-Mac executable) competes for the platform.
    if osx is not None and _osx_owns_platform(kb):
        host.base_os, host.base_vm_rationale = osx
        return
    _project_period_base_vm(kb)
    if osx is not None:  # a hybrid disc: name the OS X variant next to the pick it did not win
        also = f"the bundle also ships Mac OS X code: {osx[1]}"
        host.base_vm_rationale = (
            f"{host.base_vm_rationale}; {also}" if host.base_vm_rationale else also
        )


#: Base-VM id → the OS family it runs (the families ``authored_docs`` parses from a requirement).
_BASE_FAMILY: dict[str, str] = {
    "mac-os-9": "classic-mac",
    "system-7.5.3": "classic-mac",
    "mac-os-x-tiger": "macosx",
    "macos-10.6": "macosx",
    "osx-legacy": "macosx",
    "windows-3.1": "windows",
    "windows-98": "windows",
    "windows-xp": "windows",
    "windows-7": "windows",
    "linux-debian": "linux",
    "dosbox": "dos",
}

#: A documented Windows version → the base that runs it (none for versions past the catalog).
_WINDOWS_BASE: dict[str, str] = {
    "3.1": "windows-3.1",
    "95": "windows-98",
    "98": "windows-98",
    "me": "windows-98",
    "nt": "windows-xp",
    "2000": "windows-xp",
    "xp": "windows-xp",
    "vista": "windows-7",
    "7": "windows-7",
}


def _documented_os(kb: IntakeReport) -> list[tuple[str, list[str], str, str]]:
    """``(family, versions, sentence, document)`` per VERSIONED OS requirement the shipped
    documentation states, in document order. A bare "OS X folder" names no requirement."""
    out: list[tuple[str, list[str], str, str]] = []
    for f in kb.findings:
        if f.kind != "authored-documentation":
            continue
        reqs = f.detail.get("requirements")
        for req in reqs if isinstance(reqs, list) else []:
            if not isinstance(req, dict) or req.get("negated") or not req.get("requirement"):
                continue  # "does not run on …", a changelog's "under Windows 98": hints only
            for os_ in req.get("os") or []:
                versions = [str(v) for v in os_.get("versions") or []]
                if versions:
                    doc = str(f.target_path or f.detail.get("path"))
                    out.append((str(os_.get("family")), versions, str(req.get("sentence")), doc))
    return out


def _documented_base(
    family: str,
    versions: list[str],
    osx: tuple[str | None, str] | None,
    classic: str = "mac-os-9",
) -> str | None:
    """The catalog base that satisfies a documented requirement, or ``None`` (never an invented id)."""
    if family == "classic-mac":
        return _classic_base_for(classic, versions)
    if family == "macosx":
        need = min((v for v in map(_os_version, versions) if v), default=None)
        if need is None:
            return None
        fits = [(newest, base) for _, base, newest in _OSX_BASES if need[:2] <= newest]
        if osx is not None:
            # Mach-O code is present: its slices decide the CPU. Only the base that runs them may
            # satisfy the documented version; none (ppc64-only, arm64) keeps the unsupported result.
            return osx[0] if osx[0] in {b for _, b in fits} else None
        return min(fits)[1] if fits else None  # no code to read the CPU from: version only
    if family == "windows":
        picks = [_WINDOWS_BASE[v] for v in versions if v in _WINDOWS_BASE]
        return max(picks, key=lambda p: _BASE_VM_RANK.get(p, 0)) if picks else None
    return {"linux": "linux-debian", "dos": "dosbox"}.get(family)


def _apply_documented_os(kb: IntakeReport, osx: tuple[str | None, str] | None) -> None:
    """Weigh the code-derived base VM against the OS the shipped documentation requires.

    Agreement is recorded. On a conflict nothing is picked silently: the documented requirement wins
    when a catalog base satisfies it — the publisher states the environment the work was released
    for, and code for another platform in the bundle (68k button code under an OS X player) is a
    fidelity risk to verify, not a veto; one runnable environment is enough — and the conflict is
    written into the rationale either way."""
    docs = _documented_os(kb)
    if not docs:
        return
    host = kb.layers.host

    def _note(text: str) -> None:
        if text not in (host.base_vm_rationale or ""):
            host.base_vm_rationale = (
                f"{host.base_vm_rationale}; {text}" if host.base_vm_rationale else text
            )

    current = _BASE_FAMILY.get(host.base_os or "")
    classic = _classic_base(kb)
    for family, versions, sentence, doc in docs:
        # Agreement = the code-derived base is one the documented requirement maps to, not merely
        # the same family ("Windows 7 or later" does not agree with a windows-xp pick).
        if family == current and host.base_os in (
            {_WINDOWS_BASE.get(v) for v in versions}
            if family == "windows"
            else {_documented_base(family, versions, osx, classic)}
        ):
            _note(f"shipped documentation {doc} agrees: \u201c{sentence[:200]}\u201d")
            return
    for family, versions, sentence, doc in docs:
        base = _documented_base(family, versions, osx, classic)
        if base is None:
            continue
        code = (
            f"{host.base_os} ({host.base_vm_rationale})" if host.base_os else "no code-derived pick"
        )
        host.base_os = base
        host.base_vm_rationale = (
            f"shipped documentation {doc} requires \u201c{sentence[:200]}\u201d → {base} "
            f"(documented requirement preferred, a catalog base satisfies it); CONFLICT with the "
            f"code-derived evidence: {code} — code for another platform is a fidelity risk to "
            "verify in rvmc, not a platform veto"
        )
        return
    family, versions, sentence, doc = docs[0]
    _note(
        f"shipped documentation {doc} requires {family} {'/'.join(versions)} "
        f"(\u201c{sentence[:160]}\u201d) — no catalog base satisfies it; code-derived pick kept"
    )


def _project_period_base_vm(kb: IntakeReport) -> None:
    """The PE / year / catalog base-VM refinement (everything but the Mach-O execution environment)."""
    host = kb.layers.host

    # PERIOD METADATA drives the ERA (DESIGN §9.1). The runtime module knows the PLATFORM (browser /
    # Windows / Mac / DOS); the conservator usually knows the YEAR from the artwork description — and
    # that period, NOT the module's era_os_hint default, decides which VM the work runs in. A 2011
    # Chrome extension is a period-2011 browser, not "modern". The human year beats the catalog era
    # default here; an explicit human base_os (the guard above) still outranks the year.
    year = _context_year(kb)
    if year is not None:
        family = _platform_family(kb)
        era_pick = _era_base_vm(family, year) if family else None
        if era_pick == _MAC_ERA_BASE:
            era_pick = _classic_base(kb)
        if era_pick is not None:
            host.base_os = era_pick
            host.base_vm_rationale = (
                f"conservator year {year} + {family} platform → {era_pick} "
                "(period metadata beats the module era default; DESIGN §9.1)"
            )
            return

    # When the PE header gave no base_os (e.g. a Java/QuickTime/Director bundle with no own PE), take
    # the most-specific base_vm the runtime-module dispatcher computed from its era_os_hint — so a
    # Director/QuickTime/Java work still gets a concrete base-VM class (catalog-driven, no LLM).
    if host.base_os is None:
        catalog_pick = _catalog_base_vm(kb)
        if catalog_pick is not None:
            host.base_os = catalog_pick
            host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)
        return

    dlls = _imported_dlls(kb)
    runtimes = {r.lower() for r in kb.layers.guest.runtime}
    gl = "opengl32.dll" in dlls or any("opengl" in r for r in runtimes)
    directx = any(d.startswith("d3d") or d == "ddraw.dll" for d in dlls) or any(
        "directx" in r or "directdraw" in r for r in runtimes
    )
    director_flash = any(
        k in r for r in runtimes for k in ("director", "shockwave", "flash", "quicktime")
    )
    if gl or directx or director_flash:
        # Native GL/DirectX or Director/Flash-era Windows work -> the Win-XP-class base VM.
        host.base_os = "windows-xp"
        host.base_vm_rationale = (
            "Windows + "
            + ", ".join(
                t
                for t, on in (
                    ("OpenGL", gl),
                    ("DirectX/DirectDraw", directx),
                    ("Director/Flash/QuickTime-era runtime", director_flash),
                )
                if on
            )
            + " -> Win-XP-class base VM (peak compatibility for the era)"
        )
        return

    # No graphics-era DLL/runtime sharpened the bare ``windows`` (e.g. LIEF couldn't read the
    # import table of a packed/corrupt PE, or it degraded) — fall back to the concrete base-VM class
    # the runtime-module dispatcher already computed from each module's ``era_os_hint`` (native_pe ->
    # windows-xp). This keeps base_vm populated end-to-end even when the DLL evidence is unavailable,
    # so a Windows work never silently reports a bare ``windows`` when the catalog knows the class.
    catalog_pick = _catalog_base_vm(kb)
    if catalog_pick is not None:
        host.base_os = catalog_pick
        host.base_vm_rationale = _catalog_base_vm_rationale(kb, catalog_pick)


#: Mach-O slice CPUs → the rvmc base OS that runs them and the newest Mac OS X that base is. x86 first:
#: an Intel slice runs under KVM, a PPC one only under TCG. ppc64 (G5-only) and arm64 (macOS 11+) have
#: no base in the catalog — they surface as a requirement, never as an invented base id.
_OSX_BASES: tuple[tuple[frozenset[str], str, tuple[int, ...]], ...] = (
    (frozenset({"i386", "x86_64"}), "macos-10.6", (10, 6)),
    (frozenset({"ppc"}), "mac-os-x-tiger", (10, 4)),
)


def _os_version(raw: object) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", str(raw or ""))
    return tuple(int(x) for x in parts[:3]) if parts else None


def _outer_rel(raw: str) -> str:
    """A member path relative to the OUTER bundle: an absolute path is cut through its FIRST
    ``.unpacked/`` (the workspace root), a relative one already is. Unlike :func:`strip_to_relative`
    (through the LAST), the nested image's own directory stays in the id, so identical bundle paths
    on two discs of one bundle are two members."""
    norm = raw.strip().replace("\\", "/")
    cut = norm.find(".unpacked/") if norm.startswith("/") else -1
    if cut != -1:
        norm = norm[cut + len(".unpacked/") :]
    norm = posixpath.normpath(norm).lstrip("/") if norm else ""
    return "" if norm == "." else norm


def _macosx_base_vm(kb: IntakeReport) -> tuple[str | None, str] | None:
    """``(base_os or None, rationale)`` for the work's Mach-O code, or ``None`` when none was parsed.

    Decided PER EXECUTABLE (the entry's first, then the rest; a bare dylib only when nothing else
    exists), and per SLICE within it — slices are alternative execution paths, so one runnable slice
    is enough. A slice's minimum OS is its LC_VERSION_MIN_MACOSX / LC_BUILD_VERSION raised by its OWN
    bundle's LSMinimumSystemVersion; an unrelated bundle's manifest never applies. ``(None, why)``
    when no catalog base runs any of it — the requirement, never an invented base id.
    """
    # Keyed by the executable's member path relative to the outer bundle: two bundles may both ship
    # an executable with the same basename, two nested disc images the same bundle path.
    plist_min = {
        _outer_rel(str(f.detail.get("executable_path") or "")): _os_version(f.detail.get("min_os"))
        for f in kb.findings
        if f.kind == "macos-bundle" and f.detail.get("executable_path")
    }
    exes = [
        f
        for f in kb.findings
        if f.kind == "toolchain"
        and f.detail.get("format") == "macho"
        and isinstance(f.detail.get("slices"), list)
        and f.detail["slices"]
    ]
    if not exes:
        return None
    entry = _outer_rel(kb.entry_point.path) if kb.entry_point is not None else ""

    def _is_entry(path: str) -> bool:
        return bool(entry) and (path == entry or path.endswith("/" + entry))

    exes.sort(
        key=lambda f: (
            not _is_entry(_outer_rel(str(f.detail.get("path") or ""))),
            f.detail.get("file_type") == "dylib",
        )
    )
    first_why = ""
    for f in exes:
        name = str(f.detail.get("from") or "")
        path = _outer_rel(str(f.detail.get("path") or ""))
        declared = plist_min.get(path)
        rows = f.detail["slices"]
        slices = [s for s in rows if isinstance(s, dict)] if isinstance(rows, list) else []
        cpus = "/".join(dict.fromkeys(str(s.get("cpu")) for s in slices))
        needs: list[str] = []
        for want, base, newest in _OSX_BASES:
            for sl in slices:
                if sl.get("cpu") not in want:
                    continue
                need = max(
                    [v for v in (_os_version(sl.get("min_os")), declared) if v], default=None
                )
                shown = ".".join(map(str, need)) if need else "undeclared"
                if need is None or need[:2] <= newest:
                    return base, (
                        f"Mach-O {name} ({cpus}), {sl.get('cpu')} slice minimum Mac OS X {shown} "
                        f"→ {base} (execution environment from the slices, not the carrier or a "
                        "classic-Mac default)"
                    )
                needs.append(f"{sl.get('cpu')} ≥ {shown}")
        first_why = first_why or (
            f"Mach-O {name} ({cpus}) needs {', '.join(needs) or 'an unsupported CPU'}: no catalog "
            "base runs it (needs a matching Mac OS X / macOS VM)"
        )
        if _is_entry(path):
            break  # the entry decides: a runnable bundled library elsewhere does not run the entry
    return None, first_why


#: Entry kinds that are DOCUMENTS an engine plays (a stack, a movie) — the same bytes run under the
#: Mac OS X, classic-Mac or Windows player, so the entry says nothing about the platform.
_PLATFORM_NEUTRAL_ENTRIES = frozenset({"hyperstudio-stack", "director-movie", "flash-movie"})


def _osx_owns_platform(kb: IntakeReport) -> bool:
    """Whether the Mac OS X code is the work's platform (vs one variant of a hybrid disc).

    A deterministic entry point decides: an OS X bundle entry owns it, any other platform-bound one
    (a PE, an ELF, a classic-Mac application) does not. Without one — or with a platform-neutral
    document entry — the Mach-O owns the platform when no PE and no classic-Mac executable competes."""
    ep = kb.entry_point
    if ep is not None and ep.kind.startswith("macosx"):
        return True
    if (
        ep is not None
        and ep.authority is Authority.DETERMINISTIC
        and ep.kind not in _PLATFORM_NEUTRAL_ENTRIES
    ):
        return False
    return kb.layers.host.base_os is None and _classic_mac_evidence(kb, carriers=False) is None


#: How a catalog module's era default starts its rationale (``_catalog_base_vm_rationale``).
_DEFAULT_BASE_VM = "runtime-module era_os_hint"


def is_default_base_vm(rationale: str | None) -> bool:
    """Whether the base system came from a runtime module's era default — a vmctl base-image choice
    for the runtimes, not an operating system the work's own files or documentation name."""
    return str(rationale or "").startswith(_DEFAULT_BASE_VM)


def _catalog_base_vm_rationale(kb: IntakeReport, pick: str) -> str:
    """The rationale line for a catalog-driven base-VM pick — names the platform evidence when the
    pick came from the classic-Mac override rather than a module's era default."""
    if _BASE_FAMILY.get(pick) == "classic-mac":
        mac_evidence = _classic_mac_evidence(kb)
        if mac_evidence is not None:
            return (
                f"classic-Mac platform evidence ({mac_evidence}) → {pick} "
                "(platform overrides the runtime module's era_os_hint default)"
            )
    return f"runtime-module era_os_hint → {pick} (supply-the-engine base VM)"


#: Base-VM specificity rank (latest/most-specific wins) — mirrors the dispatcher's composition rule.
_BASE_VM_RANK: dict[str, int] = {
    "dosbox": 1,
    "windows-3.1": 1,
    "mac-os-9": 2,
    "system-7.5.3": 2,
    "windows-98": 2,
    # Linux/emulator host (scripts, console ROMs) — a distinct platform, ranked modestly so a
    # co-firing Windows-native artwork wins in a mixed bundle; sole contributor still resolves here.
    "linux-debian": 2,
    "windows-xp": 3,
    "windows-7": 4,
    # MODERN tier — a modern web / Electron work (modern_web → modern-browser) or a legacy Safari
    # extension (safari_extension → osx-legacy, period OS X, NOT classic Mac) outranks the period
    # Windows defaults, so a co-firing web_html hub can't drag it back to windows-xp.
    "osx-legacy": 5,
    "modern-browser": 6,
}


#: A generic (OS-agnostic) catalog ``base_vm`` → the concrete replay base VM a deterministic run
#: should still suggest. The JVM / Flash / VRML are OS-agnostic by design (catalog ``any`` /
#: ``any-browser``), so when NOTHING more specific co-occurs the projection must NOT collapse to
#: None (the P0 regression: a pure-Java work reported ``base_vm = None``). The Win-XP-class VM is
#: the dominant period replay host for desktop JREs / browser-plugin runtimes of this art's era.
_GENERIC_BASE_VM_FALLBACK: dict[str, str] = {
    "any": "windows-xp",  # desktop JRE era — the JRE-era base for a Java-bundled work's launcher.jar
    "any-browser": "windows-xp",  # period browser + plug-in (Flash/applet/VRML) replay host
}


def _catalog_base_vm(kb: IntakeReport) -> str | None:
    """The most-specific ``base_vm`` across the dispatcher's ``runtime`` findings (DESIGN §6.3).

    Each runtime Finding carries ``detail.base_vm`` from its catalog ``era_os_hint``. A concrete
    class is preferred and the latest-required wins (Java+QuickTime → windows-xp; native_pe XP +
    dotnet Win7 → windows-7). When the ONLY picks are generic/OS-agnostic (``any``/``any-browser``,
    e.g. a pure-Java or pure-Flash work) we DO NOT return None — that was the P0 regression that left
    ``suggestions.base_vm`` empty for a pure-Java work. Instead a generic pick resolves to its concrete
    period replay base (the JRE-era / browser-era Win-XP-class VM) so every dispatched runtime lands
    a base VM.
    """
    concrete: list[str] = []
    generic: list[str] = []
    for f in kb.findings:
        if f.kind != "runtime":
            continue
        bv = f.detail.get("base_vm")
        if not (isinstance(bv, str) and bv) or f.detail.get("module_id") == "macosx_native":
            continue  # macosx_native's catalog base is a placeholder; _macosx_base_vm owns it
        if bv in _GENERIC_BASE_VM_FALLBACK:
            generic.append(_GENERIC_BASE_VM_FALLBACK[bv])
        else:
            concrete.append(bv)
    # PLATFORM overrides ERA (live run): a module's ``era_os_hint`` default is a
    # per-runtime era guess (director → windows-xp), but the CARRIER evidence knows the platform.
    # When the bundle carries classic-Mac evidence (resource forks / Mac wrappers / 68k-PPC
    # binaries / STAK stacks), the mac-era base wins over any Windows-default era hint — otherwise
    # a Mac-projector Director work is suggested a Windows XP VM it never ran on.
    mac_evidence = _classic_mac_evidence(kb)
    if mac_evidence is not None:
        mac_picks = [p for p in concrete if p.startswith("mac")]
        pick = max(mac_picks, key=lambda p: _BASE_VM_RANK.get(p, 0)) if mac_picks else _MAC_ERA_BASE
        return _classic_base(kb) if pick == _MAC_ERA_BASE else pick
    picks = concrete or generic
    if not picks:
        return None
    return max(picks, key=lambda p: _BASE_VM_RANK.get(p, 0))


#: The classic-Mac-era replay base VM (PowerPC, QEMU mac99 — catalog ``classic_mac``/
#: ``hypercard`` ``era_os_hint.base_vm``).
_MAC_ERA_BASE = "mac-os-9"
#: The 68k classic-Mac base (rvmc catalog ``os: system-7.5.3``, Quadra 800 under QEMU q800). Base
#: ids are the catalog's ``os`` values: rvmc matches the pick against them.
_MAC_68K_BASE = "system-7.5.3"


def _classic_app_archs(kb: IntakeReport) -> set[str]:
    """CPUs of the work's classic-Mac APPLICATIONS (``mac_resource``: CODE = 68k, cfrg = PowerPC; a
    fat application reads ``ppc``). 68k code inside a document (a stack's NBA) is run by whatever
    player opens it and is not counted."""
    return {
        str(f.detail.get("arch"))
        for f in kb.findings
        if f.kind == "runtime"
        and f.detail.get("kind") in ("application", "projector")
        and f.detail.get("format") != "macho"
        and f.detail.get("arch") in _MAC_ARCHES
    }


def _classic_base(kb: IntakeReport) -> str:
    """The classic-Mac base for this work's code: the 68k base when every classic application is
    68k-only, else the PowerPC base (which also runs 68k code through its emulator)."""
    return _MAC_68K_BASE if _classic_app_archs(kb) == {"68k"} else _MAC_ERA_BASE


def _classic_base_for(classic: str, versions: list[str]) -> str:
    """The classic base satisfying a documented classic Mac OS version: Mac OS 8.5 and later need a
    PowerPC; an earlier minimum keeps the base the work's own code picked."""
    need = min((v for v in map(_os_version, versions) if v), default=None)
    if classic == _MAC_68K_BASE and need is not None and need[:2] >= (8, 5):
        return _MAC_ERA_BASE
    return classic


#: Classic-Mac CARRIER labels as emitted by the deterministic parsers (``mac_resource`` /
#: the hypercard deep reader): a wrapper/fork format only a classic-Mac work ships in.
_MAC_CARRIER_LABELS = frozenset({"appledouble", "applesingle", "macbinary", "binhex", "rsrc"})

#: Classic-Mac CPU architectures (``mac_resource`` ``detail.arch``).
_MAC_ARCHES = frozenset({"68k", "ppc"})


#: Disk-image suffixes ``unpack`` records as carriers (mirrors its ``_DISK_IMAGE_EXTS``). An image is
#: how the files travelled — an ISO-9660 PC/Mac hybrid, an HFS+ OS X disc — never by itself proof
#: that the work runs on classic Mac OS.
_DISK_IMAGE_SUFFIXES = (".dmg", ".img", ".hfs", ".iso", ".toast", ".cdr")


def _is_disk_image(path: str) -> bool:
    return Path(path).suffix.lower() in _DISK_IMAGE_SUFFIXES


def _classic_mac_evidence(kb: IntakeReport, *, carriers: bool = True) -> str | None:
    """Deterministic evidence that the work is a classic-Mac PLATFORM work — or ``None``.

    Evidence-driven and runtime-agnostic (works for a Director Mac projector, a HyperCard stack, a
    bare fork carrier — never keyed to one module): structure-level ``fork_carriers``,
    ``fork-carrier`` findings, a finding whose ``detail.carrier``/``detail.arch`` names a mac
    wrapper or 68k/PPC binary, or any dispatched runtime whose own catalog ``base_vm`` is mac-era.
    Returns a short evidence string (for the base-VM rationale) when the signal exists.

    Modern-macOS ZIP artefacts (``__MACOSX/`` sidecars, empty-resource-fork ``._`` files — flagged
    ``detail.macosx_cruft`` by ``unpack``) are NOT classic-Mac evidence: a work zipped on any modern
    Mac carries them regardless of platform, so counting them forced a spurious mac-os-9 base VM.

    A Mach-O ``ppc`` is Mac OS X code, never classic evidence. ``carriers=False`` asks only for a
    classic EXECUTION environment (68k/PPC classic code, a mac-era runtime): HFS forks and AppleDouble
    sidecars say how the files travelled, not which OS runs them.
    """
    genuine_structure = [
        p
        for p in kb.structure.fork_carriers
        if "__MACOSX" not in Path(p).parts and not _is_disk_image(p)
    ]
    if carriers and genuine_structure:
        return f"{len(genuine_structure)} resource-fork carrier(s) in structure"
    for f in kb.findings:
        if f.kind == "fork-carrier":
            if (
                f.detail.get("macosx_cruft")
                or not carriers
                or _is_disk_image(str(f.detail.get("path") or f.target_path or ""))
            ):
                continue  # modern-zip sidecar / a bare image, not a classic-Mac resource fork
            return f"fork-carrier finding: {f.summary[:100]}"
        carrier = str(f.detail.get("carrier") or "").lower()
        if carriers and carrier in _MAC_CARRIER_LABELS:
            return f"classic-Mac carrier '{carrier}' ({f.source_tool})"
        arch = str(f.detail.get("arch") or "").lower()
        if arch in _MAC_ARCHES and f.detail.get("format") != "macho":
            return f"classic-Mac {arch} binary ({f.source_tool})"
        if (
            f.kind == "runtime"
            and str(f.detail.get("base_vm") or "").startswith("mac")
            and not _is_disk_image(f.target_path or "")  # an HFS volume signature is a carrier
        ):
            return f"mac-era runtime module '{f.detail.get('module_id')}'"
    return None


_NO_68K_PATH_RISK = "68k code not executed on "


def _seed_nba_fidelity_risks(kb: IntakeReport) -> None:
    """Per bundled player that handles NBAs (``nba-support``): the NBAs it does NOT name are a
    fidelity risk (their buttons do nothing there); the ones it names run as the player's own
    re-implementation, not the stack's 68k code — a behaviour to verify, not a platform veto.

    Without such a player, 68k code on a Mac OS X base is simply not run there (Mac OS 9 is the
    only base whose emulator executes it; the runbook names that caveat) — an inferred risk too."""
    host = kb.layers.host
    work_arch = {a.strip() for a in (host.arch or "").split(",")}
    # Re-derived each projection: a player or a base found later retracts the generic risk.
    kb.fidelity_risks = [
        r for r in kb.fidelity_risks if not r.property.startswith(_NO_68K_PATH_RISK)
    ]
    if (
        _BASE_FAMILY.get(host.base_os or "") == "macosx"
        and work_arch & {"68k", "m68k"}
        and not any(f.kind == "nba-support" for f in kb.findings)
    ):
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.GUEST,
                property=f"{_NO_68K_PATH_RISK}{host.base_os}",
                note="the work carries 68k code; a Mac OS X base has no 68k execution path for "
                "it, so whatever it does is missing there unless something re-implements it",
                evidence=f"work code architectures: {host.arch}",
                basis="inferred",
            )
        )
    reached = _stacks_reached_from_entry(kb)
    for f in kb.findings:
        if f.kind != "nba-support":
            continue
        player = f.detail.get("player")
        refs = f.detail.get("referenced")
        counts = dict(refs) if isinstance(refs, dict) else {}
        by = f.detail.get("referenced_by")
        off_path: list[str] = []
        if reached is not None and isinstance(by, dict):
            # Only the stacks the entry reaches are the work's run path: an NBA embedded only in a
            # stack nothing navigates to (a stock sample library on the disc) is no gap of the work.
            for name, stacks in by.items():
                on = [st for st in stacks if any(r == st or r.endswith("/" + st) for r in reached)]
                counts[name] = len(on)
                if not on:
                    off_path.append(f"{name} ({', '.join(stacks[:3])})")
        listed = {
            key: ", ".join(
                f"{n} ({counts.get(n, '?')} stack(s))" for n in got if counts.get(n) != 0
            )
            for key in ("not_replaced", "replaced_natively")
            if isinstance(got := f.detail.get(key), list)
        }
        if off_path:
            kb.generic_risks.append(
                FidelityRisk(
                    layer=Layer.GUEST,
                    property=f"NBAs only in stacks the entry never reaches ({player})",
                    note=f"{'; '.join(off_path)}: embedded only in stacks no navigation from the "
                    "entry reaches — not on the work's run path",
                    evidence=f.evidence,
                    basis="inferred",
                )
            )
        if missing := listed.get("not_replaced"):
            kb.fidelity_risks.append(
                FidelityRisk(
                    layer=Layer.GUEST,
                    property=f"NBAs without a native replacement in {player}",
                    note=f"{missing}: 68k code the player cannot run and does not re-implement — "
                    "buttons using them do nothing there",
                    evidence=f.evidence,
                    basis="inferred",  # a name in the player binary, not a verified replacement
                )
            )
        if replaced := listed.get("replaced_natively"):
            kb.fidelity_risks.append(
                FidelityRisk(
                    layer=Layer.GUEST,
                    property=f"NBAs re-implemented natively by {player}",
                    note=f"{replaced}: the stacks' 68k code is not executed; the player's own "
                    "re-implementation runs instead — verify timing and behaviour",
                    evidence=f.evidence,
                    basis="inferred",  # a name in the player binary, not a verified replacement
                )
            )


def _stacks_reached_from_entry(kb: IntakeReport) -> set[str] | None:
    """Members the entry reaches over ``navigates`` file-references (a stack or movie transferring
    control to another), entry included; ``None`` when there is no entry or it navigates nowhere
    known — then nothing is filtered by reachability."""
    ep = kb.entry_point
    if ep is None:
        return None
    adj: dict[str, list[str]] = {}
    for f in kb.findings:
        nav = f.detail.get("navigates")
        src = str(f.detail.get("from") or f.target_path or "")
        if f.kind == "file-reference" and isinstance(nav, list) and src:
            base = posixpath.dirname(src)
            adj.setdefault(posixpath.normpath(src), []).extend(
                posixpath.normpath(posixpath.join(base, str(r))) for r in nav
            )
    entry = ep.path.strip("/")
    todo = [k for k in adj if k == entry or k.endswith("/" + entry)]
    if not todo:
        return None
    seen: set[str] = set()
    while todo:
        cur = todo.pop()
        if cur not in seen:
            seen.add(cur)
            todo.extend(adj.get(cur, []))
    return seen


#: Dedup preference: the better-grounded risk wins a (layer, property) collision.
_BASIS_ORDER = {"observed": 0, "inferred": 1, "template": 2}
_CATALOG_TOOL = "runtime-dispatch (catalog)"


def _finding_risk_basis(f: Finding) -> Literal["observed", "inferred", "template"]:
    """A ``fidelity_risk`` finding's basis: the catalog stamps ``template``; an analyst's flag
    (``via=investigator``, unverified) is ``inferred``; a reader's measured risk is ``observed``.
    An explicit ``basis`` stamped by the source wins for every source (a reader's heuristic is
    ``inferred``, not observed)."""
    basis = f.detail.get("basis")
    if basis in _BASIS_ORDER:
        return cast(Literal["observed", "inferred", "template"], basis)
    if f.source_tool == _CATALOG_TOOL:
        return "template"  # a finding persisted before the basis stamp
    if f.detail.get("via") == "investigator":
        return "inferred"
    return "observed"


def _risk_text(f: Finding) -> tuple[str, str]:
    """``(member, text)``: a reader's per-member risk names the member first (``"<file>: …"``);
    split it off so the same risk in many members groups into one line."""
    text = str(f.detail.get("risk") or f.summary)
    member = str(f.detail.get("from") or "")
    if member and text.startswith(member + ": "):
        return member, text[len(member) + 2 :]
    return member, text


def _merge_numbers(texts: list[str]) -> str:
    """Texts that differ only in their numbers -> one text with each varying number as a range."""
    split = [re.split(r"(\d+)", t) for t in texts]
    out = list(split[0])
    for i in range(1, len(out), 2):
        nums = sorted({int(parts[i]) for parts in split})
        out[i] = str(nums[0]) if len(nums) == 1 else f"{nums[0]}-{nums[-1]}"
    return "".join(out)


def _list_variants(texts: list[str], shown: int = 4) -> str:
    """Different texts of one reader risk (each loop condition) -> the shared lead once, then the
    distinct remainders: ``"loop: repeat while a; b; c (+5 more)"``."""
    distinct = [t for t, _n in Counter(texts).most_common()]  # the most frequent first
    lead = posixpath.commonprefix(distinct)
    lead = lead[: lead.rfind(" ") + 1] if " " in lead else ""
    rest = [t[len(lead) :] for t in distinct]
    more = f" (+{len(rest) - shown} more)" if len(rest) > shown else ""
    return lead + "; ".join(rest[:shown]) + more


def _grouped_risk(layer: Layer, members: list[tuple[str, str, Finding]]) -> FidelityRisk:
    """One risk line for the same reader risk across many members: a count, a few examples."""
    # the best-grounded member speaks for the group (an observation outranks an analyst's echo)
    first = min((f for _m, _t, f in members), key=lambda f: _BASIS_ORDER[_finding_risk_basis(f)])
    if len(members) == 1 or (
        len({t for _m, t, _f in members}) == 1 and not any(m for m, _t, _f in members)
    ):
        # one statement (an analyst repeating a reader's words is not a second site)
        full = str(first.detail.get("risk") or first.summary)
        return FidelityRisk(
            layer=layer,
            property=str(first.detail.get("property") or full)[:80],
            note=full,
            evidence=first.evidence,
            basis=_finding_risk_basis(first),
        )
    texts = [t for _m, t, _f in members]
    skeletons = {re.sub(r"\d+", "#", t) for t in texts}
    text = _merge_numbers(texts) if len(skeletons) == 1 else _list_variants(texts)
    names = sorted({m for m, _t, _f in members if m})
    where = f"{len(names)} files, e.g. {', '.join(names[:3])}" if names else f"{len(members)} sites"
    return FidelityRisk(
        layer=layer,
        property=text[:80],
        note=f"{text} — {where}",
        evidence=first.evidence,
        basis=_finding_risk_basis(first),
    )


_WXH_RE = re.compile(r"\b(\d{3,4}) ?x ?(\d{3,4})\b")


def _read_screen_sizes(kb: IntakeReport, ev: Evidence) -> set[str]:
    """Every screen size the work's own files declare (stages, cards, an authored Finder layout)."""
    sizes = {f"{w}x{h}" for (w, h), _n in ev.display.get("stage_other", [])}
    for key in ("stage", "card"):
        if fact := ev.display.get(key):
            sizes.add(f"{fact[0][0]}x{fact[0][1]}")
    sizes |= {r.value for r in kb.layers.host.requirements if r.property == "resolution"}
    return sizes


def _contradicts_screen(text: str, screens: set[str]) -> bool:
    """An analyst's flag that names a screen size none of the work's own files declare, while they
    do declare one — the read value outranks the flag."""
    named = {f"{w}x{h}" for w, h in _WXH_RE.findall(text)}
    return bool(screens and named and not named & screens)


def _hardware_risks(kb: IntakeReport) -> set[str]:
    """One OBSERVED risk per bus/device the work's code reaches; returns the bus terms.

    The readers measured the call (a SCSI Manager trap, an opened ``serial.device``), so the
    dependency is observed, not a heuristic. An analyst's flag that only restates it is dropped
    (``_restates_hardware``): before, it was the only line and was labelled "not observed".
    """
    terms: set[str] = set()
    for (bus, device), found in work_hardware(kb).items():
        first = found[0]
        terms.add(str(first.detail.get("bus") or "").lower())
        what = f"{device} ({bus})" if device else bus
        users = ", ".join(hardware_users(found)[:6])
        kb.fidelity_risks.append(
            FidelityRisk(
                layer=Layer.HOST,
                property=f"hardware: {what}"[:80],
                note=f"{what}, used by {users}: {first.detail.get('fidelity', '')}".strip(),
                evidence="; ".join(dict.fromkeys(f.evidence for f in found))[:300],
                basis="observed",
            )
        )
    terms.discard("")
    return terms


def _restates_hardware(text: str, terms: set[str]) -> bool:
    """An analyst's "hardware-dependent" flag that names a bus the readers already observed."""
    low = text.lower()
    return "hardware" in low and any(re.search(rf"\b{re.escape(t)}\b", low) for t in terms)


def _seed_fidelity_risks(kb: IntakeReport, ev: Evidence) -> None:
    """Fold the ``fidelity_risk`` Findings into the manifest (DESIGN §6.1), evidence first.

    * A catalog note (module ``fidelity_notes``) is the work's risk only where its ``when:`` clause
      holds over this work's evidence — then it is ``inferred`` and cites the match; otherwise it
      goes to ``generic_risks`` (the runtime family's note, not observed here).
    * An analyst's flag that restates a catalog note (one of the note's ``topic`` terms) is dropped:
      the note itself is listed when its evidence holds, annexed when it does not.
    * A reader's per-member risk (the same tempo risk in 300 movies) becomes ONE line with a count.
    """
    catalog = [
        f for f in kb.findings if f.kind == "fidelity_risk" and f.source_tool == _CATALOG_TOOL
    ]
    topics = {str(t).lower() for f in catalog for t in _as_list(f.detail.get("topic"))}
    for f in catalog:
        risk = str(f.detail.get("risk") or f.summary)
        hit = ev.holds(f.detail.get("when"))
        target = kb.fidelity_risks if hit else kb.generic_risks
        target.append(
            FidelityRisk(
                layer=f.layer,
                property=str(f.detail.get("property") or risk)[:80],
                note=risk,
                evidence=f"{hit} ({f.evidence})" if hit else f.evidence,
                basis="inferred" if hit else "template",
            )
        )
    screens = _read_screen_sizes(kb, ev)
    hw_terms = _hardware_risks(kb)
    groups: dict[tuple[Layer, str], list[tuple[str, str, Finding]]] = {}
    for f in kb.findings:
        if f.kind != "fidelity_risk" or f.source_tool == _CATALOG_TOOL:
            continue
        member, text = _risk_text(f)
        if f.detail.get("via") == "investigator" and (
            any(re.search(rf"(?<![a-z0-9]){re.escape(t)}", text.lower()) for t in topics)
            or _contradicts_screen(text, screens)
            or _restates_hardware(text, hw_terms)
        ):
            continue
        key = str(f.detail.get("behavior") or re.sub(r"\d+", "#", text))
        groups.setdefault((f.layer, key), []).append((member, text, f))
    kb.fidelity_risks += [_grouped_risk(layer, members) for (layer, _k), members in groups.items()]


#: Entry-kind → work_kind: the broadened controlled conservation vocabulary (2026-07-23). Keyed on the
#: deterministic entry-point ``kind`` (see the entry_point resolvers). The native branch below splits
#: further on whether a runtime must be provisioned. Keep in sync with the resolvers' emitted kinds.
_WORK_KIND: dict[str, str] = {
    "browser-extension": "browser-extension",
    "flash-movie": "flash-interactive",
    "director-movie": "director-shockwave",
    "hypercard-stack": "hypercard-stack",
    "classic-mac-app": "classic-mac-application",
    "jar": "java-application",
    "web-applet-host": "java-applet",
    "web-page": "web/interactive",
    "node-package": "web/interactive",
    "html": "web/interactive",
}
#: Entry kinds that are a launchable NATIVE binary (or a launcher pointing at one): mapped to
#: ``native-executable`` when self-contained, ``runtime-dependent-application`` when a runtime bundles.
_NATIVE_ENTRY_KINDS: tuple[str, ...] = (
    "windows-gui",
    "windows-exe",
    "windows-autorun",
    "desktop-exec",
    "executable-guess",
)


def _work_kind_for(kind: str, runtimes: list[str]) -> str:
    """Broadened controlled work_kind from the entry-point ``kind`` (+ whether a runtime is bundled).
    Generic taxonomy, not set-fit to one work: an unmapped kind falls to ``interactive-multimedia``."""
    mapped = _WORK_KIND.get(kind)
    if mapped is not None:
        return mapped
    if kind in _NATIVE_ENTRY_KINDS or kind.startswith("elf") or "windows" in kind or "exe" in kind:
        return "runtime-dependent-application" if runtimes else "native-executable"
    return "interactive-multimedia"


#: Runtime modules that ARE a platform (the base VM is their runtime) -> that platform.
_PLATFORM_RUNTIME_MODULES = {
    "native_pe": "windows",
    "classic_mac": "mac",
    "macosx_native": "macosx",
}


def _entry_platform(kb: IntakeReport) -> str | None:
    """The platform of the entry's own code (``windows`` / ``mac`` / ``macosx``), read from the
    findings on the entry file; ``None`` when none says (a document entry, no parse)."""
    if kb.entry_point is None:
        return None
    entry = kb.entry_point.path.split(".director-cast-", 1)[0].strip("/")
    for f in kb.findings:
        own = _fork_owner(str(f.target_path or "")).strip("/")
        if not own or not (own == entry or own.endswith("/" + entry) or entry.endswith("/" + own)):
            continue
        fmt = f.detail.get("format")
        if f.kind == "toolchain" and fmt == "pe":
            return "windows"
        if f.kind == "toolchain" and fmt == "macho":
            return "macosx"
        if fmt != "macho" and f.detail.get("arch") in _MAC_ARCHES:
            return "mac"
    return None


def _other_platform_runtimes(kb: IntakeReport, platform: str | None) -> set[str]:
    """Runtime labels of the platform modules OTHER than ``platform`` (empty when unknown)."""
    if platform is None:
        return set()
    other = {m for m, pl in _PLATFORM_RUNTIME_MODULES.items() if pl != platform}
    return {canon_runtime(m) for m in other} | {
        canon_runtime(str(f.detail.get("runtime") or ""))
        for f in kb.findings
        if f.kind in ("runtime", "runtime-suggestion")
        and f.detail.get("module_id") in other
        and f.detail.get("runtime")
    }


def _project_verdict(kb: IntakeReport) -> None:
    ep = kb.entry_point
    runtimes = kb.layers.guest.runtime
    # The headline counts ONLY artwork endpoints: the same discount predicate the scope gate and
    # report split use (single source of truth). A raw count promoted catalog templates + engine
    # strings into "reaches 4 network endpoint(s)" for a work that never networks.
    from autopsy.domain.phases.gates import endpoint_discount_reason, runtime_provisioning_hosts

    rt_hosts = runtime_provisioning_hosts(kb)
    eps = kb.layers.network.endpoints
    n_disc = sum(1 for e in eps if endpoint_discount_reason(e, runtime_hosts=rt_hosts))
    # "reaches" = an address the work fetches or links to (network_use); one only named in text is not.
    use = kb.layers.network.network_use
    fetched = {*use.fetched, *use.opened}
    n_net = sum(
        1
        for e in eps
        if endpoint_host(e.url) in fetched
        and not endpoint_discount_reason(e, runtime_hosts=rt_hosts)
    )
    if ep is None:
        if not kb.verdict:
            kb.verdict = "Unresolved bundle — no deterministic entry point found"
        return
    kind = ep.kind
    # The verdict names what the ENTRY needs: a hybrid disc's other platform (the OS X ``.saver``
    # beside a Windows ``.scr``) is that version's runtime, not this one's.
    foreign = _other_platform_runtimes(kb, _entry_platform(kb))
    named = [specific_runtime_label(kb, r) for r in runtimes if r not in foreign]
    rt = f" requiring {', '.join(named)}" if named else ""
    disc = f" ({n_disc} discounted: runtime/template)" if n_disc else ""
    net = f"; reaches {n_net} network endpoint(s){disc}" if n_net else ""
    kb.verdict = f"{kind} launched by {Path(ep.path).name}{rt}{net}".strip()
    if not kb.work_kind:
        kb.work_kind = _work_kind_for(kind, runtimes)


def _dedup_fidelity(kb: IntakeReport) -> list:  # type: ignore[type-arg]
    seen: set[tuple[Layer, str]] = set()
    out = []
    # Evidence-backed risks first, so a catalog template never shadows the same observed property.
    for fr in sorted(kb.fidelity_risks, key=lambda r: _BASIS_ORDER[r.basis]):
        key = (fr.layer, fr.property)
        if key in seen:
            continue
        seen.add(key)
        out.append(fr)
    return out
