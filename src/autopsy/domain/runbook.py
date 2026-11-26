"""Compose the Runbook + Suggestions artifacts from an IntakeReport (DESIGN §6.2 / §6.3).

PURE transforms (no I/O; bytes written via ``Storage``). The runbook describes building the
ENVIRONMENT around the untouched artwork (env-first; DESIGN §1A) — never patching the art, except
the explicit last-resort ``patch_art`` flag. It is ordered host -> guest -> network (DESIGN §6.2),
exactly the order rvmc intervenes. Unresolved items become explicit FLAGS that require EXECUTION.
"""

from __future__ import annotations

from autopsy.domain.evidence_when import Evidence, finder_layout_authored
from autopsy.domain.graph import canon_runtime
from autopsy.domain.graph.projection import hardware_users, midi_links, work_hardware
from autopsy.domain.model import (
    BaseVMSuggestion,
    FidelityRisk,
    HostLayer,
    HostRequirement,
    IntakeReport,
    Layer,
    Runbook,
    RunbookFlag,
    RunbookStep,
    Suggestions,
    ToolSuggestion,
    VerifyCheck,
)
from autopsy.domain.model.layers import risk_basis_label
from autopsy.domain.network_profile import classify_network_use
from autopsy.domain.phases.gates import (
    endpoint_discount_reason,
    runtime_provisioning_hosts,
)
from autopsy.domain.phases.synthesis import as_dict
from autopsy.domain.scoping import SYSTEM_ADDITIONS, WORK_PROVIDED_KINDS
from autopsy.domain.url_hygiene import endpoint_host

_LAYER_ORDER = (Layer.HOST, Layer.GUEST, Layer.NETWORK)


_ENV_LAYER = {"host": Layer.HOST, "guest": Layer.GUEST, "network": Layer.NETWORK}


#: Catalog modules that ARE a platform: their steps belong to that platform's version of the work,
#: and their runtime is the base VM itself — never an "Install runtime" step.
_PLATFORM_MODULES = {"native_pe": "windows", "classic_mac": "mac", "macosx_native": "macosx"}


def _catalog_env_steps(kb: IntakeReport) -> list[RunbookStep]:
    """The composed env_recipe from the dispatcher's ``runtime-suggestion`` findings (merged).

    Each module's ``env_recipe`` rides on its ``runtime-suggestion`` Finding (``detail.env_recipe``).
    A step is kept only for a platform version the work has (``platform:``, or the platform module
    it comes from) and only where its ``when:`` evidence holds; it is rendered tagged with the module
    name and its platform. The caller's final ``steps.sort`` re-orders host → guest → network.
    Deduped on step text so a shared base-OS step appears once across composed modules.
    """
    out: list[RunbookStep] = []
    seen: set[str] = set()
    platforms = work_platforms(kb)
    bundled = _bundled_runtime_modules(kb)
    ev = Evidence(kb)
    ep = kb.entry_point
    not_launched = ep is not None and _entry_not_launched(ep.kind)
    for f in kb.findings:
        if f.kind != "runtime-suggestion":
            continue
        module_id = str(f.detail.get("module_id") or "")
        in_projector = module_id in bundled
        module = str(f.detail.get("runtime") or "")
        recipe = f.detail.get("env_recipe")
        if not isinstance(recipe, list):
            continue
        for step in recipe:
            if not isinstance(step, dict):
                continue
            text = str(step.get("step", "")).strip()
            if not text or text in seen:
                continue
            tagged = step.get("platform")
            tags = set(map(str, tagged)) if isinstance(tagged, list) else set()
            if not tags and module_id in _PLATFORM_MODULES:
                tags = {_PLATFORM_MODULES[module_id]}
            if platforms and tags and not platforms & tags:
                continue  # a step for a platform this work shows no version for (Windows on a Mac disc)
            if (step.get("launch") and not_launched) or (
                step.get("unless_bundled") and in_projector
            ):
                continue  # the entry step says how it starts; a projector carries its own player
            if "when" in step and not ev.holds(step["when"]):
                continue  # the step's format/import is not in this work (no SVQ codec, no DirectX)
            if "unless" in step and ev.holds(step["unless"]):
                continue  # the work shows the case this step does not apply to (a Max 2/3 patch)
            seen.add(text)
            mine = tags & platforms if platforms else tags
            out.append(
                RunbookStep(
                    layer=_ENV_LAYER.get(str(step.get("layer", "guest")), Layer.GUEST),
                    text=text,
                    note=f"runtime: {module}" if module else None,
                    platform=next(iter(mine)) if len(mine) == 1 and len(platforms) > 1 else None,
                )
            )
    return out


_FINDER_NOTE = "derived from the stored Finder layout (finder-layout)"


def _finder_presentation(kb: IntakeReport) -> tuple[list[RunbookStep], list[VerifyCheck]]:
    """Finder prerequisites when the stored Finder layout looks like content
    (:func:`finder_layout_authored`). Each line is derived from the catalog facts the
    ``finder_layout`` tool stored, and says so; the screen and depth it needs are host
    requirements (``host.requirements``)."""
    if not finder_layout_authored(kb):
        return [], []
    vols = [
        f.detail
        for f in kb.findings
        if f.kind == "finder-layout" and f.detail.get("scope") == "volume"
    ]
    # the screen size and colour depth the layout needs are host requirements (projection)
    steps: list[RunbookStep] = []
    steps += [
        RunbookStep(layer=Layer.GUEST, text=text, note=_FINDER_NOTE)
        for text in (
            "Finder: icon view with LARGE (32x32) icons — the stored positions are laid out on the "
            "32 px icon cell; small icons swap in the 16x16 variants and change the figure",
            "Finder preferences: 'Always snap to grid' OFF; never Clean Up / Arrange — both "
            "re-place the stored icon positions",
            "Mount the disc image READ-ONLY (as a CD-ROM): on a writable volume the Finder rewrites "
            "icon positions, window state and the Desktop DB",
        )
    ]
    desk = sorted(
        {
            str(m["desktop_folder"])
            for m in (as_dict(d.get("open_on_mount")) for d in vols)
            if m.get("desktop_folder")
        }
    )
    if desk:
        steps.append(
            RunbookStep(
                layer=Layer.GUEST,
                text=f"Mount the volume itself, not a copy of its files: the items of {', '.join(map(repr, desk))} "
                "are drawn on the desktop at mount",
                note=_FINDER_NOTE,
            )
        )
    verify = [
        VerifyCheck(
            layer=Layer.GUEST,
            text="[derived from the stored Finder layout] after mount the Finder shows the icons at "
            "their stored positions (compare with the Finder-layer schematics): labels, open "
            "windows, draw order",
            fidelity=True,
        )
    ]
    return steps, verify


#: Entry kinds that are a DOCUMENT an engine opens (a stack, a movie): never launched directly.
_DOCUMENT_ENTRY_KINDS = frozenset(
    {"hyperstudio-stack", "hypercard-stack", "director-movie", "flash-movie"}
)


def _entry_not_launched(kind: str) -> bool:
    """Whether the entry is host-loaded or a document — a catalog "launch the .exe" step is then
    false. A judged (free-text) kind naming a stack counts too."""
    k = kind.lower()
    return k in _HOST_LOADED_KINDS or k in _DOCUMENT_ENTRY_KINDS or "stack" in k


def _same_member(a: str, b: str) -> bool:
    """Two member paths name the same file (one may be absolute or carry an outer prefix)."""
    a, b = a.strip().strip("/"), b.strip().strip("/")
    return bool(a and b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _bundled_runtime_modules(kb: IntakeReport) -> set[str]:
    """Catalog modules whose runtime the SELECTED ENTRY runs through a projector the work ships —
    the entry IS that projector, or a movie carved from it (``<projector>.director-cast-N``). A
    projector elsewhere on the disc says nothing about how a sibling ``.dcr`` entry runs. Without a
    decided entry, the player is shipped only when EVERY candidate starter is a projector.
    """
    ep = kb.entry_point
    if ep is None:
        return _all_candidates_are_projectors(kb)
    # ponytail: the projector->movie link is read from the carve name only; a movie the projector
    # LAUNCHES by path (go to movie) still keeps the player-install steps.
    entry = ep.path.split(".director-cast-", 1)[0]
    return {
        str(f.detail.get("module_id"))
        for f in kb.findings
        if f.kind == "runtime"
        and f.detail.get("kind") == "projector"
        and _same_member(entry, str(f.target_path or ""))
    }


def _all_candidates_are_projectors(kb: IntakeReport) -> set[str]:
    """The projector modules when every application of the ``entry-candidates`` finding is a
    projector the work ships (a disc of self-contained projectors), else nothing."""
    cands = next(
        (f.detail.get("applications") for f in kb.findings if f.kind == "entry-candidates"), None
    )
    apps = cands if isinstance(cands, list) else []
    paths = [str(a.get("path") or "") for a in apps if isinstance(a, dict)]
    projectors = [
        f for f in kb.findings if f.kind == "runtime" and f.detail.get("kind") == "projector"
    ]
    out: set[str] = set()
    for path in paths:
        mods = {
            str(f.detail.get("module_id"))
            for f in projectors
            if _same_member(path, str(f.target_path or ""))
        }
        if not mods:
            return set()  # one starter is no projector: it may need the installed player
        out |= mods
    return out


def work_platforms(kb: IntakeReport) -> set[str]:
    """The platform VERSIONS this work has — ``windows`` / ``mac`` (classic) / ``macosx``.

    Catalog env steps of a platform are kept only for these. Read from the decided base VM and the
    executables the readers parsed (PE, Mach-O, a classic 68k/PPC application), so a hybrid disc
    keeps both versions and a Mac-only disc loses the Windows ones. Empty = no evidence: nothing is
    dropped.
    """
    out: set[str] = set()
    base = (kb.layers.host.base_os or "").lower()
    if base.startswith("windows"):
        out.add("windows")
    elif base in ("mac-os-9", "system-7.5.3"):
        out.add("mac")
    elif base.startswith(("mac-os-x", "macos", "osx")):
        out.add("macosx")
    for f in kb.findings:
        fmt = f.detail.get("format")
        if f.kind == "toolchain" and fmt == "pe":
            out.add("windows")
        elif f.kind == "toolchain" and fmt == "macho":
            out.add("macosx")
        elif (
            fmt != "macho"
            and str(f.detail.get("arch") or "").lower() in ("68k", "ppc")
            and f.detail.get("kind") in ("application", "projector", None)
        ):
            # a classic APPLICATION is a classic version of the work; 68k code inside a document
            # (a stack's NBA) is run by whatever player opens it, and a Mach-O ppc slice is Mac OS X
            out.add("mac")
    return out


#: The CPU each base-VM class runs. The work's code architecture (``host.arch``) is a different
#: fact: "mac-os-9 (68k)" printed the work's CPU as the base's and named a machine that does not
#: exist (Mac OS 9 needs a PowerPC).
_BASE_CPU: dict[str, str] = {
    "mac-os-9": "ppc",
    "system-7.5.3": "68k",
    "mac-os-x-tiger": "ppc",
    "macos-10.6": "x86",
}

#: (base VM, work CPU) → how the base runs that code + the base that runs it natively. Keyed on the
#: BASE, not its CPU: only Mac OS 9 executes 68k code itself (its built-in emulator). On a Mac OS X
#: base the 68k code is not the execution path (a bundled native player re-implements it, or it is
#: dead there) — projection records that as an inferred fidelity risk instead.
_FOREIGN_CODE: dict[tuple[str, str], str] = {
    ("mac-os-9", "68k"): (
        "68k code runs there only through Mac OS 9's built-in 68k emulator (unverified for this "
        "work); period-native base: system-7.5.3 (68k, Quadra 800 under QEMU q800)"
    ),
    ("system-7.5.3", "ppc"): (
        "PowerPC code does not run on a 68k Mac; it needs the mac-os-9 base (ppc, QEMU mac99)"
    ),
}


def _foreign_code_notes(host: HostLayer) -> list[str]:
    """How the base runs each of the work's CPUs it does not run natively (empty = all native)."""
    base = host.base_os or ""
    work = [a.strip() for a in (host.arch or "").split(",") if a.strip()]
    return [_FOREIGN_CODE[(base, a)] for a in work if (base, a) in _FOREIGN_CODE]


def base_vm_label(host: HostLayer) -> str:
    """The base VM as a truthful line: the base's own CPU, the work's CPU when it differs, and the
    requirement the catalog cannot meet. Unknown base classes keep the plain ``base (arch)`` form."""
    base = host.base_os or "unknown"
    cpu = _BASE_CPU.get(base)
    if cpu is None:
        return f"{base} ({host.arch or 'arch?'})"
    work = [a.strip() for a in (host.arch or "").split(",") if a.strip()]
    notes = _foreign_code_notes(host)
    if work and cpu not in work and notes:
        # None of the work's code is native to the base: lead with the requirement.
        return f"{base} ({cpu}) does not run {host.arch} code natively — {notes[0]}"
    label = f"{base} ({cpu})"
    if work and work != [cpu]:
        label += f"; work code: {host.arch}"
    return label + "".join(f" — {n}" for n in notes)


def _delivered_by_work(kb: IntakeReport, runtime: str) -> str:
    """How the work ships ``runtime`` itself (an item of its system additions named after it), or
    ``""``. Matched on the runtime's first word: ``QuickTime`` is the ``QuickTime™`` extension."""
    word = runtime.split()[0].lower() if runtime.split() else ""
    for r in kb.opaque_subtrees:
        if r.opaque and r.kind == SYSTEM_ADDITIONS:
            hit = [i for i in r.items if word and i.lower().startswith(word)]
            if hit:
                return (
                    f"shipped by the work in '{r.label.strip()}' ({', '.join(hit)}) — copy it into "
                    "the guest's System Folder, nothing to obtain elsewhere"
                )
    return ""


def _work_provided_steps(kb: IntakeReport) -> list[RunbookStep]:
    """Guest steps for what the work delivers itself (``WORK_PROVIDED_KINDS``): the system
    additions a classic-Mac disc ships for the System Folder, and the artist's own installer."""
    out: list[RunbookStep] = []
    for r in kb.opaque_subtrees:
        if not r.opaque or r.kind not in WORK_PROVIDED_KINDS:
            continue
        name = r.label.strip()
        if r.kind == SYSTEM_ADDITIONS:
            items = f" ({', '.join(r.items)})" if r.items else ""
            text = (
                f"System additions shipped by the work: copy the contents of '{name}'{items} "
                "into the guest's System Folder (drop them on the closed System Folder; the "
                "Finder files extensions and control panels) before first launch — from the "
                "disc, nothing to obtain elsewhere"
            )
        else:
            text = (
                f"The work's own installer '{name.removesuffix('.unpacked')}' installs the same "
                "program the work ships beside it — not a runtime; run it only to reproduce the "
                "installed state"
            )
        out.append(RunbookStep(layer=Layer.GUEST, text=text, note="work-provided"))
    return out


def _dead_endpoint_hosts(kb: IntakeReport) -> dict[str, list[str]]:
    """Non-live network endpoints grouped BY HOST → {host: [urls]}, insertion-ordered, deduped.

    The runbook's network layer acts per HOST (one serve-from-archive proxy per dead host covers all
    its URLs), so a work reaching dozens of dead URLs across a few hosts yields a handful of moves,
    not a per-URL wall. Order preserved so the first-seen URL is the shown example (deterministic)."""
    # Commodity infra + runtime provisioning (OS/player update, PKI, namespace, the runtime fetching
    # its own components) is NOT the artwork's traffic — an exhibition never proxies Windows Update or a
    # StuffIt download, so these get no serve-from-archive move. Same discount predicate the report +
    # scope gate + understand doc use (single source of truth).
    runtime_hosts = runtime_provisioning_hosts(kb)
    # Only hosts the work fetches or links to need a stand-in; an address merely written in a Read Me,
    # a PDF's metadata or a bundled player's About box needs no proxy (``network_use``).
    use = classify_network_use(kb)
    fetched = {*use.fetched, *use.opened}  # a followed link to a dead host needs the stand-in too
    groups: dict[str, list[str]] = {}
    for endpoint in kb.layers.network.endpoints:
        if endpoint.status == "live":
            continue
        if endpoint_discount_reason(endpoint, runtime_hosts=runtime_hosts):
            continue
        host = endpoint_host(endpoint.url)
        if host not in fetched:
            continue
        urls = groups.setdefault(host, [])
        if endpoint.url not in urls:
            urls.append(endpoint.url)
    return groups


#: Archive-oracle likelihood (wayback CDX prognosis) → capture state; ranked so the best wins.
_LIKELIHOOD_STATE = {
    "high": "captured",
    "medium": "captured",
    "archivable": "captured",
    "low": "weak",
    "none": "none",
}
_STATE_RANK = {"none": 0, "weak": 1, "captured": 2}


def _archive_states(kb: IntakeReport) -> dict[str, str]:
    """``{url: 'captured' | 'weak' | 'none'}`` from MEASURED archive evidence only; an absent url is unchecked.

    Two sources: the archive-oracle ``falsification`` findings (a CDX prognosis per recorded
    endpoint) and an investigator endpoint that carries an actual capture (``archived`` + a snapshot
    URL). An endpoint nobody looked up stays unchecked — ``archived=False`` alone does not say
    whether the lookup ran, and a serve-from-archive step for it would prescribe a capture that may
    never have existed.
    """
    claimed: dict[str, str] = {}
    oracle: dict[str, str] = {}
    for f in kb.findings:
        d = f.detail
        if f.kind == "falsification" and d.get("oracle") == "archive-replay":
            url = str(d.get("endpoint") or "").strip()
            lk = str(d.get("archive_likelihood") or "").strip().lower()
            state = _LIKELIHOOD_STATE.get(lk)
            if url and state and _STATE_RANK[state] >= _STATE_RANK[oracle.get(url, "none")]:
                oracle[url] = state
        elif f.kind == "dead-link" and d.get("archived") and d.get("archive_snapshot"):
            claimed[str(d.get("url") or "").strip()] = "captured"
    # The oracle is the measurement; an analyst's claimed capture only stands where it is silent.
    return {**claimed, **oracle}


def _host_archive_step(host: str, urls: list[str], states: dict[str, str]) -> str:
    """One Layer-3 line per dead host, with the measured archive status deciding the action."""
    captured = sum(states.get(u) == "captured" for u in urls)
    weak = sum(states.get(u) == "weak" for u in urls)
    missing = sum(states.get(u) == "none" for u in urls)
    unchecked = len(urls) - captured - weak - missing
    head = f"{host}: {len(urls)} dead endpoint(s) (e.g. {urls[0]})"
    if captured == len(urls):
        return f"{head} -> archive capture measured for all: serve from archive"
    parts = [
        f"{n} {what}"
        for n, what in (
            (captured, "captured (serve from archive)"),
            (weak, "weakly captured (check the snapshot serves what the work expects)"),
            (
                missing,
                "never captured (no archive source: capture live, stub, or recover elsewhere)",
            ),
            (
                unchecked,
                "archive status NOT checked (query the Internet Archive before planning a replay)",
            ),
        )
        if n
    ]
    return f"{head} -> " + "; ".join(parts)


def _verify_text(prop: str, note: str) -> str:
    """The verify-check text for a fidelity risk, WITHOUT doubling.

    Catalog-seeded risks often derive ``property`` from the risk text itself (a truncated copy of
    the note — ``_seed_catalog_fidelity_risks``), so the naive ``f"{prop}: {note}"`` rendered
    "X: X" (live run). When the note already restates the property, render the
    note alone; only a genuinely distinct property gets the "property: note" form.
    """
    prop = prop.strip()
    note = note.strip()
    if not note:
        return prop
    if not prop or note.startswith(prop):
        return note
    return f"{prop}: {note}"


def risk_text(fr: FidelityRisk) -> str:
    """A fidelity risk as one line, labelled when it is a catalog template rather than evidence."""
    text = _verify_text(fr.property, fr.note)
    return f"{risk_basis_label(fr.basis)}{text}"


#: Host requirement -> how the runbook says it (the value follows).
_REQUIREMENT_TEXT = {
    "resolution": "Screen resolution: {v} — the work's own files are laid out for it",
    "colour depth": "Colour depth: {v}",
    "memory": "Memory partition for the application (Get Info): {v}",
    "volume name": "Keep the volume name '{v}': the references are absolute paths on it — never "
    "rename the volume or run from a copy",
    "os": "Documented OS requirement: {v}",
    "ram": "Documented RAM requirement: {v}",
    "software": "Documented software requirement: {v}",
}


def _requirement_step(r: HostRequirement) -> RunbookStep:
    text = _REQUIREMENT_TEXT.get(r.property, r.property + ": {v}").format(v=r.value)
    layer = Layer.GUEST if r.property in ("software", "volume name") else Layer.HOST
    return RunbookStep(layer=layer, text=text, note=r.source)


def build_runbook(kb: IntakeReport) -> Runbook:
    """Compose the env-construction runbook (DESIGN §6.2), ordered host -> guest -> network."""
    steps: list[RunbookStep] = []

    # Layer 1 — HOST.
    host = kb.layers.host
    if host.base_os:
        steps.append(RunbookStep(layer=Layer.HOST, text=f"Base VM: {base_vm_label(host)}"))
    if host.requirements:
        steps += [_requirement_step(r) for r in host.requirements]
    elif host.display:
        steps.append(
            RunbookStep(layer=Layer.HOST, text=f"Display: {host.display}", note="fidelity")
        )
    for link in midi_links(kb):
        steps.append(
            RunbookStep(
                layer=Layer.HOST,
                text=f"{link['text']}. Connect that machine's MIDI out to the player machine's MIDI in "
                "(in emulation: bridge the two emulators' serial ports, raw MIDI bytes).",
                note="fidelity",
            )
        )
    hardware = work_hardware(kb)
    for (bus, device), found in hardware.items():
        what = f"{bus} device {device}" if device else bus
        steps.append(
            RunbookStep(
                layer=Layer.HOST,
                text=f"Hardware: {what} (used by {', '.join(hardware_users(found)[:6])}). "
                f"{found[0].detail.get('emulation', '')}".strip(),
                note="fidelity",
            )
        )

    # Layer 2 — GUEST.
    shipped = {canon_runtime(m) for m in _bundled_runtime_modules(kb)}  # module id → layer label
    platform_runtimes = {canon_runtime(m) for m in _PLATFORM_MODULES} | {
        canon_runtime(str(f.detail.get("runtime") or ""))
        for f in kb.findings
        if f.kind == "runtime-suggestion" and f.detail.get("module_id") in _PLATFORM_MODULES
    }  # the base VM IS that runtime
    for rt in kb.layers.guest.runtime:
        if rt in platform_runtimes:
            continue
        if delivered := _delivered_by_work(kb, rt):
            steps.append(RunbookStep(layer=Layer.GUEST, text=f"Runtime {rt}: {delivered}"))
            continue
        if rt in shipped:
            steps.append(
                RunbookStep(
                    layer=Layer.GUEST,
                    text=f"Runtime {rt}: embedded in the work's own projector — nothing to install",
                )
            )
            continue
        steps.append(
            RunbookStep(
                layer=Layer.GUEST,
                text=f"Install runtime: {rt}",
                note="supply the engine, not the art",
            )
        )
    steps.extend(_work_provided_steps(kb))
    # Detailed env_recipe steps from the runtime-module dispatcher (the MERGED conservation runbook,
    # runtime-modules-design §3): each composed module's ordered base-OS → install → config steps.
    steps.extend(_catalog_env_steps(kb))
    finder_steps, finder_verify = _finder_presentation(kb)
    steps.extend(finder_steps)
    if kb.entry_point:
        ep = kb.entry_point
        text = f"Mount artwork READ-ONLY; launch ENTRY POINT: {ep.path}"
        if ep.kind in _HOST_LOADED_KINDS:
            # A screen saver / plug-in bundle is loaded by a host, never double-clicked: the step is
            # installing it where that host looks (the entry evidence names the host + modes).
            target = ep.path.split("/Contents/MacOS/", 1)[0]
            text = (
                f"Mount artwork READ-ONLY; INSTALL {target} into its host — host-loaded, never "
                f"launched directly ({ep.evidence})"
            )
        steps.append(RunbookStep(layer=Layer.GUEST, text=text, note=f"{ep.authority}, {ep.kind}"))

    # Layer 3 — NETWORK. Dead backends are GROUPED BY HOST — a work that phones dozens of dead URLs
    # across a handful of hosts gets ONE serve-from-archive proxy move covering the union (the
    # 'one wayback/pywb proxy' of runtime-modules §4), then one line per host, instead of a per-URL
    # wall. Generic — this helps every networked work, not just net.art. Live backends stay explicit.
    # The serve-from-archive move is prescribed only for hosts with a MEASURED capture; an
    # unchecked or never-archived host gets its measured status instead of an archive it may not have.
    dead_hosts = _dead_endpoint_hosts(kb)
    states = _archive_states(kb)
    archived_hosts = [
        h for h, urls in dead_hosts.items() if any(states.get(u) == "captured" for u in urls)
    ]
    if dead_hosts:
        steps.append(
            RunbookStep(
                layer=Layer.NETWORK,
                text=(
                    f"Intercept {len(dead_hosts)} dead host(s) at ONE local proxy; rewrite hostnames "
                    "to it BEFORE first run"
                    + (
                        f" — serve-from-archive (wayback/pywb) for {len(archived_hosts)} host(s) "
                        "with a measured capture"
                        if archived_hosts
                        else " — no archive capture measured for any of them"
                    )
                ),
                note="one proxy for the union of dead endpoints",
            )
        )
    for host_name, urls in dead_hosts.items():
        steps.append(
            RunbookStep(layer=Layer.NETWORK, text=_host_archive_step(host_name, urls, states))
        )
    for endpoint in kb.layers.network.endpoints:
        if endpoint.status == "live":
            steps.append(
                RunbookStep(
                    layer=Layer.NETWORK,
                    text=f"Backend {endpoint.url} is live -> {endpoint.handling} BEFORE first run",
                )
            )

    # Verify (run-and-observe in rvmc) — every fidelity risk gets a check.
    verify = [
        VerifyCheck(layer=fr.layer, text=risk_text(fr), fidelity=True) for fr in kb.fidelity_risks
    ] + finder_verify

    # FLAGS — items requiring execution (open deps + 'requires-execution' edges).
    flags: list[RunbookFlag] = []
    for dep in kb.layers.guest.dependency_graph:
        if dep.status not in ("closed",):
            flags.append(
                RunbookFlag(
                    layer=Layer.GUEST,
                    text=f"{dep.from_} -> {dep.needs}: {dep.status}; {dep.evidence}",
                )
            )
    for (bus, device), found in hardware.items():
        flag = str(found[0].detail.get("flag") or "")
        if flag:
            # The bus itself says its devices are custom (SCSI): no emulator models them.
            users = ", ".join(hardware_users(found)[:6])
            what = f"{device} on {bus}" if device else bus
            flags.append(RunbookFlag(layer=Layer.HOST, text=f"{what} (used by {users}): {flag}"))
    if dead_hosts:
        # ONE execution-gate flag, not one per host: the per-host list already renders in Layer 3
        # (serve-from-archive). Re-listing every host here just doubled the wall (a work reaching
        # dozens of dead hosts flagged each twice). The flag carries the totals; Layer 3 has detail.
        total_dead = sum(len(urls) for urls in dead_hosts.values())
        flags.append(
            RunbookFlag(
                layer=Layer.NETWORK,
                text=f"{total_dead} dead endpoint(s) across {len(dead_hosts)} host(s) need "
                "capture/replay provisioned before first run (per-host detail in Layer 3)",
            )
        )

    steps.sort(key=lambda s: _LAYER_ORDER.index(s.layer))
    return Runbook(
        title=f"Runbook — {kb.verdict or kb.job_id}", steps=steps, verify=verify, flags=flags
    )


_PLATFORM_LABEL = {"windows": "Windows", "mac": "classic Mac OS", "macosx": "Mac OS X"}


def render_runbook_md(rb: Runbook) -> str:
    """Render a ``Runbook`` to the markdown shape of DESIGN §6.2."""
    titles = {
        Layer.HOST: "Layer 1 — HOST / machine",
        Layer.GUEST: "Layer 2 — GUEST / application",
        Layer.NETWORK: "Layer 3 — NETWORK / service",
    }
    out = [f"# {rb.title}\n"]
    for layer in _LAYER_ORDER:
        layer_steps = [s for s in rb.steps if s.layer == layer]
        if not layer_steps:
            continue
        out.append(f"\n## {titles[layer]}\n")
        # one track per platform version: shared steps first, then each version's own
        layer_steps.sort(key=lambda s: s.platform or "")
        for i, s in enumerate(layer_steps, 1):
            note = f"  # {s.note}" if s.note else ""
            track = (
                f"[{_PLATFORM_LABEL.get(s.platform, s.platform)} version] " if s.platform else ""
            )
            out.append(f"{i}. {track}{s.text}{note}")
    if rb.verify:
        out.append("\n## Verify (run-and-observe — happens in rvmc, human-in-the-loop)\n")
        out += [f"- [ ] {v.layer.upper()}: {v.text}" for v in rb.verify]
    if rb.flags:
        out.append(
            "\n## FLAGS — require EXECUTION to resolve (verify in rvmc; not done by analysis)\n"
        )
        for f in rb.flags:
            marker = "patch_art LAST RESORT: " if f.patch_art else ""
            out.append(f"- [{f.layer}] {marker}{f.text}")
    return "\n".join(out) + "\n"


#: Entry kinds that a HOST loads (ScreenSaverEngine / System Preferences / the Windows screen-saver
#: host) — the runbook installs them instead of launching them.
_HOST_LOADED_KINDS = frozenset({"macosx-hosted-bundle", "windows-screensaver"})


#: Base-VM class -> sensible alternative picks (DESIGN §6.3 ``alternatives``).
_BASE_VM_ALTERNATIVES: dict[str, list[str]] = {
    "windows-xp": ["windows-9x"],
    "windows": ["windows-xp", "windows-9x"],
    "windows-9x": ["windows-xp"],
    "modern-browser": ["debian-chromium", "windows-11"],
    "osx-legacy": ["macos-10.14", "macos-10.6"],
    "system-7.5.3": ["mac-os-9"],
}


def _base_vm_alternatives(base_os: str | None) -> list[str]:
    """Alternative base-VM picks for a class (e.g. windows-xp -> [windows-9x])."""
    if not base_os:
        return []
    return _BASE_VM_ALTERNATIVES.get(base_os, [])


def _foreign_code_suffix(host: HostLayer) -> str:
    """The base-vs-work CPU caveat for the suggestion rationale ('' when the base runs the code)."""
    return f"; {base_vm_label(host)}" if _foreign_code_notes(host) else ""


def build_suggestions(kb: IntakeReport) -> Suggestions:
    """Compose Artifact (3): base-VM + tool set (DESIGN §6.3).

    Standalone: generic runtime names. Fleet: a ``resolve_toolbox`` tool resolves to catalog rows
    (a fan-out follow-up); this base transform stays catalog-free.
    """
    host = kb.layers.host
    base = BaseVMSuggestion(
        pick=host.base_os or "unknown",
        alternatives=_base_vm_alternatives(host.base_os),
        rationale=(
            host.base_vm_rationale
            or f"derived from host layer (display={host.display}, arch={host.arch})"
        )
        + _foreign_code_suffix(host),
    )
    tools = [
        ToolSuggestion(
            tool_id=rt,
            why=f"runtime required by {kb.entry_point.path if kb.entry_point else 'the work'}",
            match="dependency",
        )
        for rt in kb.layers.guest.runtime
    ]
    return Suggestions(suggested_base_vm=base, suggested_tools=tools)
