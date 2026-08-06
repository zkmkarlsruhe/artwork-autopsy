"""Compose the Runbook + Suggestions artifacts from an IntakeReport (DESIGN §6.2 / §6.3).

PURE transforms (no I/O; bytes written via ``Storage``). The runbook describes building the
ENVIRONMENT around the untouched artwork (env-first; DESIGN §1A) — never patching the art, except
the explicit last-resort ``patch_art`` flag. It is ordered host -> guest -> network (DESIGN §6.2),
exactly the order rvmc intervenes. Unresolved items become explicit FLAGS that require EXECUTION.
"""

from __future__ import annotations

from autopsy.domain.model import (
    BaseVMSuggestion,
    IntakeReport,
    Layer,
    Runbook,
    RunbookFlag,
    RunbookStep,
    Suggestions,
    ToolSuggestion,
    VerifyCheck,
)
from autopsy.domain.phases.gates import (
    endpoint_discount_reason,
    runtime_provisioning_hosts,
)
from autopsy.domain.url_hygiene import endpoint_host

_LAYER_ORDER = (Layer.HOST, Layer.GUEST, Layer.NETWORK)


_ENV_LAYER = {"host": Layer.HOST, "guest": Layer.GUEST, "network": Layer.NETWORK}


def _catalog_env_steps(kb: IntakeReport) -> list[RunbookStep]:
    """The composed env_recipe from the dispatcher's ``runtime-suggestion`` findings (merged).

    Each module's ``env_recipe`` rides on its ``runtime-suggestion`` Finding (``detail.env_recipe``).
    We render every step as a ``RunbookStep`` tagged with the module name; the caller's final
    ``steps.sort`` re-orders the whole runbook host → guest → network. Deduped on step text so a
    shared base-OS step ('Provision a Win-XP VM') appears once across composed modules.
    """
    out: list[RunbookStep] = []
    seen: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime-suggestion":
            continue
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
            seen.add(text)
            out.append(
                RunbookStep(
                    layer=_ENV_LAYER.get(str(step.get("layer", "guest")), Layer.GUEST),
                    text=text,
                    note=f"runtime: {module}" if module else None,
                )
            )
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
    groups: dict[str, list[str]] = {}
    for endpoint in kb.layers.network.endpoints:
        if endpoint.status == "live":
            continue
        if endpoint_discount_reason(endpoint, runtime_hosts=runtime_hosts):
            continue
        host = endpoint_host(endpoint.url)
        urls = groups.setdefault(host, [])
        if endpoint.url not in urls:
            urls.append(endpoint.url)
    return groups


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


def build_runbook(kb: IntakeReport) -> Runbook:
    """Compose the env-construction runbook (DESIGN §6.2), ordered host -> guest -> network."""
    steps: list[RunbookStep] = []

    # Layer 1 — HOST.
    host = kb.layers.host
    if host.base_os:
        steps.append(
            RunbookStep(layer=Layer.HOST, text=f"Base VM: {host.base_os} ({host.arch or 'arch?'})")
        )
    if host.display:
        steps.append(
            RunbookStep(layer=Layer.HOST, text=f"Display: {host.display}", note="fidelity")
        )

    # Layer 2 — GUEST.
    for rt in kb.layers.guest.runtime:
        steps.append(
            RunbookStep(
                layer=Layer.GUEST,
                text=f"Install runtime: {rt}",
                note="supply the engine, not the art",
            )
        )
    # Detailed env_recipe steps from the runtime-module dispatcher (the MERGED conservation runbook,
    # runtime-modules-design §3): each composed module's ordered base-OS → install → config steps.
    steps.extend(_catalog_env_steps(kb))
    if kb.entry_point:
        ep = kb.entry_point
        steps.append(
            RunbookStep(
                layer=Layer.GUEST,
                text=f"Mount artwork READ-ONLY; launch ENTRY POINT: {ep.path}",
                note=f"{ep.authority}, {ep.kind}",
            )
        )

    # Layer 3 — NETWORK. Dead backends are GROUPED BY HOST — a work that phones dozens of dead URLs
    # across a handful of hosts gets ONE serve-from-archive proxy move covering the union (the
    # 'one wayback/pywb proxy' of runtime-modules §4), then one line per host, instead of a per-URL
    # wall. Generic — this helps every networked work, not just net.art. Live backends stay explicit.
    dead_hosts = _dead_endpoint_hosts(kb)
    if dead_hosts:
        steps.append(
            RunbookStep(
                layer=Layer.NETWORK,
                text=(
                    f"Stand up ONE serve-from-archive proxy (wayback/pywb) covering "
                    f"{len(dead_hosts)} dead host(s); rewrite hostnames to the proxy BEFORE first run"
                ),
                note="one proxy for the union of dead endpoints",
            )
        )
    for host_name, urls in dead_hosts.items():
        example = f" (e.g. {urls[0]})" if urls else ""
        steps.append(
            RunbookStep(
                layer=Layer.NETWORK,
                text=f"{host_name}: {len(urls)} dead endpoint(s) -> serve from archive{example}",
            )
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
        VerifyCheck(layer=fr.layer, text=_verify_text(fr.property, fr.note), fidelity=True)
        for fr in kb.fidelity_risks
    ]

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
        for i, s in enumerate(layer_steps, 1):
            note = f"  # {s.note}" if s.note else ""
            out.append(f"{i}. {s.text}{note}")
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


#: Base-VM class -> sensible alternative picks (DESIGN §6.3 ``alternatives``).
_BASE_VM_ALTERNATIVES: dict[str, list[str]] = {
    "windows-xp": ["windows-9x"],
    "windows": ["windows-xp", "windows-9x"],
    "windows-9x": ["windows-xp"],
    "modern-browser": ["debian-chromium", "windows-11"],
    "osx-legacy": ["macos-10.14", "macos-10.6"],
}


def _base_vm_alternatives(base_os: str | None) -> list[str]:
    """Alternative base-VM picks for a class (e.g. windows-xp -> [windows-9x])."""
    if not base_os:
        return []
    return _BASE_VM_ALTERNATIVES.get(base_os, [])


def build_suggestions(kb: IntakeReport) -> Suggestions:
    """Compose Artifact (3): base-VM + tool set (DESIGN §6.3).

    Standalone: generic runtime names. Fleet: a ``resolve_toolbox`` tool resolves to catalog rows
    (a fan-out follow-up); this base transform stays catalog-free.
    """
    host = kb.layers.host
    base = BaseVMSuggestion(
        pick=host.base_os or "unknown",
        alternatives=_base_vm_alternatives(host.base_os),
        rationale=host.base_vm_rationale
        or f"derived from host layer (display={host.display}, arch={host.arch})",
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
