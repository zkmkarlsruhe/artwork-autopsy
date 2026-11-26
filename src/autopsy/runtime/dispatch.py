"""The runtime-module dispatcher + multi-module composition (``runtime-modules-design.md`` §2-3).

Front-to-back control flow:

  1. DECLARED RUNTIME?  ``JobContext.runtime`` / a KB description → match vs every module's
     ``aliases`` (case-insensitive substring). A hit loads THAT module directly, authority HUMAN;
     detection (steps 2+) still runs to CONFIRM/REFINE.
  2. AUTO-DETECT — for each member, every module gets a chance to ``matches`` (multi-runtime is
     normal). Collect ALL matches; never short-circuit across modules.
  3. COMPOSE the matched modules into one coherent plan (the table in §3): UNION analysis_plans,
     MERGE env_recipes in host→guest→network order, COMBINE fidelity_notes + known_endpoints,
     and emit one ``runtime`` + ``runtime-suggestion`` Finding per module (+ fidelity / dead-link
     seeds) so the existing graph projection builds the manifest with no new plumbing.
  4. The web_html module additionally DELEGATES: each plugin embed it enumerates loads that embed's
     module, whose analysis_plan/env_recipe join the composition.
  5. NOTHING matched → load ``_fallback`` (AI-assisted, conf LOW) → a flagged needs-human finding.

Emits plain ``domain.model.Finding`` objects (charter): the dispatcher is the front-half of the
runtime engine; the graph + projection are the back-half, already built.
"""

from __future__ import annotations

import re
from collections.abc import Collection

from pydantic import BaseModel, Field

from autopsy.domain.member_id import MemberIndex
from autopsy.domain.model import (
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.domain.scoping import PREVALENCE_MIN_WORKS
from autopsy.domain.url_hygiene import clean_host, endpoint_host, hosts_named_in
from autopsy.runtime.catalog import load_catalog
from autopsy.runtime.models import (
    _EMBED_SCAN,
    CORROBORATED_MARKERS,
    CatalogModule,
    Match,
    _read_blob,
    html_is_active,
)

#: How many head bytes the dispatcher reads per member (shared across all modules — read once).
_HEAD_BYTES = 64 * 1024

#: Base-VM specificity order (latest/most-specific wins on a composition conflict, §3 MERGE rule).
#: The MODERN tier (osx-legacy / modern-browser) outranks the period Windows tiers so a modern web
#: work (modern_web / an Electron app) is not dragged back to a period XP base by a co-firing hub.
_BASE_VM_RANK: dict[str, int] = {
    "dosbox": 1,
    "mac-os-9": 2,
    "windows-3.1": 1,
    "windows-98": 2,
    # Linux/emulator host (scripts, console ROMs). A distinct PLATFORM, not a Windows era tier —
    # ranked modestly so a co-firing Windows-native artwork (the .exe IS the work) is not dragged to
    # Linux by a helper script; a pure-Linux/ROM work is the sole contributor and still resolves here.
    "linux-debian": 2,
    "windows-xp": 3,
    "windows-7": 4,
    "osx-legacy": 5,
    "modern-browser": 6,
    "any": 0,
    "any-browser": 0,
}

#: Composition HUBS whose ``base_vm`` is only a PERIOD DEFAULT, not an assertion about the work's
#: platform. ``web_html`` fires on any HTML-bearing bundle (a modern kiosk/Electron page is still
#: HTML), so its windows-xp default must not override — nor conflict with — a co-firing runtime
#: module's base_vm. It still supplies the base when it is the ONLY contributor (pure net.art HTML).
_BASE_VM_HUB_IDS: frozenset[str] = frozenset({"web_html"})


class Composition(BaseModel):
    """The composed plan across all matched modules (``runtime-modules-design.md`` §3).

    This is the in-memory composition object; its facts are ALSO emitted as ``Finding`` objects so
    the run graph + projection pick them up. It is returned for tests + the runbook composer.
    """

    module_ids: list[str] = Field(default_factory=list)
    declared: str | None = None
    declared_matched: bool = False
    analysis_plan: list[dict[str, object]] = Field(default_factory=list)
    env_recipe: list[dict[str, object]] = Field(default_factory=list)
    fidelity_notes: list[dict[str, object]] = Field(default_factory=list)
    known_endpoints: list[dict[str, object]] = Field(default_factory=list)
    re_runners: dict[str, dict[str, object]] = Field(default_factory=dict)
    base_vm: str | None = None
    base_vm_conflict: bool = False
    needs_human: bool = False
    findings: list[Finding] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Declared-runtime routing (LAYER 0)
# ---------------------------------------------------------------------------


def _alias_matches(alias: str, needle: str) -> bool:
    """WORD-BOUNDARY match between a module alias and the declared string (both lowercased).

    Tightened from the old loose bidirectional substring: a generic alias (``pe``, ``crx``, ``web
    app``) must not match INSIDE an unrelated word (``pe`` in ``opengl`` / ``pe`` in ``processing``).
    Matches when the alias appears as a whole word-run in the declared string, or vice-versa (so both
    ``"director"`` → alias ``director`` and ``"flash"`` → alias ``flash player`` still resolve).
    """
    if alias == needle:
        return True
    if re.search(rf"\b{re.escape(alias)}\b", needle):
        return True
    return bool(re.search(rf"\b{re.escape(needle)}\b", alias))


def _declared_modules(
    declared: str | None, modules: tuple[CatalogModule, ...]
) -> list[CatalogModule]:
    """Modules whose ``aliases`` match the declared runtime (word-boundary; longest alias wins).

    Returned in descending best-alias-length order so a more-specific declaration (``director mx``)
    is preferred over a generic co-matcher — the caller loads declared modules FIRST (HUMAN prior).
    """
    if not declared:
        return []
    needle = declared.strip().lower()
    scored: list[tuple[int, CatalogModule]] = []
    for mod in modules:
        best = 0
        for alias in mod.aliases:
            a = alias.strip().lower()
            if a and _alias_matches(a, needle):
                best = max(best, len(a))
        if best:
            scored.append((best, mod))
    scored.sort(key=lambda t: t[0], reverse=True)
    return [mod for _, mod in scored]


# ---------------------------------------------------------------------------
# Auto-detection (LAYERS 1-4) over every member
# ---------------------------------------------------------------------------


def _read_head(abspath: str) -> bytes:
    try:
        with open(abspath, "rb") as fh:
            return fh.read(_HEAD_BYTES)
    except OSError:
        return b""


def _library_words(m: Match, prevalence: int) -> bool:
    """A match decided only by marker WORDS inside a file the corpus shows is a redistributed
    library (same bytes in >= PREVALENCE_MIN_WORKS other works): the words are the library's
    vocabulary, not this work's runtime. A definitive marker / magic still decides."""
    return (
        prevalence >= PREVALENCE_MIN_WORKS
        and m.layer_fired == "string"
        and m.evidence.startswith(CORROBORATED_MARKERS)
    )


def _detect(
    members: list[tuple[str, str]],
    ctx: IntakeReport,
    modules: tuple[CatalogModule, ...],
) -> dict[str, list[Match]]:
    """Run every module's ``matches`` over every member → {module_id: [best match per member]}.

    ``members`` is a list of (member_id, abspath). The head bytes are read ONCE per member and
    shared across all modules (detection never re-reads the tree). Keeps the STRONGEST match per
    (module, member) so a magic/container hit wins over an extension-only one.
    """
    by_module: dict[str, list[Match]] = {}
    for member_id, abspath in members:
        head = _read_head(abspath)
        for mod in modules:
            # Pass the ABSPATH so a module's deep marker scan can re-read the whole file; rewrite
            # target_path to the member_id (the graph's frame) on the way out.
            m = mod.matches(abspath, head, ctx)
            if m is not None and _library_words(m, ctx.member_prevalence.get(member_id, 0)):
                continue
            if m is not None:
                m = m.model_copy(update={"target_path": member_id})
                by_module.setdefault(mod.id, []).append(m)
    return by_module


def _drop_documentation_html(
    matches_by_id: dict[str, list[Match]], paths: dict[str, str], ctx: IntakeReport
) -> None:
    """Drop web_html matches on PASSIVE pages (documentation) of a work another runtime explains.

    A readme.html beside a screensaver or a projector is documentation, not a web work: it has no
    script / handler / embed / frame / form, it is not the entry, and the bundle has a non-hub runtime. Such
    a page does not make the work a period-browser piece (nor pull in web_html's runbook, fidelity
    notes and phone-home rows). Kept: any active page, the entry page itself, every page when no
    other runtime matched (plain-HTML net.art) or no entry is resolved yet (nothing to judge by).
    """
    pages = matches_by_id.get("web_html")
    if not pages or ctx.entry_point is None:
        return
    # The entry as the member it names (an autorun ``INDEX.HTM`` / a disc-relative path → the member).
    entry = MemberIndex(paths).resolve(ctx.entry_point.path) or ctx.entry_point.path
    if not any(ms for mid, ms in matches_by_id.items() if mid not in _BASE_VM_HUB_IDS):
        return
    matches_by_id["web_html"] = [
        m
        for m in pages
        if m.composes or m.target_path == entry or html_is_active(paths.get(m.target_path, ""))
    ]


def _best(matches: list[Match]) -> Match:
    """The strongest match (container/magic/string HIGH > extension MEDIUM)."""
    order = {"container": 3, "magic": 3, "string": 2, "extension": 1}
    return max(matches, key=lambda m: order.get(m.layer_fired, 0))


#: A more-specific PE flavour that, on a given member, OVERRIDES the generic native_pe/dos read.
_SPECIFIC_PE = ("director", "flash", "authorware", "dotnet")


def _suppress_generic_pe(
    matches_by_id: dict[str, list[Match]], *, declared_specific: bool = False
) -> None:
    """Drop native_pe/dos matches for a member a MORE-SPECIFIC PE flavour already explains.

    A Director projector / a Flash projector / a .NET image is literally a PE, so native_pe (and
    dos) also fire on it — but the specific module owns that member (deterministic specificity).
    This keeps the composed runtime list clean (a bundled Director projector = Director, not Director + native_pe on
    the same projector ``.exe``). A native_pe/dos match on a DIFFERENT member is untouched.

    Runs AFTER declared-runtime resolution: when the conservator DECLARED a specific-PE flavour
    (``declared_specific``) the generic PE reads are redundant regardless of which member matched, so
    they are dropped wholesale (the human prior owns the runtime identity).
    """
    if declared_specific:
        for mid in ("native_pe", "dos"):
            matches_by_id.pop(mid, None)
        return
    specific_targets: set[str] = set()
    for mid in _SPECIFIC_PE:
        for m in matches_by_id.get(mid, []):
            specific_targets.add(m.target_path)
    for mid in ("native_pe", "dos"):
        if mid in matches_by_id:
            matches_by_id[mid] = [
                m for m in matches_by_id[mid] if m.target_path not in specific_targets
            ]


# ---------------------------------------------------------------------------
# Composition (LAYER 3) + Finding emission
# ---------------------------------------------------------------------------


def _concrete_host(host: str) -> bool:
    """Whether a catalog ``known_endpoints`` row names a real host (``swscan.apple.com / …``,
    ``apple.com/quicktime``) rather than a placeholder (``(per-artwork) original page host``,
    ``plugin auto-download (…)``). Placeholders are guidance for the analyst, never an endpoint."""
    first = host.split(None, 1)[0] if host.strip() else ""
    return clean_host(first.split("/", 1)[0]) is not None


def _row_hosts(row: str) -> list[str]:
    """The hosts a catalog ``known_endpoints`` row names (``"x.com / dl.x.com"`` -> both)."""
    return [h for p in row.split() if p != "/" and (h := endpoint_host(p))]


def _named_template_hosts(members: list[tuple[str, str]], modules: list[CatalogModule]) -> set[str]:
    """The catalog ``known_endpoints`` hosts of ``modules`` that the members' bytes name."""
    hosts = {
        h
        for m in modules
        for ep in m.known_endpoints
        if _concrete_host(row := str(ep.get("host", "")))
        for h in _row_hosts(row)
    }
    if not hosts:
        return set()
    # ponytail: first _EMBED_SCAN bytes per member; a host named only deeper in a huge file is missed
    return hosts_named_in((_read_blob(p, _EMBED_SCAN) for _, p in members), hosts)


def _dedup_plan(plan: list[dict[str, object]]) -> list[dict[str, object]]:
    """Dedup analysis-plan steps by (tool, action) — the UNION rule (§3)."""
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, object]] = []
    for step in plan:
        key = (str(step.get("tool", "")), str(step.get("action", "")))
        if key in seen:
            continue
        seen.add(key)
        out.append(step)
    return out


def _merge_env(modules: list[CatalogModule]) -> list[dict[str, object]]:
    """Merge env_recipes in host → guest → network order (the runbook order, §3 MERGE rule)."""
    order = {"host": 0, "guest": 1, "network": 2}
    steps: list[dict[str, object]] = []
    for mod in modules:
        steps.extend(mod.env_recipe)
    return sorted(steps, key=lambda s: order.get(str(s.get("layer", "guest")), 1))


def _pick_base_vm(modules: list[CatalogModule]) -> tuple[str | None, bool]:
    """The most-specific/latest base_vm across modules + whether there was a real conflict (§3).

    A composition HUB (``web_html``) co-fires on any HTML-bearing bundle and carries only a PERIOD
    windows-xp default. So the PICK and the CONFLICT flag are computed from the non-hub runtime
    modules whenever any exist — a modern web work (modern_web / Electron → ``modern-browser``) is
    not dragged to XP by the hub, and the hub's default never fabricates a base_vm conflict. The
    hub still supplies the base when it is the sole contributor (pure net.art HTML, no plugin).
    """
    picks = [m.base_vm for m in modules if m.base_vm]

    def _concrete(mods: list[CatalogModule]) -> list[str]:
        return [m.base_vm for m in mods if m.base_vm and m.base_vm not in ("any", "any-browser")]

    non_hub = [m for m in modules if m.id not in _BASE_VM_HUB_IDS]
    non_hub_concrete = _concrete(non_hub)
    # Prefer the non-hub runtimes; fall back to any concrete base (incl. the hub), then any pick.
    pool = non_hub_concrete or _concrete(modules)
    if not pool:
        return (picks[0] if picks else None), False
    best = max(pool, key=lambda p: _BASE_VM_RANK.get(p, 0))
    conflict = len(set(pool)) > 1
    return best, conflict


def _compose(
    matched: list[CatalogModule],
    matches_by_id: dict[str, list[Match]],
    *,
    declared: str | None,
    declared_matched: bool,
    declared_ids: set[str] | None = None,
    named_hosts: set[str] | None = None,
) -> Composition:
    """Compose all matched modules into one plan + the Findings the projection consumes.

    ``declared_ids`` are the modules a HUMAN declared (conservator ``JobContext.runtime``) — the only
    no-member-match modules that carry HUMAN authority (composition/web_probe modules are machine-derived).
    """
    human = declared_ids or set()
    comp = Composition(declared=declared, declared_matched=declared_matched)
    comp.module_ids = [m.id for m in matched]
    plan: list[dict[str, object]] = []
    endpoints: list[dict[str, object]] = []
    fidelity: list[dict[str, object]] = []
    seen_ep: set[str] = set()
    findings: list[Finding] = []

    for mod in matched:
        plan.extend(mod.analysis_plan)
        fidelity.extend(mod.fidelity_notes)
        comp.re_runners[mod.id] = dict(mod.re_runner)
        for ep in mod.known_endpoints:
            host = str(ep.get("host", ""))
            if _concrete_host(host) and host not in seen_ep:
                seen_ep.add(host)
                endpoints.append(ep)
        findings.extend(
            _module_findings(
                mod,
                matches_by_id.get(mod.id),
                human_declared=mod.id in human,
                named_hosts=named_hosts or set(),
            )
        )

    comp.analysis_plan = _dedup_plan(plan)
    comp.env_recipe = _merge_env(matched)
    comp.fidelity_notes = fidelity
    comp.known_endpoints = endpoints
    comp.base_vm, comp.base_vm_conflict = _pick_base_vm(matched)
    comp.findings = findings
    return comp


def _module_findings(
    mod: CatalogModule,
    matches: list[Match] | None,
    *,
    human_declared: bool = False,
    named_hosts: Collection[str] = (),
) -> list[Finding]:
    """The Findings for ONE matched module: runtime + suggestion + fidelity + dead-link seeds.

    ``human_declared`` marks a module the CONSERVATOR named (``JobContext.runtime``) — the only
    no-member-match source that is HUMAN authority. A module that entered with no member match via
    web_html COMPOSITION or the web_probe embed reconciliation is MACHINE-derived (a static tool found
    it), so it carries DETERMINISTIC authority, not HUMAN."""
    best = _best(matches) if matches else None
    confidence = best.confidence if best else mod.confidence
    declared = best is None  # no member match → loaded by declaration OR composition/web_probe
    if best is not None:
        basis = best.layer_fired
        evidence = best.evidence
    elif human_declared:
        basis = "declared-runtime"
        evidence = f"declared runtime → {mod.id}"
    else:
        basis = "composed-runtime"
        evidence = f"composed/web-probe embed → {mod.id}"
    target = best.target_path if best else None
    # HUMAN only for a genuine conservator declaration; a machine-composed module is DETERMINISTIC.
    authority = Authority.HUMAN if (declared and human_declared) else Authority.DETERMINISTIC

    out: list[Finding] = [
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary=f"required runtime: {mod.name}",
            detail={
                "runtime": mod.name,
                "module_id": mod.id,
                "basis": basis,
                "status": "open",
                "declared": declared,
                "base_vm": mod.base_vm,
                "era_os_hint": mod.era_os_hint,
                "authority": authority.value,
            },
            evidence=evidence,
            source_tool="runtime-dispatch (catalog)",
            confidence=confidence,
            target_path=target,
        ),
        Finding(
            kind="runtime-suggestion",
            layer=Layer.GUEST,
            summary=f"supply the engine: {mod.suggested_engine}",
            detail={
                "runtime": mod.name,
                "module_id": mod.id,
                "suggested_engine": mod.suggested_engine,
                "analysis_plan": mod.analysis_plan,
                "env_recipe": mod.env_recipe,
                "re_runner": mod.re_runner,
                "fidelity_notes": mod.fidelity_notes,
                "known_endpoints": mod.known_endpoints,
                # Free-text leads for the agentic investigator (empty when the catalog has none).
                "investigation_hints": mod.investigation_hints,
            },
            evidence=f"runtime-module {mod.id} (supply-the-engine, DESIGN §3A)",
            source_tool="runtime-dispatch (catalog)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        ),
    ]
    for risk in mod.fidelity_notes:
        out.append(
            Finding(
                kind="fidelity_risk",
                layer=_risk_layer(risk),
                summary=f"{mod.name}: {str(risk.get('risk', ''))[:140]}",
                # template: a risk of the runtime family, not observed in this work.
                detail={"module_id": mod.id, **risk, "basis": "template"},
                evidence=f"runtime-module {mod.id} fidelity_notes",
                source_tool="runtime-dispatch (catalog)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    for ep in mod.known_endpoints:
        row = str(ep.get("host", ""))
        # a catalog row is the runtime FAMILY's phone-home, not this work's: it becomes an endpoint
        # only for the hosts the work's own files name (``named_hosts``)
        host = " / ".join(p for p in _row_hosts(row) if p in named_hosts)
        if _concrete_host(row) and host:
            out.append(
                Finding(
                    kind="dead-link",
                    layer=Layer.NETWORK,
                    summary=f"{mod.name} phones home: {host}",
                    detail={
                        "url": host,
                        "status": "likely-dead",
                        "handling": "proxy/serve-from-archive",
                        # catalog known_endpoints are the RUNTIME's phone-homes by definition —
                        # never artwork-essential (the judge needs the distinction).
                        "origin": "runtime",
                        "module_id": mod.id,
                        "use": ep.get("use", ""),
                    },
                    evidence=f"runtime-module {mod.id} known_endpoints",
                    source_tool="runtime-dispatch (catalog)",
                    confidence=Confidence.MEDIUM,
                    target_path=target,
                )
            )
    return out


def _risk_layer(risk: dict[str, object]) -> Layer:
    return {"host": Layer.HOST, "guest": Layer.GUEST, "network": Layer.NETWORK}.get(
        str(risk.get("layer", "guest")).lower(), Layer.GUEST
    )


def _fallback_findings(fallback: CatalogModule) -> list[Finding]:
    """The open-world tail: a flagged needs-human GUEST finding (never force a wrong guess, §5)."""
    return [
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="runtime UNIDENTIFIED — needs human determination",
            detail={
                "runtime": fallback.name,
                "module_id": fallback.id,
                "basis": "no-module-fired",
                "status": "needs-human",
                "declared": False,
                "authority": Authority.LLM_FALLBACK.value,
            },
            evidence="no concrete runtime module matched any member (open-world fallback)",
            source_tool="runtime-dispatch (catalog)",
            confidence=Confidence.LOW,
            target_path=None,
        )
    ]


#: web_probe reports plugin-embed runtimes by their (mostly catalog) id; only ``vrml`` differs from
#: the catalog module id (``vrml_x3d``). Mapped so a web_probe embed finding folds onto its module.
_WEB_PROBE_EMBED_ID: dict[str, str] = {"vrml": "vrml_x3d"}


def _web_probe_embed_ids(ctx: IntakeReport) -> set[str]:
    """Catalog module ids for the plugin embeds the ``web_probe`` static tool found across ALL
    HTML/JS members. web_probe reads each member IN FULL and catches JS-INJECTED embeds (a
    ``document.write``/``swfobject`` of an ``<embed>`` built inside a ``.js`` file) that the
    dispatcher's per-member HTML match cannot see. Folding these reconciles the two detectors:
    web_probe is the full-file / JS embed finder, the catalog ``plugin_embeds`` table is the
    token-driven one. Only web_probe's own plugin-embed findings are read (the ``via`` marker)."""
    out: set[str] = set()
    for f in ctx.findings:
        if f.kind != "dependency" or not str(f.detail.get("via", "")).startswith(
            "web_probe-plugin-embed"
        ):
            continue
        rid = f.detail.get("embedded_runtime")
        if isinstance(rid, str) and rid:
            out.add(_WEB_PROBE_EMBED_ID.get(rid, rid))
    return out


# ---------------------------------------------------------------------------
# The public dispatch entry point
# ---------------------------------------------------------------------------


def dispatch(
    members: list[tuple[str, str]],
    ctx: IntakeReport,
    *,
    declared: str | None = None,
    catalog_path: str | None = None,
) -> Composition:
    """Dispatch the runtime modules over a job's members (``runtime-modules-design.md`` §2-3).

    ``members`` is a list of (member_id, absolute_path). ``declared`` is the conservator's
    ``JobContext.runtime`` (or a KB description) — when it matches a module's aliases that module is
    loaded directly (HUMAN authority) and detection only confirms/refines. Returns a
    :class:`Composition` carrying the merged plan + the Findings the run-graph projection consumes.
    """
    modules, fallback = load_catalog(catalog_path)
    by_id = {m.id: m for m in modules}

    matches_by_id = _detect(members, ctx, modules)
    _drop_documentation_html(matches_by_id, dict(members), ctx)

    # LAYER 0: declared runtime routes straight to the module(s), even if no member matched yet.
    declared_hits = _declared_modules(declared, modules)
    declared_matched = bool(declared_hits)
    declared_ids = [m.id for m in declared_hits]

    # Generic-PE suppression runs AFTER declared resolution so a declared specific-PE flavour also
    # suppresses the redundant native_pe/dos reads (§3 specificity, HUMAN prior included).
    _suppress_generic_pe(
        matches_by_id, declared_specific=any(mid in _SPECIFIC_PE for mid in declared_ids)
    )

    matched_ids: set[str] = {mid for mid, ms in matches_by_id.items() if ms}
    matched_ids.update(declared_ids)

    # web_html COMPOSITION: each enumerated plugin embed loads that embed's module.
    for matches in matches_by_id.values():
        for m in matches:
            for embed_id in m.composes:
                if embed_id in by_id:
                    matched_ids.add(embed_id)

    # web_probe reconciliation: fold the JS-INJECTED / full-file plugin embeds the static web_probe
    # tool found (an <embed> a .js file writes at runtime) into the composition — but only when this
    # is a web work (web_html fired), so a stray .swf reference in a non-web bundle can't pull a
    # plugin module in. Gives the merged runbook the plugin installs a per-member HTML scan misses.
    if "web_html" in matched_ids:
        for embed_id in _web_probe_embed_ids(ctx):
            if embed_id in by_id:
                matched_ids.add(embed_id)

    if not matched_ids:
        comp = Composition(declared=declared, declared_matched=False, needs_human=True)
        comp.findings = _fallback_findings(fallback)
        return comp

    # Order: DECLARED modules first (HUMAN prior, longest-alias order), then the rest by catalog
    # order (stable) — so the composition genuinely leads with what the conservator declared.
    ordered = [by_id[i] for i in declared_ids if i in matched_ids]
    ordered += [m for m in modules if m.id in matched_ids and m.id not in declared_ids]
    return _compose(
        ordered,
        matches_by_id,
        declared=declared,
        declared_matched=declared_matched,
        declared_ids=set(declared_ids),
        named_hosts=_named_template_hosts(members, ordered),
    )


__all__ = ["Composition", "dispatch"]
