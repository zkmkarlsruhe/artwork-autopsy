"""Structured output schema + the output → domain-report synthesis (grounding validated post-hoc).

Split out of the former monolithic ``investigate.py`` (module-split P1). The pydantic output models
are parsed HERE (charter rule #4 — framework-free plain pydantic, never ``pydantic_ai``)."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from autopsy.ai.investigate.deps import _MAX_ENDPOINTS, InvestigationDeps, _resolve_jailed
from autopsy.ai.investigate.leads import _codesem_member_basenames
from autopsy.ai.investigate.tools.navigation import _citation_valid
from autopsy.domain.model import (
    Authority,
    ComponentRecord,
    Confidence,
    EntryPoint,
    Finding,
    InvestigationReport,
    Layer,
)
from autopsy.domain.scoping import is_library_artifact_name, is_vendored_artifact

# ---------------------------------------------------------------------------
# Structured output schema (parsed HERE — charter rule #4; plain pydantic, framework-free)
# ---------------------------------------------------------------------------


class _EntryOut(BaseModel):
    """The artwork's OWN entry chain head, as evidenced (llm-fallback authority at parse time)."""

    path: str
    kind: str = "unknown"
    evidence: str = ""


class _ComponentOut(BaseModel):
    """One crucial component; ``evidence`` citations are 'label:path:line' or run-graph node ids."""

    name: str
    role: str = ""
    summary: str = ""
    evidence: list[str] = Field(default_factory=list)
    connections: list[str] = Field(default_factory=list)


class _EndpointOut(BaseModel):
    """One network endpoint, judged GENERICALLY (never set-fitting), with its REVIVAL CONTRACT — the
    request/response the artwork expects, so a conservator can serve a stand-in (runtime-agnostic)."""

    value: str
    #: artwork | runtime | library | installer | placeholder | unknown. ``placeholder`` = a
    #: documentation example / field-default (``example.com``, a help-doc URL) — a real-looking domain
    #: that is NOT an endpoint the work actually reaches; it is EXCLUDED from the revival tasks. This
    #: is the judgment that replaces the old hardcoded placeholder deny-list (tools extract, LLM judges).
    origin: str = "unknown"
    constructed: bool = False  # built at runtime from parts (report the template)
    purpose: str = ""
    member: str = ""  # the component it was evidenced in, if file-scoped
    # --- the revival contract (generic across runtimes; empty when not derivable) ---
    trigger: str = ""  # what initiates it: startup | user action | timer | event
    method: str = ""  # the verb: GET | POST | navigate | socket | stream (not the runtime API name)
    request: str = ""  # how the URL/request is built (+ payload) — the template + variable parts
    response_use: str = ""  # how the code CONSUMES the result (the evidence for expected_response)
    expected_response: str = ""  # WHAT THE ARTWORK WANTS BACK — inferred format+shape to serve
    archived: bool = False  # the Internet Archive has an era-matched capture (from resolve_archive)
    archive_mimetype: str = ""  # the archived response's content-type (ground truth)
    archive_snapshot: str = ""  # a fetchable web.archive.org replay of the chosen capture
    revival: str = ""  # concrete: serve the archived capture / a stub of the inferred format
    # --- network-transport contract (drives the rvmc intercept; see domain/network_profile.py) ---
    transport: str = (
        ""  # raw_socket | proxy_aware — HOW the work reaches it (run-mode driven, not format)
    )
    target_date: str = (
        ""  # the era to serve (YYYYMMDD/YYYY); priority archive-date > human year > authoring era
    )
    target_date_source: str = ""  # archive | human | authoring-era — provenance of target_date
    wildcard_dns: bool = (
        False  # True only when the host is user/constructed (needs DNS wildcard to catch)
    )
    clean_content: bool = (
        False  # True when the work parses RAW bytes (strip any injected proxy header bar)
    )


class _InvestigationOutput(BaseModel):
    """The analyst session's final structured reply (the agent's ``output_type``)."""

    what_it_is: str = ""
    runtime: str = ""
    entry_point: _EntryOut | None = None
    bundled_runtime_excluded: str = ""
    components: list[_ComponentOut] = Field(default_factory=list)
    endpoints: list[_EndpointOut] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    unexplored: list[str] = Field(default_factory=list)
    fidelity_risks: list[str] = Field(default_factory=list)
    confidence: str = "low"
    complete: bool = True  # False = the analyst wants another session (picture not yet coherent)
    summary: str = ""


# ---------------------------------------------------------------------------
# Output → domain report (grounding validated post-hoc; parsing lives here)
# ---------------------------------------------------------------------------


def _coerce_conf(value: str, *, default: Confidence = Confidence.LOW) -> Confidence:
    try:
        return Confidence(value.strip().lower())
    except (ValueError, AttributeError):
        return default


def _endpoint_finding(ep: _EndpointOut, conf: Confidence, source_tool: str) -> Finding:
    """One judged endpoint → the SAME Finding shape ``opine_network`` produced (downstream
    artifacts/web-report unchanged)."""
    origin = (ep.origin or "unknown").lower()
    member = ep.member or ""
    where = Path(member).name if member else "bundle"
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"{origin} endpoint in {where}: {ep.value}"[:400],
        detail={
            "url": ep.value,
            "origin": origin,  # the LLM's judgment (artwork/runtime/library/installer)
            "constructed": bool(ep.constructed),
            "purpose": ep.purpose,
            "status": "likely-dead",
            # the revival contract (generic): the request + what response the artwork wants back +
            # the archive ground truth. ``handling`` stays for back-compat; ``revival`` is specific.
            "trigger": ep.trigger,
            "method": ep.method,
            "request": ep.request,
            "response_use": ep.response_use,
            "expected_response": ep.expected_response,
            "archived": bool(ep.archived),
            "archive_mimetype": ep.archive_mimetype,
            "archive_snapshot": ep.archive_snapshot,
            "revival": ep.revival,
            # transport contract (autopsy→rvmc handoff; graph.project carries these into the manifest)
            "transport": ep.transport,
            "target_date": ep.target_date,
            "target_date_source": ep.target_date_source,
            "wildcard_dns": bool(ep.wildcard_dns),
            "clean_content": bool(ep.clean_content),
            "handling": "proxy/serve-from-archive",
            "via": "investigator",
        },
        evidence=f"agentic investigation over the evidence workspace ({source_tool})",
        source_tool=f"investigate/{source_tool}",
        # an artwork endpoint is a stronger conservation fact than runtime boilerplate
        confidence=conf if origin == "artwork" else Confidence.LOW,
        target_path=member or None,
    )


def _merged_endpoints(out: _InvestigationOutput, deps: InvestigationDeps) -> list[_EndpointOut]:
    """The endpoints the analyst recorded ONE-BY-ONE via ``record_endpoint`` (each a small tool call,
    so the final reply never has to carry them all) UNION any it still inlined in ``final_result``
    (back-compat), deduped by value — the recorded one wins (it carries the revival contract). This is
    the whole point: a rich work's endpoint list no longer has to fit in one output tool call."""
    seen: dict[str, _EndpointOut] = {}
    for e in list(deps.recorded_endpoints) + list(out.endpoints):
        v = e.value.strip()
        if v and v not in seen:
            seen[v] = e
    return list(seen.values())


def _to_report(
    out: _InvestigationOutput,
    deps: InvestigationDeps,
    *,
    steps: int,
    model_name: str,
) -> InvestigationReport:
    """Parse + GROUND the structured output into the domain report (charter rule #4)."""
    kb = deps.kb
    endpoints = _merged_endpoints(out, deps)
    node_ids = {n.id for n in kb.run_graph.nodes} if kb.run_graph is not None else set()
    codesem_names = _codesem_member_basenames(kb)

    # Ground every component citation; hallucinations are dropped + counted.
    hallucinated: list[str] = []
    components: list[ComponentRecord] = []
    for c in out.components[:40]:
        valid_cites = []
        for cite in c.evidence[:12]:
            if _citation_valid(deps, cite, node_ids, codesem_names):
                valid_cites.append(str(cite))
            else:
                hallucinated.append(str(cite))
        components.append(
            ComponentRecord(
                name=c.name[:200],
                role=c.role[:120],
                summary=c.summary[:400],
                evidence=valid_cites,
                connections=[str(x)[:200] for x in c.connections[:16]],
            )
        )

    self_conf = _coerce_conf(out.confidence)
    conf = (
        Confidence.HIGH
        if self_conf is Confidence.HIGH and not hallucinated
        else (
            Confidence.MEDIUM
            if not hallucinated and self_conf is Confidence.MEDIUM
            else Confidence.LOW
        )
    )

    # Entry point: promotable only when it resolves to a REAL member inside the jail, AND is not a
    # bundled third-party LIBRARY. A commodity lib (``byte-buddy-1.15.1.jar`` in a ``lib/`` classpath)
    # is never the artwork's entry — when no real launcher/Main-Class exists (a Gradle ``bin/``+``lib/``
    # distro), the analyst otherwise guesses a lib jar. Reject it here so the entry stays unresolved
    # (honest) rather than pointing a conservator at a dependency. (commodity gate, mirrors the
    # requires-gate in graph projection.)
    ep: EntryPoint | None = None
    entry_exists = False
    if out.entry_point is not None and out.entry_point.path:
        _ep_path = out.entry_point.path
        _is_commodity = is_vendored_artifact(_ep_path) or is_library_artifact_name(_ep_path)
        entry_exists = not _is_commodity and _resolve_jailed(deps, _ep_path) is not None
        if entry_exists:
            ep = EntryPoint(
                path=out.entry_point.path,
                kind=out.entry_point.kind or out.runtime or "unknown",
                authority=Authority.LLM_FALLBACK,  # never overrides a deterministic header
                evidence=f"investigator (grounded): {out.entry_point.evidence}"[:400],
                confidence=conf,
            )

    # NO-CAPS doctrine: emit every recorded endpoint (up to the accumulator bound _MAX_ENDPOINTS), the
    # SAME as _partial_report — the old ``[:30]`` silently dropped endpoints 31-200 (full revival
    # contracts) on COMPLETE runs while the partial path kept them, an inversion of the module's own rule.
    findings: list[Finding] = [
        _endpoint_finding(e, conf, model_name)
        for e in endpoints[:_MAX_ENDPOINTS]
        if e.value.strip()
    ]
    # MUST-capture reconciliation: fold in every endpoint the agent OBSERVED via its tools but did
    # not put in its final list (a missed endpoint = an unrestorable work). These ride as
    # unjudged-observed so a conservator verifies them; the guarantee holds even on a complete run.
    judged = {e.value.strip() for e in endpoints}
    for n in deps.notes:
        if n.get("auto") != "observed":
            continue
        val = str(n.get("summary", "")).strip()
        if val and val not in judged:
            judged.add(val)
            findings.append(
                _endpoint_finding(
                    _EndpointOut(
                        value=val,
                        origin="observed-unjudged",
                        member=str(n.get("citation", "")),
                    ),
                    Confidence.LOW,
                    f"{model_name}/observed",
                )
            )
    what = out.what_it_is.strip()
    if what:
        findings.append(
            Finding(
                kind="identification",
                layer=Layer.GUEST,
                summary=what[:400],
                detail={
                    "runtime": out.runtime,
                    "bundled_runtime_excluded": out.bundled_runtime_excluded,
                    "components": [c.name for c in components][:20],
                    "endpoints": [e.value for e in endpoints][:20],
                },
                evidence=f"agentic investigation ({steps} step(s))",
                source_tool=f"investigate/{model_name}",
                confidence=conf,
                target_path=(ep.path if ep else None),
            )
        )
    for risk in out.fidelity_risks[:12]:
        r = str(risk).strip()
        if r:
            findings.append(
                Finding(
                    kind="fidelity_risk",
                    layer=Layer.GUEST,
                    summary=r[:400],
                    detail={"risk": r, "layer": "guest", "via": "investigator"},
                    evidence="agentic investigation (flagged, verify in rvmc)",
                    source_tool=f"investigate/{model_name}",
                    confidence=Confidence.LOW,
                )
            )

    grounding = {
        "citations_valid": sum(len(c.evidence) for c in components),
        "citations_hallucinated": hallucinated,
        "entry_exists": entry_exists,
        "steps": steps,
        "tool_calls": deps.tool_calls,
    }
    note = (
        f"investigate: entry={out.entry_point.path if out.entry_point else '—'} "
        f"components={len(components)} endpoints={len(endpoints)} "
        f"unknowns={len(out.unknowns)} unexplored={len(out.unexplored)} conf={conf.value} "
        f"cites_ok={grounding['citations_valid']} hallucinated={len(hallucinated)} "
        f"steps={steps} complete={out.complete}"
    )
    return InvestigationReport(
        what_it_is=what,
        runtime=out.runtime,
        entry_point=ep,
        components=components,
        findings=findings,
        unknowns=[str(u)[:400] for u in out.unknowns[:40]],
        unexplored=[str(u)[:400] for u in out.unexplored[:40]],
        notes=list(deps.notes),
        confidence=conf,
        complete=bool(out.complete),
        partial=False,
        grounding=grounding,
        note=note,
    )


def _partial_report(deps: InvestigationDeps, reason: str) -> InvestigationReport:
    """The graceful-partial doctrine: compose the report from the ``note_finding`` accumulator
    when the session died (gateway/step-cap/wall-clock/tool failure). Never empty-handed."""
    kb = deps.kb
    node_ids = {n.id for n in kb.run_graph.nodes} if kb.run_graph is not None else set()
    codesem_names = _codesem_member_basenames(kb)
    components: list[ComponentRecord] = []
    unknowns: list[str] = []
    findings: list[Finding] = []
    hallucinated: list[str] = []
    # Endpoints recorded one-by-one via record_endpoint survive a death WITH their revival contracts
    # (richer than the value-only note-based ones below) — the whole reason recording is incremental.
    recorded_vals = {e.value.strip() for e in deps.recorded_endpoints if e.value.strip()}
    findings.extend(
        _endpoint_finding(e, Confidence.LOW, "partial") for e in deps.recorded_endpoints
    )
    for n in deps.notes:
        kind = str(n.get("kind", "note"))
        summary = str(n.get("summary", ""))[:400]
        citation = str(n.get("citation", "")).strip()
        cites: list[str] = []
        if citation:
            if _citation_valid(deps, citation, node_ids, codesem_names):
                cites = [citation]
            else:
                hallucinated.append(citation)
        if kind == "component" and summary:
            components.append(ComponentRecord(name=summary[:200], evidence=cites))
        elif kind == "unknown" and summary:
            unknowns.append(summary)
        elif kind == "endpoint" and summary and summary.strip() not in recorded_vals:
            findings.append(
                _endpoint_finding(
                    _EndpointOut(value=summary, origin="unknown", member=citation),
                    Confidence.LOW,
                    "partial",
                )
            )
    unknowns.append(f"session incomplete: {reason}"[:400])
    note = (
        f"investigate: PARTIAL ({reason}) — composed from {len(deps.notes)} note(s): "
        f"{len(components)} component(s), {len(findings)} endpoint(s), "
        f"{len(unknowns)} unknown(s), tool_calls={deps.tool_calls}"
    )
    return InvestigationReport(
        components=components,
        findings=findings,
        unknowns=unknowns,
        notes=list(deps.notes),
        confidence=Confidence.LOW,
        complete=False,
        partial=True,
        grounding={
            "citations_valid": sum(len(c.evidence) for c in components),
            "citations_hallucinated": hallucinated,
            "tool_calls": deps.tool_calls,
            "died": reason,
        },
        note=note,
    )
