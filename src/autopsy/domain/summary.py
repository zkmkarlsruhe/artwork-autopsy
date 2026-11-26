"""The researcher-facing report summary — the ~10-second read at the top of the report.

A conservator opening the report should grasp the work before scrolling into the structured
sections: what it is, what it needs to run, how it behaves, what it reaches out to, and — the part
that matters most for a born-digital autopsy — what is still UNCERTAIN. This assembles that block
DETERMINISTICALLY from fields the pipeline already produced; it invents nothing and makes no new LLM
call.

Sourcing (reuse over re-derivation):
  * headline  <- ``investigation.what_it_is`` (the analyst's own identification prose) or the verdict;
  * runtime / host / endpoints / peripherals / deps <- the manifest layers already populated;
  * behaviours <- the behavior map's ``behavior`` nodes (the same capabilities the graph tags);
  * uncertainty <- ``confidence`` + the investigation's ``complete``/``partial`` flags, its flagged
    ``unknowns`` and the citation ``grounding`` (hallucinated citations are surfaced honestly).

PURE (no I/O). Both report surfaces (the standalone ``report.html`` and the web card) render the
same :class:`ReportSummary`."""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from autopsy.domain.behavior_map import BehaviorNodeKind
from autopsy.domain.model import IntakeReport, Unknown
from autopsy.domain.network_profile import classify_network_use, computed_clause
from autopsy.domain.runbook import base_vm_label
from autopsy.domain.runtime_graph import NodeRole

#: How many endpoints / unknowns to spell out before collapsing the tail into a "(+N more)" count.
_ENDPOINT_CAP = 6
_UNKNOWN_CAP = 4
_BEHAVIOUR_CAP = 5


class ReportSummary(BaseModel):
    """The assembled top-of-report synthesis (see module docstring for field sourcing)."""

    model_config = ConfigDict(frozen=True)

    headline: str = ""
    work_kind: str = ""
    host: str = ""
    runtimes: list[str] = Field(default_factory=list)
    behaviours: list[str] = Field(default_factory=list)
    endpoints: list[tuple[str, str]] = Field(default_factory=list)  # (url, status)
    endpoints_overflow: int = 0
    peripherals: list[str] = Field(default_factory=list)
    dependencies: int = 0
    confidence: str = ""
    complete: bool = False
    partial: bool = False
    unknowns: list[Unknown] = Field(default_factory=list)  # the not-yet-answered ones
    unknowns_overflow: int = 0
    hallucinated: list[str] = Field(default_factory=list)
    citations_valid: int | None = None
    verdict: str = ""
    #: ``classify_network_use(kb).verdict`` (none / mentions-only / fetches) + its plain sentence —
    #: recomputed, so a manifest written before ``network_use`` existed reads right too.
    network_use: str = "none"
    network_line: str = ""


def _dedupe(items: list[str]) -> list[str]:
    """Order-preserving de-dupe of stripped, non-empty strings."""
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        s = (it or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def build_report_summary(kb: IntakeReport) -> ReportSummary:
    """Assemble the :class:`ReportSummary` for ``kb`` from already-produced manifest fields."""
    inv = kb.investigation
    host = kb.layers.host
    guest = kb.layers.guest

    headline = (inv.what_it_is if inv and inv.what_it_is else "") or (kb.verdict or "")

    host_line = (
        base_vm_label(host) if host.base_os and host.arch else (host.base_os or host.arch or "")
    )

    runtimes = _dedupe(list(guest.runtime))
    if not runtimes and inv and inv.runtime:
        runtimes = [inv.runtime.strip()]

    # Plain-language "what it does" for the curator-facing top summary; the analyst's verbatim
    # capability sentences stay in the behaviours table below for engineers.
    behaviours = _plain_behaviours(kb)[:_BEHAVIOUR_CAP]

    seen_eps: set[str] = set()
    endpoints: list[tuple[str, str]] = []
    for ep in kb.layers.network.endpoints:
        if ep.url in seen_eps:
            continue
        seen_eps.add(ep.url)
        endpoints.append((ep.url, ep.status or ""))
    endpoints_overflow = max(0, len(endpoints) - _ENDPOINT_CAP)
    endpoints = endpoints[:_ENDPOINT_CAP]

    # de-duped by question; an answered one is no longer an open question
    unknowns = list(
        {
            u.question.strip(): u
            for u in (inv.unknowns if inv else [])
            if u.status != "answered" and u.question.strip()
        }.values()
    )
    unknowns_overflow = max(0, len(unknowns) - _UNKNOWN_CAP)
    unknowns = unknowns[:_UNKNOWN_CAP]

    grounding = (inv.grounding if inv else None) or {}
    raw_halluc = grounding.get("citations_hallucinated")
    hallucinated = [str(c) for c in raw_halluc] if isinstance(raw_halluc, list) else []
    cv = grounding.get("citations_valid")
    citations_valid = cv if isinstance(cv, int) else None

    return ReportSummary(
        headline=headline,
        work_kind=kb.work_kind or "",
        host=host_line,
        runtimes=runtimes,
        behaviours=behaviours,
        endpoints=endpoints,
        endpoints_overflow=endpoints_overflow,
        peripherals=_dedupe(list(host.peripherals)),
        dependencies=len(guest.dependency_graph),
        confidence=str(kb.confidence or ""),
        complete=bool(inv.complete) if inv else False,
        partial=bool(inv.partial) if inv else False,
        unknowns=unknowns,
        unknowns_overflow=unknowns_overflow,
        hallucinated=hallucinated,
        citations_valid=citations_valid,
        verdict=kb.verdict or "",
        network_use=classify_network_use(kb).verdict,
        network_line=network_line(kb),
    )


# --- per-graph plain-language readings (shown beside each graph) --------------


def _host_of(endpoint_id: str) -> str:
    """A bare host for an endpoint id/url (for the graph reading) — best-effort, never raises."""
    raw = endpoint_id.split(":", 1)[-1] if endpoint_id.startswith("endpoint:") else endpoint_id
    try:
        host = urlsplit(raw if "//" in raw else f"//{raw}").netloc or raw
    except ValueError:
        host = raw
    return host.split("@")[-1].split(":")[0] or raw


def _endpoint_hosts(kb: IntakeReport) -> list[str]:
    """Distinct hosts the WORK's code fetches or opens (``network_use.fetched``). An address only
    named in text or metadata, commodity infrastructure, a namespace, or a bundled player's own URL
    is never 'the internet the work pulls data from' — and there is no fall-back to all endpoints
    when none qualifies: then the work has no network use."""
    return list(classify_network_use(kb).fetched)


def network_line(kb: IntakeReport) -> str:
    """One plain sentence on whether the work uses the internet, from ``network_use``."""
    use = classify_network_use(kb)
    opens = f"; it also links out to {', '.join(use.opened[:3])}" if use.opened else ""
    if use.verdict == "fetches":
        from autopsy.domain.phases.synthesis import fetch_clause  # synthesis -> summary (lazy)

        what = "; it ".join(
            c
            for c in (fetch_clause(kb, use.fetched) if use.fetched else "", computed_clause(use))
            if c
        )
        return f"Uses the internet: it {what}{opens}."
    if use.verdict == "opens" and not use.opened:
        return f"Uses the internet: it {computed_clause(use)}."
    if use.verdict == "opens":
        return (
            f"Uses the internet when the visitor follows its links: it opens pages on "
            f"{', '.join(use.opened[:3])} (nothing is fetched by itself)."
        )
    if use.verdict == "mentions-only":
        return (
            f"Does not fetch anything from the internet; web addresses only appear in its text or "
            f"metadata ({', '.join(use.mentioned[:3])})."
        )
    if kb.layers.network.endpoints:
        return (
            "Does not use the internet: every address found belongs to the runtime, a bundled "
            "player, or document/metadata boilerplate."
        )
    return "Does not use the internet: no network address was found."


def _has_hardware(kb: IntakeReport) -> str | None:
    """The first host peripheral, if the work drives physical hardware (else None)."""
    return kb.layers.host.peripherals[0] if kb.layers.host.peripherals else None


def _plain_behaviours(kb: IntakeReport) -> list[str]:
    """Plain-language, curator-facing phrases for what the work DOES — from structured signals.

    Derived from facts already in the manifest (network endpoints, hardware peripherals, media
    assets), NOT from the analyst's technical capability sentences (those stay, verbatim, in the
    behaviours table for engineers). No programming knowledge assumed."""
    phrases: list[str] = []
    use = classify_network_use(kb)
    if use.fetched:
        phrases.append(f"pulls data from the internet ({', '.join(use.fetched[:2])})")
    elif use.runtime_computed:
        phrases.append("reaches the internet at an address it computes while running")
    if use.opened:
        phrases.append(f"links out to web pages ({', '.join(use.opened[:2])})")
    hw = _has_hardware(kb)
    if hw:
        phrases.append(f"controls physical hardware through a direct cable connection ({hw})")
    if any(n.kind is BehaviorNodeKind.MEDIA_ASSET for n in kb.behavior_map.nodes):
        phrases.append("plays or displays media (images, sound or video)")
    return phrases


def run_graph_reading(kb: IntakeReport) -> str:
    """A plain-language reading of THIS structural map, written for a non-coder (curator).

    Deterministic (no fabrication): explains that the picture is the work's files and which file
    needs which, names the starting file if known, and says in plain words where the data comes from
    (the internet) and what it ends up controlling (hardware)."""
    real = [n for n in kb.run_graph.nodes if not n.id.startswith("__")]
    if not real:
        return ""
    entry = next((n for n in real if n.role is NodeRole.ENTRY), None)
    net = [n for n in real if n.role is NodeRole.NETWORK]

    out = [
        f"This map shows the {len(real)} files that make up the work and which file needs which — "
        "follow an arrow from a file to the other files it uses."
    ]
    if entry is not None:
        out.append(f"The work opens from {entry.label or entry.id.rsplit('/', 1)[-1]}.")
    else:
        out.append(
            "No single starting file could be identified with certainty, so the exact order the "
            "pieces load in is still uncertain."
        )
    tail = []
    if net and (hosts := _endpoint_hosts(kb)):
        tail.append(
            f"reaches out to the internet — mainly {', '.join(hosts[:2])}, most likely to fetch "
            "live or remote data"
        )
    elif net and (links := classify_network_use(kb).opened):
        tail.append(f"links out to web pages on {', '.join(links[:2])}")
    hw = _has_hardware(kb)
    if hw:
        tail.append(f"controls physical hardware through a direct cable connection ({hw})")
    if tail:
        out.append("It " + ", and ".join(tail) + ".")
    return " ".join(out)


def behavior_map_reading(kb: IntakeReport) -> str:
    """A plain-language reading of THIS behavior map — what the work DOES, for a non-coder."""
    bmap = kb.behavior_map
    if not bmap.nodes:
        return ""
    out = [
        "This map shows what the work actually does, laid over the files that make it up — an arrow "
        "points from a part of the work to what it uses."
    ]
    phrases = _plain_behaviours(kb)
    if phrases:
        out.append("In plain terms, it " + "; it ".join(phrases) + ".")
    if kb.layers.guest.runtime:
        out.append(f"It runs inside {kb.layers.guest.runtime[0]}.")
    return " ".join(out)


__all__ = [
    "ReportSummary",
    "behavior_map_reading",
    "build_report_summary",
    "network_line",
    "run_graph_reading",
]
