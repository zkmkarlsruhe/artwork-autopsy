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
from autopsy.domain.model import IntakeReport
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
    unknowns: list[str] = Field(default_factory=list)
    unknowns_overflow: int = 0
    hallucinated: list[str] = Field(default_factory=list)
    citations_valid: int | None = None
    verdict: str = ""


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

    host_line = host.base_os or ""
    if host.arch:
        host_line = f"{host_line} ({host.arch})" if host_line else host.arch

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

    unknowns = _dedupe(inv.unknowns) if inv else []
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


#: Endpoint origins that are runtime/toolchain noise, not something the artwork itself reaches for.
_NOISE_ORIGINS = frozenset({"runtime", "library", "installer"})


def _endpoint_hosts(kb: IntakeReport) -> list[str]:
    """Distinct hosts the ARTWORK reaches — runtime/library noise (e.g. a schema URL) dropped.

    The endpoints table still shows every address with its judged origin; the plain-language
    reading names only the ones that belong to the work, so a curator is not told the piece
    'pulls data from' a spec reference it merely mentions."""
    artwork = [
        ep
        for ep in kb.layers.network.endpoints
        if (getattr(ep, "origin", "") or "") not in _NOISE_ORIGINS
    ]
    hosts = _dedupe([_host_of(ep.url) for ep in (artwork or kb.layers.network.endpoints)])
    return hosts


def _has_hardware(kb: IntakeReport) -> str | None:
    """The first host peripheral, if the work drives physical hardware (else None)."""
    return kb.layers.host.peripherals[0] if kb.layers.host.peripherals else None


def _plain_behaviours(kb: IntakeReport) -> list[str]:
    """Plain-language, curator-facing phrases for what the work DOES — from structured signals.

    Derived from facts already in the manifest (network endpoints, hardware peripherals, media
    assets), NOT from the analyst's technical capability sentences (those stay, verbatim, in the
    behaviours table for engineers). No programming knowledge assumed."""
    phrases: list[str] = []
    hosts = _endpoint_hosts(kb)
    if hosts:
        where = f" ({', '.join(hosts[:2])})" if hosts else ""
        phrases.append(f"pulls data from the internet{where}")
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
    if net:
        hosts = _endpoint_hosts(kb)
        where = f" — mainly {', '.join(hosts[:2])}" if hosts else ""
        tail.append(f"reaches out to the internet{where}, most likely to fetch live or remote data")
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
    "run_graph_reading",
]
