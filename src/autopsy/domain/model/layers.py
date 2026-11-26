"""The three conservation layers (host/guest/network) + the fidelity-risk value object.

PURE pydantic, dumb data. NO framework imports (charter rule #4). Depends only on the shared
enums (``.enums``) and stdlib.

Grounded in DESIGN §1B / §6.1 (``layers``) — the organizing axis.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from autopsy.domain.model.enums import Layer

# ---------------------------------------------------------------------------
# The three conservation layers (DESIGN §6.1 ``layers``)
# ---------------------------------------------------------------------------


class Dependency(BaseModel):
    """One edge of the dependency graph (DESIGN §6.1 guest.dependency_graph)."""

    from_: str = Field(alias="from", description="The depending member, e.g. 'PLAY.exe'.")
    needs: list[str] = Field(default_factory=list, description="Required libs/runtimes.")
    status: str = Field(
        default="open",
        description="'closed' = all resolved; 'open' = unresolved; 'requires-execution'.",
    )
    evidence: str = ""

    model_config = ConfigDict(populate_by_name=True)


class HostRequirement(BaseModel):
    """One machine setting the work's own files declare (a stage size, a memory partition, a
    volume name), with where it was read — the runbook prints it, a technician sets it."""

    property: str = Field(
        description="resolution | colour depth | memory | os | software | ram | volume name"
    )
    value: str
    source: str = Field(
        description="Where it was read, e.g. 'Director movie config: 466 of 467 movies'."
    )


class HostLayer(BaseModel):
    """Layer 1 — what it runs *on* (DESIGN §1B / §6.1)."""

    base_os: str | None = None
    arch: str | None = None
    display: str | None = Field(default=None, description="e.g. 'CRT-intended', 'LCD'.")
    resolution: str | None = None
    peripherals: list[str] = Field(default_factory=list)
    requirements: list[HostRequirement] = Field(
        default_factory=list,
        description="Display / memory / OS / software / volume-name settings read from the work's "
        "own files, each with its source (projection re-derives them every round).",
    )
    base_vm_rationale: str | None = Field(
        default=None,
        description="Why this base-VM class (projected from runtime/host evidence — DESIGN §6.3).",
    )


class GuestLayer(BaseModel):
    """Layer 2 — what the work *is* + how it launches (DESIGN §1B / §6.1)."""

    runtime: list[str] = Field(default_factory=list)
    entry_point: str | None = Field(default=None, description="Path mirror of the EntryPoint.")
    dependency_graph: list[Dependency] = Field(default_factory=list)


class NetworkEndpoint(BaseModel):
    """One backend/URL the work reaches out to — likely dead (DESIGN §6.1 network.endpoints)."""

    url: str
    status: str = Field(default="likely-dead", description="e.g. 'likely-dead', 'live'.")
    handling: str = Field(
        default="proxy/serve-from-archive",
        description="Conservation move: proxy / stub / serve-from-archive.",
    )
    origin: str = Field(
        default="",
        description="Judged origin: artwork / runtime / library / installer / constructed / ''.",
    )
    hint: str = Field(
        default="",
        description="ADVISORY cheap-LLM prior on what this URL likely is (e.g. 'namespace/spec — XMP "
        "metadata namespace, not a live call'). A signal that biases the analyst's judgement; it never "
        "sets origin, discounts the scope gate, or subtracts. Empty when no hint model ran.",
    )
    commodity: str = Field(
        default="",
        description="DETERMINISTIC universal-infra classification (e.g. 'os-update — runtime auto-update "
        "host'). Set by domain.commodity_endpoints for definitionally-universal plumbing (OS update, PKI "
        "revocation, time-sync, XML/RDF namespace, telemetry). DEMOTES not deletes: the endpoint is still "
        "recorded, but discounted from the network-scope gate's count. Empty for artwork-candidate URLs.",
    )
    transport: str = Field(
        default="",
        description="raw_socket | proxy_aware — how the work reaches it (run-mode driven, not format).",
    )
    target_date: str = Field(
        default="",
        description="Era to serve (YYYYMMDD/YYYY) — archive-date > human year > authoring era.",
    )
    wildcard_dns: bool = Field(
        default=False,
        description="Host is user/constructed → needs a DNS wildcard to catch the dead name.",
    )
    clean_content: bool = Field(
        default=False, description="Work parses RAW bytes → the proxy must not inject a header bar."
    )


class NetworkUse(BaseModel):
    """Does the WORK use the internet? Derived from the endpoints and the evidence behind them.

    ``fetches``: the work's code fetches or opens at least one address (a network API / URL loader
    finding names its host, the address is a literal in the work's source code, or the analyst
    judged it an artwork endpoint with a request method).
    The text the address sits in decides too: an embedding/loading attribute, CSS ``url()``, a meta
    refresh or a script fetch is a fetch (the runtime loads it by itself).
    ``opens``: no fetch, but the work links out — a hyperlink / ``window.open`` the user follows.
    ``mentions-only``: addresses only appear in text, documents or metadata the work carries.
    ``none``: every address is commodity infrastructure, a namespace/DTD, runtime provisioning, or
    belongs to a bundled player/runtime (``components``) — the work itself does not network.

    A network operation in the work's own code whose address is COMPUTED AT RUN TIME (a Lingo
    ``getNetText(base & input)`` the code-semantics readers parsed, with no literal) makes
    ``fetches`` (or ``opens`` when every such operation only navigates) even with no host listed:
    ``runtime_computed`` names those operations. No literal address is not "no internet"."""

    verdict: Literal["none", "mentions-only", "opens", "fetches"] = "none"
    fetched: list[str] = Field(default_factory=list, description="Hosts the work's code reaches.")
    opened: list[str] = Field(
        default_factory=list, description="Hosts the work links out to (opened on click)."
    )
    mentioned: list[str] = Field(
        default_factory=list, description="Hosts only named in text/metadata, never fetched."
    )
    installed: list[str] = Field(
        default_factory=list,
        description="Hosts a plug-in is installed from (pluginspage / installer package), never "
        "fetched by the work.",
    )
    local: list[str] = Field(
        default_factory=list,
        description="Addresses of the machine itself (0.0.0.0 / localhost / loopback): a local "
        "server or loopback channel, not the internet.",
    )
    components: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Bundled player/runtime component -> the hosts found only inside it.",
    )
    runtime_computed: list[str] = Field(
        default_factory=list,
        description="Network operations in the work's own code whose address is computed at run "
        "time (no literal host) — 'getNetText in Script 2'.",
    )
    evidence: list[str] = Field(default_factory=list, description="Why each host is classed so.")


class NetworkLayer(BaseModel):
    """Layer 3 — what it reaches out to (DESIGN §1B / §6.1)."""

    endpoints: list[NetworkEndpoint] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    network_use: NetworkUse = Field(default_factory=NetworkUse)


class Layers(BaseModel):
    """The host/guest/network bundle (DESIGN §1B — the organizing axis)."""

    host: HostLayer = Field(default_factory=HostLayer)
    guest: GuestLayer = Field(default_factory=GuestLayer)
    network: NetworkLayer = Field(default_factory=NetworkLayer)


# ---------------------------------------------------------------------------
# Fidelity risk (DESIGN §6.1, Part B #1)
# ---------------------------------------------------------------------------


#: Where a fidelity risk comes from → the label it renders with (runbook, kb, understand digest).
#: ``observed`` (measured in this work's bytes) renders unlabelled; the other two never as fact.
RISK_BASIS_LABEL: dict[str, str] = {
    "template": "[runtime-module template, not observed in this work]",
    "inferred": "[inferred from a heuristic, not observed in this work]",
}


def risk_basis_label(basis: str) -> str:
    """``'label '`` for a non-observed risk basis, ``''`` for an observed one."""
    label = RISK_BASIS_LABEL.get(basis, "")
    return f"{label} " if label else ""


class FidelityRisk(BaseModel):
    """First-class (DESIGN §6.1, Part B #1): an EXPERIENTIAL property that, if reproduced wrong,
    makes it a *different work* — timing/frame-rate (guest), CRT-vs-LCD look (host), latency,
    network behavior. Each gets a runbook check; ``verify_in_rvmc`` is run-and-observe downstream.
    """

    layer: Layer
    property: str = Field(description="e.g. 'frame-rate/timing', 'display (CRT vs LCD)'.")
    note: str
    verify_in_rvmc: bool = True
    evidence: str = ""
    basis: Literal["observed", "inferred", "template"] = Field(
        default="observed",
        description="observed = measured in this work; inferred = a heuristic over its evidence "
        "(an import, a file name) or an analyst's flag; template = a runtime module's catalog "
        "note for the runtime FAMILY. Only observed renders as a fact about the work.",
    )

    @model_validator(mode="before")
    @classmethod
    def _legacy_basis(cls, data: object) -> object:
        """A manifest written before ``basis`` existed: a catalog note is still recognisable by
        the evidence the dispatcher always wrote (``runtime-module <id> fidelity_notes``)."""
        if isinstance(data, dict) and "basis" not in data:
            ev = str(data.get("evidence") or "")
            if ev.startswith("runtime-module ") and ev.endswith(" fidelity_notes"):
                return {**data, "basis": "template"}
        return data
