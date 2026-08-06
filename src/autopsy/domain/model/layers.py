"""The three conservation layers (host/guest/network) + the fidelity-risk value object.

PURE pydantic, dumb data. NO framework imports (charter rule #4). Depends only on the shared
enums (``.enums``) and stdlib.

Grounded in DESIGN §1B / §6.1 (``layers``) — the organizing axis.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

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


class HostLayer(BaseModel):
    """Layer 1 — what it runs *on* (DESIGN §1B / §6.1)."""

    base_os: str | None = None
    arch: str | None = None
    display: str | None = Field(default=None, description="e.g. 'CRT-intended', 'LCD'.")
    resolution: str | None = None
    peripherals: list[str] = Field(default_factory=list)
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


class NetworkLayer(BaseModel):
    """Layer 3 — what it reaches out to (DESIGN §1B / §6.1)."""

    endpoints: list[NetworkEndpoint] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)


class Layers(BaseModel):
    """The host/guest/network bundle (DESIGN §1B — the organizing axis)."""

    host: HostLayer = Field(default_factory=HostLayer)
    guest: GuestLayer = Field(default_factory=GuestLayer)
    network: NetworkLayer = Field(default_factory=NetworkLayer)


# ---------------------------------------------------------------------------
# Fidelity risk (DESIGN §6.1, Part B #1)
# ---------------------------------------------------------------------------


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
