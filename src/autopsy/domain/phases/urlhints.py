"""ENDPOINT-ANNOTATION phases — advisory URL-identity hints + commodity-infra demotion (§P3).

Two zero-verdict passes that annotate mined network endpoints BEFORE the scope gate + analyst judge
them: :func:`_url_hint_phase` stamps a cheap advisory identity prior (``NetworkEndpoint.hint``), and
:func:`_commodity_endpoint_phase` stamps definitionally-universal infrastructure (OS/runtime update,
PKI, time-sync, XML/RDF namespace, telemetry) with a deterministic ``commodity`` note. Both DEMOTE,
never delete — the endpoint stays recorded in the layer.
"""

from __future__ import annotations

from autopsy.domain.commodity_endpoints import classify as classify_commodity_endpoint
from autopsy.domain.model import IntakeReport
from autopsy.domain.ports import Reasoner


async def _url_hint_phase(kb: IntakeReport, *, reasoner: Reasoner) -> int:
    """Stamp each mined network endpoint with a cheap ADVISORY identity hint (``reason.url_hints``)
    BEFORE the scope gate and the analyst judge it — a warm prior on what each URL is (namespace/spec,
    CDN/library, update/telemetry, plausible artwork backend …), so the expensive model spends its tool
    budget on the genuine backends instead of re-deriving well-known legacy URIs.

    STRICTLY advisory: it writes only ``NetworkEndpoint.hint``. It never sets ``origin``, never discounts
    the network-scope gate's count, never subtracts. Degrades: a reasoner without the seam (older stub)
    or any failure leaves the endpoints unhinted and the pipeline unchanged (charter guard)."""
    endpoints = kb.layers.network.endpoints
    if not endpoints:
        return 0
    hinter = getattr(
        reasoner, "hint_endpoints", None
    )  # duck-typed: stubs may not implement the seam
    if hinter is None:
        return 0
    urls = [e.url for e in endpoints if getattr(e, "url", "")]
    try:
        hints = await hinter(urls)
    except Exception as exc:  # the prior must never sink the pipeline
        kb.phase_trace.append(f"url-hints: skipped ({exc})")
        return 0
    if not isinstance(hints, dict) or not hints:
        return 0
    stamped = 0
    for e in endpoints:
        h = hints.get(getattr(e, "url", ""))
        if h and not e.hint:
            e.hint = str(h)
            stamped += 1
    if stamped:
        kb.phase_trace.append(
            f"url-hints: {stamped} endpoint(s) annotated with an advisory identity prior "
            "(a hint for the analyst — never a verdict, never subtracted)"
        )
    return stamped


def _commodity_endpoint_phase(kb: IntakeReport) -> int:
    """Stamp each mined endpoint that is DEFINITIONALLY-UNIVERSAL infrastructure (OS/runtime auto-update,
    PKI revocation, time-sync, XML/RDF namespace, telemetry) with a deterministic ``commodity`` note
    (``domain.commodity_endpoints``). DETERMINISTIC + corpus-independent — the same classification for
    every work, not a per-artwork deny-list (see that module's charter note).

    DEMOTE, never delete: the endpoint stays in the layer (recorded for the conservator); the stamp only
    lets the network-scope gate DISCOUNT it from the threshold count so a handful of update/namespace URLs
    cannot push the one genuine backend past the auto-eval cap. Pure/deterministic — never raises."""
    endpoints = kb.layers.network.endpoints
    if not endpoints:
        return 0
    stamped = 0
    for e in endpoints:
        if getattr(e, "commodity", ""):
            continue
        note = classify_commodity_endpoint(getattr(e, "url", ""))
        if note:
            e.commodity = note
            stamped += 1
    if stamped:
        kb.phase_trace.append(
            f"commodity-endpoints: {stamped} universal-infra endpoint(s) demoted "
            "(recorded, discounted from the network-scope count — never deleted)"
        )
    return stamped
