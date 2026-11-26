"""Seed conservator intake context as HUMAN-authority Findings (DESIGN §9.1 / Authority.HUMAN).

PURE domain logic, framework-free (charter): turn a :class:`~autopsy.domain.model.JobContext` (the
Variable-Media intent capture dropped with the artwork) into HUMAN-authority ``Finding`` objects
tagged across the host / guest / network layers (DESIGN §1B), seeded into the KB BEFORE static-1.

Authority precedence (DESIGN §3 / §9.1): a HUMAN finding is a STRONG PRIOR — it owns what bytes
can't reveal (intent, hardware/CRT, a dead-server address, peripherals) — but a contradicting
DETERMINISTIC fact (a PE header) still wins. The deterministic tools run AFTER seeding, so a
byte-derivable fact naturally overrides a hint where they overlap (e.g. the entry point).

These findings also flow into the think model's priors automatically: the Reasoner digests the
whole KB (its findings included), so the context reaches Phase-2 planning with no extra wiring.
"""

from __future__ import annotations

from autopsy.domain.model import (
    Authority,
    Confidence,
    Finding,
    IntakeReport,
    JobContext,
    Layer,
)

#: Provenance tag on every seeded finding (so the KB shows the human source explicitly).
_SOURCE = "intake-context (conservator)"


def _human_finding(kind: str, layer: Layer, summary: str, detail: dict[str, object]) -> Finding:
    """One HUMAN-authority finding (DESIGN §9.1) — evidence names the conservator intake."""
    return Finding(
        kind=kind,
        layer=layer,
        summary=summary,
        detail=dict(detail),
        authority=Authority.HUMAN,
        evidence="conservator-supplied intake context",
        source_tool=_SOURCE,
        confidence=Confidence.MEDIUM,
    )


def context_findings(ctx: JobContext) -> list[Finding]:
    """Build the HUMAN-authority findings for a :class:`JobContext` (one per populated field).

    Returns ``[]`` for an empty context. Each finding is tagged with its conservation layer
    (DESIGN §1B): host (OS / peripherals), guest (runtime / year / intent), network (dead servers).
    """
    out: list[Finding] = []
    if ctx.is_empty():
        return out

    if ctx.host_os:
        out.append(
            _human_finding(
                "intended-host",
                Layer.HOST,
                f"intended host OS: {ctx.host_os}",
                {"host_os": ctx.host_os},
            )
        )
    if ctx.peripherals:
        out.append(
            _human_finding(
                "peripherals",
                Layer.HOST,
                f"required peripherals: {', '.join(ctx.peripherals)}",
                {"peripherals": list(ctx.peripherals)},
            )
        )
    if ctx.runtime:
        out.append(
            _human_finding(
                "intended-runtime",
                Layer.GUEST,
                f"intended runtime: {ctx.runtime}",
                {"runtime": ctx.runtime},
            )
        )
    if ctx.year:
        out.append(_human_finding("year", Layer.GUEST, f"year: {ctx.year}", {"year": ctx.year}))
    if ctx.artist or ctx.title:
        # Each field named: "work: <artist>" read an artist given without a title as the title.
        label = "; ".join(
            f"{k} {v!r}" if v else f"{k} not given"
            for k, v in (("title", ctx.title), ("artist", ctx.artist))
        )
        out.append(
            _human_finding(
                "provenance",
                Layer.GUEST,
                f"work identity: {label}",
                {"artist": ctx.artist, "title": ctx.title},
            )
        )
    if ctx.intended_behaviour:
        out.append(
            _human_finding(
                "intended-behaviour",
                Layer.GUEST,
                f"intended behaviour: {ctx.intended_behaviour}",
                {"intended_behaviour": ctx.intended_behaviour},
            )
        )
    if ctx.network_notes:
        out.append(
            _human_finding(
                "network-note",
                Layer.NETWORK,
                f"network note: {ctx.network_notes}",
                {"network_notes": ctx.network_notes},
            )
        )
    if ctx.text:
        out.append(
            _human_finding(
                "intake-note", Layer.GUEST, f"intake note: {ctx.text}", {"text": ctx.text}
            )
        )
    return out


def seed_context(kb: IntakeReport, ctx: JobContext) -> int:
    """Seed ``kb`` with the HUMAN-authority context findings + layer hints. Returns count seeded.

    Beyond the findings, this fills layer fields the bytes can't reveal as strong priors — the
    intended ``host.base_os``, peripherals, and any network note become an endpoint placeholder —
    so even a ``--no-llm`` run carries the human context into the manifest. Deterministic synthesis
    runs LATER and a byte-derivable fact overrides these where they overlap.
    """
    findings = context_findings(ctx)
    if not findings:
        return 0
    kb.findings.extend(findings)

    if ctx.host_os and kb.layers.host.base_os is None:
        kb.layers.host.base_os = ctx.host_os
    for p in ctx.peripherals:
        if p not in kb.layers.host.peripherals:
            kb.layers.host.peripherals.append(p)
    if ctx.runtime and ctx.runtime not in kb.layers.guest.runtime:
        kb.layers.guest.runtime.append(ctx.runtime)

    kb.phase_trace.append(
        f"intake-context: seeded {len(findings)} HUMAN-authority finding(s) "
        f"(host_os={ctx.host_os or '-'}, runtime={ctx.runtime or '-'}, year={ctx.year or '-'})"
    )
    return len(findings)


__all__ = ["context_findings", "seed_context"]
