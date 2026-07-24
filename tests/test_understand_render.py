"""Understand-doc rendering — the researcher-facing narration must not double identity-defining
risk text (``property``/``note`` frequently carry the same or nested string)."""

from __future__ import annotations

from autopsy.domain.model import FidelityRisk, IntakeReport, Layer, SourceInfo
from autopsy.reason.understand import template_understand_doc


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))


def test_fidelity_risk_not_doubled_when_property_note_overlap() -> None:
    kb = _kb()
    kb.fidelity_risks = [
        # property NESTED in note → keep the fuller note, no "X: X …" doubling (the note/property-doubling case)
        FidelityRisk(
            layer=Layer.GUEST,
            property="frame-rate/tempo timing",
            note="frame-rate/tempo timing — runs too fast on modern CPUs (pacing IS the work)",
        ),
        # IDENTICAL → shown once
        FidelityRisk(layer=Layer.HOST, property="CRT-vs-LCD look", note="CRT-vs-LCD look"),
        # genuinely DISTINCT → joined with ": "
        FidelityRisk(layer=Layer.GUEST, property="needs TCP/IP", note="a working 68k TCP/IP stack"),
    ]
    risks = template_understand_doc(kb).risks

    nested = next(r for r in risks if "runs too fast" in r)
    assert nested.count("frame-rate/tempo timing") == 1, nested  # not repeated
    identical = next(r for r in risks if "CRT-vs-LCD look" in r)
    assert identical.count("CRT-vs-LCD look") == 1, identical
    assert any("needs TCP/IP: a working 68k TCP/IP stack" in r for r in risks), risks
