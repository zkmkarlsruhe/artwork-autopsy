"""The conservator's "no network" outranks a network capability guessed from strings."""

from __future__ import annotations

from autopsy.domain.behavior import build_behavior_map
from autopsy.domain.context import context_findings
from autopsy.domain.model import Confidence, Finding, IntakeReport, JobContext, Layer, SourceInfo
from autopsy.domain.network_profile import human_network_denial


def _cap() -> Finding:
    return Finding(
        kind="dependency",
        layer=Layer.NETWORK,
        summary="player: network-active binary (native)",
        detail={
            "signal": "capability",
            "identified": "network operations (native primitives)",
            "reaches_network": True,
            "via": "content-scan net_probe",
        },
        evidence="net_probe",
        source_tool="content-scan",
        confidence=Confidence.MEDIUM,
    )


def test_denial_sentence_is_found():
    ctx = JobContext(network_notes="no IP network — MIDI over the serial port links the machines")
    assert human_network_denial(context_findings(ctx)).startswith("no IP network")
    assert (
        human_network_denial(context_findings(JobContext(network_notes="dead server at x.org")))
        == ""
    )


def test_guessed_capability_is_dropped_under_a_human_denial():
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings.append(_cap())
    ids = {n.id for n in build_behavior_map(kb).nodes}
    assert "capability:network operations (native primitives)" in ids
    kb.findings += context_findings(JobContext(network_notes="no IP network"))
    ids = {n.id for n in build_behavior_map(kb).nodes}
    assert not any(i.startswith(("capability:network", "endpoint:")) for i in ids)
