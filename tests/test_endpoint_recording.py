"""Incremental endpoint recording (the fix for the giant-final_result truncation): the analyst emits
each endpoint + its revival contract via ``record_endpoint`` as it goes, so a rich work's endpoint
list never has to fit in one ``final_result`` tool call (which 400s + truncates on capped models).
``_to_report``/``_partial_report`` compose the report from the recorded accumulator (merged with any
the model still inlines)."""

from __future__ import annotations

from autopsy.ai.investigate import (
    InvestigationDeps,
    _EndpointOut,
    _InvestigationOutput,
    _merged_endpoints,
    _partial_report,
    _to_report,
)
from autopsy.domain.model import IntakeReport, SourceInfo


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


def _urls(report) -> list[str]:
    return [f.detail["url"] for f in report.findings if f.kind == "dead-link"]


def test_merged_endpoints_dedups_recorded_wins() -> None:
    deps = InvestigationDeps(kb=_kb(), roots=[])
    deps.recorded_endpoints.append(
        _EndpointOut(value="http://a.example/", origin="artwork", revival="serve html")
    )
    out = _InvestigationOutput(
        endpoints=[
            _EndpointOut(value="http://a.example/", origin="unknown"),  # dup — recorded wins
            _EndpointOut(value="http://b.example/", origin="runtime"),  # inline-only, back-compat
        ]
    )
    merged = _merged_endpoints(out, deps)
    by_val = {e.value: e for e in merged}
    assert set(by_val) == {"http://a.example/", "http://b.example/"}
    assert by_val["http://a.example/"].origin == "artwork"  # the recorded one (has the contract)
    assert by_val["http://a.example/"].revival == "serve html"


def test_to_report_surfaces_recorded_endpoints_with_empty_final_list() -> None:
    """The truncation scenario: final_result carries NO endpoints (they'd overflow), yet the report
    still has them — from the record_endpoint accumulator."""
    deps = InvestigationDeps(kb=_kb(), roots=[])
    deps.recorded_endpoints.append(_EndpointOut(value="http://art.example/feed", origin="artwork"))
    out = _InvestigationOutput(what_it_is="a net.art piece", endpoints=[])  # empty final list
    report = _to_report(out, deps, steps=5, model_name="test")
    assert "http://art.example/feed" in _urls(report)


def test_partial_report_keeps_recorded_endpoints_on_death() -> None:
    """A truncation death still composes a report carrying the recorded endpoints (with contracts)."""
    deps = InvestigationDeps(kb=_kb(), roots=[])
    deps.recorded_endpoints.append(
        _EndpointOut(value="http://art.example/x", origin="artwork", revival="stub json")
    )
    report = _partial_report(deps, "ModelHTTPError: 400 tool_use_failed")
    assert "http://art.example/x" in _urls(report)
    assert report.partial is True


def test_partial_report_note_endpoints_deduped_against_recorded() -> None:
    """A value recorded via record_endpoint is not double-counted if it was also note_finding'd."""
    deps = InvestigationDeps(kb=_kb(), roots=[])
    deps.recorded_endpoints.append(_EndpointOut(value="http://dup.example/", origin="artwork"))
    deps.notes.append({"kind": "endpoint", "summary": "http://dup.example/", "citation": "u:x"})
    report = _partial_report(deps, "died")
    assert _urls(report).count("http://dup.example/") == 1
