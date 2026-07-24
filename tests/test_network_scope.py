"""The network-scope HITL gate — above a threshold of DISTINCT endpoints the automated system stops
trying to judge them and hands scoping to the researcher (marc's rule: choosing which of hundreds of
mined URLs are artwork-essential is not an automated call). Extraction stays complete either way.
"""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, NetworkEndpoint, SourceInfo
from autopsy.domain.pipeline import _network_scope_gate, _network_scope_summary


def _runtime_known_endpoint(host: str) -> Finding:
    """A catalog known_endpoint finding — the detected runtime's own phone-home host (origin=runtime)."""
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"runtime phones home: {host}",
        detail={"url": host, "origin": "runtime", "module_id": "director"},
        evidence="runtime-module known_endpoints",
        source_tool="runtime-dispatch (catalog)",
    )


def _kb(n_endpoints: int) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    # a cluster on one host + a couple of stragglers → grouping is exercised
    eps = [NetworkEndpoint(url=f"http://cluster.example/~a/p{i}") for i in range(n_endpoints - 2)]
    eps += [NetworkEndpoint(url="http://other.example/x"), NetworkEndpoint(url="ftp://third.example")]
    kb.layers.network.endpoints = eps
    return kb


def test_under_threshold_does_not_gate() -> None:
    kb = _kb(8)
    _network_scope_gate(kb, threshold=10, ask=None)
    assert kb.network_scope_required is False
    assert not any(f.detail.get("signal") == "network-scope" for f in kb.findings)


def test_over_threshold_gates_and_flags_headless() -> None:
    kb = _kb(30)
    _network_scope_gate(kb, threshold=10, ask=None)  # headless: no researcher
    assert kb.network_scope_required is True
    assert kb.network_scoped is False  # never scoped headless → analyst won't auto-resolve
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["endpoint_count"] == 30
    assert flag.detail["host_count"] == 3
    assert any("researcher scoping required" in t for t in kb.phase_trace)
    # extraction is untouched — every endpoint still in the layer
    assert len(kb.layers.network.endpoints) == 30


def test_interactive_ask_records_researcher_scope() -> None:
    kb = _kb(30)
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return "focus on cluster.example only"

    _network_scope_gate(kb, threshold=10, ask=ask)
    assert kb.network_scope_required is True
    assert kb.network_scoped is True
    assert asked and "cluster.example" in asked[0]  # proper grouped summary was shown
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["researcher_scope"] == "focus on cluster.example only"


def test_gate_is_idempotent() -> None:
    kb = _kb(30)
    _network_scope_gate(kb, threshold=10, ask=None)
    _network_scope_gate(kb, threshold=10, ask=None)  # second call is a no-op
    assert sum(1 for f in kb.findings if f.detail.get("signal") == "network-scope") == 1


def test_threshold_zero_disables_the_gate() -> None:
    kb = _kb(50)
    _network_scope_gate(kb, threshold=0, ask=None)
    assert kb.network_scope_required is False


def test_runtime_provisioning_endpoints_are_discounted_from_the_gate() -> None:
    # 3 artwork endpoints + 9 runtime Xtras URLs on the detected runtime's phone-home host. The
    # runtime download noise must NOT push the 3 real endpoints over the cap (the Subfusion case).
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    artwork = [
        NetworkEndpoint(url="http://4rl3.co/x"),
        NetworkEndpoint(url="http://images.google.com/images?q="),
        NetworkEndpoint(url="http://www.sounddogs.com/searchresults.asp"),
    ]
    xtras = [
        NetworkEndpoint(url=f"http://download.macromedia.com/pub/shockwave10.1/xtras/X{i}")
        for i in range(9)
    ]
    kb.layers.network.endpoints = artwork + xtras  # 12 > threshold 10, but only 3 are artwork
    kb.findings.append(_runtime_known_endpoint("download.macromedia.com"))
    _network_scope_gate(kb, threshold=10, ask=None)
    assert kb.network_scope_required is False  # 3 artwork endpoints are within the cap → not gated
    assert len(kb.layers.network.endpoints) == 12  # extraction untouched — nothing dropped
    assert any("runtime-provisioning discounted" in t for t in kb.phase_trace)


def test_gate_still_trips_on_artwork_endpoints_and_reports_the_discount() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = (
        [NetworkEndpoint(url=f"http://art{i}.example/p") for i in range(12)]
        + [NetworkEndpoint(url="http://cdn.rt.example/plugin", origin="runtime")]  # origin-tagged too
    )
    kb.findings.append(_runtime_known_endpoint("cdn.rt.example"))
    _network_scope_gate(kb, threshold=10, ask=None)
    assert kb.network_scope_required is True  # 12 artwork endpoints still exceed the cap
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["endpoint_count"] == 12  # the runtime one is NOT counted
    assert flag.detail["runtime_discounted"] == 1


def test_summary_groups_by_host_most_populous_first() -> None:
    kb = _kb(30)
    s = _network_scope_summary(kb.layers.network.endpoints)
    assert s["hosts"] == 3
    assert s["text"].splitlines()[0].strip().startswith("cluster.example")  # biggest cluster first
