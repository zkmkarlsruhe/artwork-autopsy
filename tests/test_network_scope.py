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
    eps += [
        NetworkEndpoint(url="http://other.example/x"),
        NetworkEndpoint(url="ftp://third.example"),
    ]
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


def test_prior_scope_decision_is_reused_without_re_asking() -> None:
    # A NEW attempt / analyst session: fresh kb (network_scope_required=False), but a durable decision
    # from a previous attempt exists. The gate must REUSE it and NOT re-ask the researcher.
    kb = _kb(30)
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return "should never be called"

    _network_scope_gate(
        kb, threshold=10, ask=ask, recall_scope=lambda: "focus on cluster.example only"
    )
    assert asked == []  # the durable decision short-circuits the ask
    assert kb.network_scope_required is True
    assert kb.network_scoped is True  # scoped from the recalled answer → analyst won't re-block
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["researcher_scope"] == "focus on cluster.example only"
    assert any("reusing the researcher's prior scoping decision" in t for t in kb.phase_trace)


def test_fresh_answer_is_persisted_for_the_next_attempt() -> None:
    # First time the gate fires with no prior decision: it asks, and PERSISTS the answer so a later
    # attempt/session reuses it instead of re-asking (the fix for the re-asking-across-sessions bug).
    kb = _kb(30)
    remembered: list[str] = []
    _network_scope_gate(
        kb,
        threshold=10,
        ask=lambda q: "pursue cluster.example, drop the rest",
        recall_scope=lambda: None,  # no durable decision yet
        remember_scope=remembered.append,
    )
    assert kb.network_scoped is True
    assert remembered == ["pursue cluster.example, drop the rest"]  # durably persisted


def test_empty_prior_decision_falls_through_to_the_ask() -> None:
    # A blank/whitespace durable value must not count as a decision — the gate still asks.
    kb = _kb(30)
    asked: list[str] = []
    _network_scope_gate(
        kb,
        threshold=10,
        ask=lambda q: asked.append(q) or "cluster.example",
        recall_scope=lambda: "   ",
    )
    assert asked  # blank prior ignored → the researcher was asked
    assert kb.network_scoped is True


def test_threshold_zero_disables_the_gate() -> None:
    kb = _kb(50)
    _network_scope_gate(kb, threshold=0, ask=None)
    assert kb.network_scope_required is False


def test_runtime_provisioning_endpoints_are_discounted_from_the_gate() -> None:
    # 3 artwork endpoints + 9 runtime Xtras URLs on the detected runtime's phone-home host. The
    # runtime download noise must NOT push the 3 real endpoints over the cap (the runtime-download-noise case).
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
    assert any("runtime/commodity discounted" in t for t in kb.phase_trace)


def test_commodity_endpoints_are_discounted_from_the_gate() -> None:
    # 3 artwork endpoints + 9 commodity-infra URLs (OS update / PKI / namespace). The universal
    # plumbing must NOT push the 3 real endpoints over the cap — same discount as runtime.
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    artwork = [
        NetworkEndpoint(url="http://4rl3.co/x"),
        NetworkEndpoint(url="http://images.google.com/images?q="),
        NetworkEndpoint(url="http://www.sounddogs.com/searchresults.asp"),
    ]
    commodity = [
        NetworkEndpoint(
            url=u,
            commodity="os-update — runtime auto-update host (updates the player, not artwork)",
        )
        for u in (
            "http://windowsupdate.microsoft.com/v9/1",
            "http://crl.microsoft.com/pki/a.crl",
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
            "http://download.windowsupdate.com/x",
            "http://ns.adobe.com/xap/1.0/",
            "http://ocsp.verisign.com/",
            "http://time.windows.com/",
            "http://ssl.google-analytics.com/ga.js",
            "http://javadl.oracle.com/webapps/download",
        )
    ]
    kb.layers.network.endpoints = artwork + commodity  # 12 > threshold 10, but only 3 are artwork
    _network_scope_gate(kb, threshold=10, ask=None)
    assert kb.network_scope_required is False  # 3 artwork endpoints within the cap → not gated
    assert len(kb.layers.network.endpoints) == 12  # extraction untouched — nothing dropped
    assert any("runtime/commodity discounted" in t for t in kb.phase_trace)


def test_gate_still_trips_on_artwork_endpoints_and_reports_the_discount() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = (
        [NetworkEndpoint(url=f"http://art{i}.example/p") for i in range(12)]
        + [
            NetworkEndpoint(url="http://cdn.rt.example/plugin", origin="runtime")
        ]  # origin-tagged too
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
