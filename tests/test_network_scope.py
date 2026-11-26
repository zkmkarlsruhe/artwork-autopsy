"""The network-scope HITL gate — above a threshold of DISTINCT endpoints the automated system stops
trying to judge them and hands scoping to the researcher (marc's rule: choosing which of hundreds of
mined URLs are artwork-essential is not an automated call). Extraction stays complete either way.
"""

from __future__ import annotations

from autopsy.domain.model import Finding, IntakeReport, Layer, NetworkEndpoint, SourceInfo
from autopsy.domain.pipeline import _network_scope_gate, _network_scope_summary
from autopsy.domain.url_hygiene import endpoint_host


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


def _fetched(kb: IntakeReport) -> IntakeReport:
    """Mark every endpoint host as one the work's code FETCHES (a resolved loader call) — the gate
    counts only fetched hosts (``classify_network_use``)."""
    for host in dict.fromkeys(endpoint_host(e.url) for e in kb.layers.network.endpoints):
        kb.findings.append(
            Finding(
                kind="fetch-mechanism",
                layer=Layer.NETWORK,
                summary=f"loader call fetches {host}",
                detail={"url": f"http://{host}/"},
                evidence="e",
                source_tool="code-semantics",
            )
        )
    return kb


def _kb(n_endpoints: int) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    # many DISTINCT path shapes on one host + a couple of stragglers → host grouping is exercised
    # (alphabetic names: digit-only differences would collapse into ONE pattern cluster)
    eps = [
        NetworkEndpoint(url=f"http://cluster.example/~a/{chr(97 + i // 26)}{chr(97 + i % 26)}")
        for i in range(n_endpoints - 2)
    ]
    eps += [
        NetworkEndpoint(url="http://other.example/x"),
        NetworkEndpoint(url="ftp://third.example"),
    ]
    kb.layers.network.endpoints = eps
    return _fetched(kb)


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


def test_an_unknown_reply_is_traced_as_no_decision() -> None:
    """The web's "I don't know" answer is recorded, not reported as researcher guidance."""
    from autopsy.web.deps import DONT_KNOW

    kb = _kb(30)
    _network_scope_gate(kb, threshold=10, ask=lambda _q: DONT_KNOW)
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["researcher_scope_decided"] is False
    assert not any("provided scoping guidance" in t for t in kb.phase_trace)
    assert any("does not know" in t for t in kb.phase_trace)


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
    _fetched(kb)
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
    _fetched(kb)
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
    _fetched(kb)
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


def _grid_kb(cols: int, rows: int) -> IntakeReport:
    """A coordinate grid of pages on ONE host + one singleton — many URLs, two patterns."""
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://grid.example/map/coords/{x * 32 + 7}-{y * 32 + 7}.html")
        for x in range(cols)
        for y in range(rows)
    ] + [NetworkEndpoint(url="http://grid.example/index.html")]
    return _fetched(kb)


def test_single_pattern_grid_is_one_cluster_not_hundreds_of_decisions() -> None:
    kb = _grid_kb(30, 25)  # 750 grid pages + 1 page = 751 endpoints, 2 clusters
    asked: list[str] = []
    _network_scope_gate(kb, threshold=10, ask=lambda q: asked.append(q) or "x")
    assert asked == []  # 2 clusters ≤ 10 → no researcher question
    assert kb.network_scope_required is False
    rec = next(f for f in kb.findings if f.detail.get("signal") == "network-clusters")
    assert rec.detail["endpoint_count"] == 751
    assert rec.detail["cluster_count"] == 2
    top = rec.detail["clusters"][0]
    assert top["template"] == "grid.example/map/coords/{n}-{n}.html"
    assert top["count"] == 750
    assert top["examples"][0].startswith("http://grid.example/map/coords/")
    assert any("reduce to 2 host+path-pattern cluster(s)" in t for t in kb.phase_trace)
    assert len(kb.layers.network.endpoints) == 751  # extraction untouched
    _network_scope_gate(kb, threshold=10, ask=None)  # idempotent
    assert sum(1 for f in kb.findings if f.detail.get("signal") == "network-clusters") == 1


def test_gate_question_presents_clusters_not_raw_urls() -> None:
    # 12 hosts, each its own grid → 12 clusters > 10 → still asks, but the question lists templates.
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://h{h}.example/tile/{i}.png")
        for h in range(12)
        for i in range(9)
    ]
    asked: list[str] = []
    _fetched(kb)
    _network_scope_gate(kb, threshold=10, ask=lambda q: asked.append(q) or "h0 only")
    assert kb.network_scope_required is True
    assert "12 host+path-pattern cluster(s)" in asked[0]
    assert "h0.example/tile/{n}.png — 9 endpoint(s)" in asked[0]
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["cluster_count"] == 12
    assert flag.detail["endpoint_count"] == 108


def test_endpoint_template_abstracts_ids_keeps_host() -> None:
    from autopsy.domain.url_hygiene import endpoint_template

    assert endpoint_template("http://H.example/a/103-487.html") == "h.example/a/{n}-{n}.html"
    assert endpoint_template("https://h.example/o/deadbeef12/v2?id=7&q=") == (
        "h.example/o/{hex}/v{n}?id={v}&q={v}"
    )
    assert endpoint_template("http://h.example/u/550e8400-e29b-41d4-a716-446655440000") == (
        "h.example/u/{uuid}"
    )
    assert endpoint_template("bare.example") == "bare.example"
    assert endpoint_template("http://h.example/facade/page") == "h.example/facade/page"
    assert endpoint_template("http://a1.example/x") != endpoint_template("http://a2.example/x")


def test_network_layer_doc_renders_one_line_per_cluster() -> None:
    from autopsy.domain.kb import _network_md

    md = _network_md(_grid_kb(10, 10))
    rows = [ln for ln in md.splitlines() if ln.startswith("- ")]
    assert len(rows) == 2
    assert rows[0].startswith(
        "- grid.example/map/coords/{n}-{n}.html — 100 endpoints, e.g. http://"
    )


def test_report_judged_table_renders_one_row_per_cluster() -> None:
    from autopsy.domain.model import InvestigationReport
    from autopsy.report.report_html import _investigation_html

    kb = _grid_kb(10, 10)
    kb.layers.network.endpoints.append(NetworkEndpoint(url="http://grid.example/index.html"))
    kb.investigation = InvestigationReport(what_it_is="w", runtime="r")
    out = _investigation_html(kb)
    table = out.split("Network endpoints (judged)", 1)[1]
    assert table.count("<tr><td>") == 2  # 100 grid pages = 1 row; the repeated page counts once
    assert "<code>grid.example/map/coords/{n}-{n}.html</code> — 100 endpoints" in table


def test_endpoint_template_parses_query_and_path_structurally() -> None:
    from autopsy.domain.url_hygiene import endpoint_template

    # no explicit path: the query still defines the shape
    assert endpoint_template("http://h.example?foo=1") == "h.example?foo={v}"
    assert endpoint_template("http://h.example?foo=1") != endpoint_template(
        "http://h.example?bar=1"
    )
    # a slash inside a query value is not a path
    assert endpoint_template("http://h.example?next=/alpha") == endpoint_template(
        "http://h.example?next=/beta/gamma"
    )


def test_endpoint_template_keeps_the_service_port_and_non_web_scheme() -> None:
    from autopsy.domain.url_hygiene import endpoint_template

    # two listeners on one host are two services, not one URL pattern
    assert endpoint_template("http://h.example:8080/a/1") == "h.example:8080/a/{n}"
    assert endpoint_template("http://h.example:8080/a/1") != endpoint_template(
        "http://h.example:9000/a/2"
    )
    # the scheme's own default port is the same service as no port
    assert endpoint_template("http://h.example:80/a/1") == endpoint_template("http://h.example/a/2")
    assert endpoint_template("https://h.example:443/a/1") == endpoint_template(
        "http://h.example/a/2"
    )
    assert endpoint_template("ftp://h.example/a/1") == "ftp://h.example/a/{n}"
    assert endpoint_template("ftp://h.example:21/a/1") == "ftp://h.example/a/{n}"
    assert endpoint_template("http://h.example:bad/a/1") == "h.example/a/{n}"


def test_cluster_verdict_not_copied_across_ports() -> None:
    from autopsy.domain.graph import project

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://h.example:{port}/a/{i}")
        for port in (8080, 9000)
        for i in range(3)
    ]
    _network_scope_gate(_fetched(kb), threshold=4, ask=None)  # 6 endpoints > 4, 2 clusters ≤ 4
    assert any(f.detail.get("signal") == "network-clusters" for f in kb.findings)
    for e in kb.layers.network.endpoints:
        judged = e.url == "http://h.example:8080/a/0"
        kb.findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=e.url,
                detail={
                    "url": e.url,
                    **({"origin": "artwork", "transport": "raw_socket"} if judged else {}),
                },
                evidence="e",
                source_tool="t",
            )
        )
    project(kb)
    by_url = {e.url: e.origin for e in kb.layers.network.endpoints}
    assert by_url["http://h.example:8080/a/2"] == "artwork"  # same listener: carried
    assert by_url["http://h.example:9000/a/1"] == ""  # other listener: never judged


def _clustered_kb() -> IntakeReport:
    kb = _grid_kb(4, 4)
    _network_scope_gate(kb, threshold=10, ask=None)  # 17 endpoints, 2 clusters → network-clusters
    return kb


def test_projection_carries_a_cluster_verdict_onto_unjudged_members() -> None:
    from autopsy.domain.graph import project
    from autopsy.domain.runtime_graph import NodeRole

    kb = _clustered_kb()
    grid = [e.url for e in kb.layers.network.endpoints if "/coords/" in e.url]
    for url in grid:  # mined, unjudged
        kb.findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=url,
                detail={"url": url},
                evidence="strings",
                source_tool="t",
            )
        )
    # the representative is ALSO a graph node: its judged contract must reach the layer
    kb.run_graph.upsert(grid[0], NodeRole.NETWORK)
    kb.findings.append(
        Finding(
            kind="dead-link",
            layer=Layer.NETWORK,
            summary="judged",
            detail={"url": grid[0], "origin": "artwork", "transport": "raw_socket"},
            evidence="analyst",
            source_tool="investigate/x",
        )
    )
    project(kb)
    by_url = {e.url: e for e in kb.layers.network.endpoints}
    assert by_url[grid[0]].origin == "artwork"  # graph-node endpoint keeps the analyst's contract
    assert by_url[grid[0]].transport == "raw_socket"
    assert all(by_url[u].origin == "artwork" and by_url[u].transport == "raw_socket" for u in grid)


def test_cluster_verdict_not_propagated_without_cluster_mode() -> None:
    from autopsy.domain.graph import project

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    for i, origin in ((1, "artwork"), (2, "")):
        kb.findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary="x",
                detail={"url": f"http://h.example/p/{i}", "origin": origin},
                evidence="e",
                source_tool="t",
            )
        )
    project(kb)
    by_url = {e.url: e.origin for e in kb.layers.network.endpoints}
    assert by_url["http://h.example/p/2"] == ""  # the analyst judged each — no inference


def test_mandatory_review_shows_one_row_per_url_pattern_in_cluster_mode() -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads

    kb = _clustered_kb()
    lines = [
        {
            "source": "m.dir",
            "offset": i,
            "line": f'getNetText("http://grid.example/map/coords/{i}-7.html")',
        }
        for i in range(20)
    ] + [{"source": "m.dir", "offset": 99, "line": "netDone()"}]
    kb.findings.append(
        Finding(
            kind="network",
            layer=Layer.NETWORK,
            summary="net",
            detail={"mandate": "judge", "indicator_lines": lines, "indicator_total": 21},
            evidence="e",
            source_tool="t",
        )
    )
    leads = _deterministic_leads(kb)
    assert "NETWORK ENDPOINT CLUSTERS" in leads
    assert "→ 2 distinct (19 more on an already-shown URL pattern" in leads
    assert leads.count("getNetText(") == 1 and "netDone()" in leads


def test_cluster_verdict_ignores_unjudged_sentinels_and_needs_one_contract() -> None:
    from autopsy.domain.graph import project

    def _dl(url: str, **d: object) -> Finding:
        return Finding(
            kind="dead-link",
            layer=Layer.NETWORK,
            summary=url,
            detail={"url": url, **d},
            evidence="e",
            source_tool="t",
        )

    kb = _clustered_kb()
    grid = [e.url for e in kb.layers.network.endpoints if "/coords/" in e.url]
    kb.findings += (
        [
            _dl(grid[0], origin="artwork", transport="raw_socket"),
            _dl(grid[1], origin="observed-unjudged"),  # reconciliation sentinel, not a verdict
        ]
        + [_dl(u) for u in grid[2:]]
    )  # mined, unjudged
    project(kb)
    by_url = {e.url: e for e in kb.layers.network.endpoints}
    assert by_url[grid[1]].origin == "artwork" and by_url[grid[5]].transport == "raw_socket"

    kb = _clustered_kb()
    kb.findings += (
        [
            _dl(grid[0], origin="artwork", transport="raw_socket"),
            _dl(grid[1], origin="artwork", transport="proxy_aware"),  # conflicting contracts
        ]
        + [_dl(u) for u in grid[2:]]
    )
    project(kb)
    assert {e.url: e.origin for e in kb.layers.network.endpoints}[grid[2]] == ""


def test_mandatory_review_keeps_a_line_with_any_unseen_pattern() -> None:
    from autopsy.ai.investigate.leads import _deterministic_leads

    kb = _clustered_kb()
    lines = [
        {"source": "a", "offset": 1, "line": 'get("http://grid.example/map/coords/1-7.html")'},
        {
            "source": "a",
            "offset": 2,
            "line": 'get("http://grid.example/map/coords/2-7.html"); get("http://other.example/u")',
        },
    ]
    kb.findings.append(
        Finding(
            kind="network",
            layer=Layer.NETWORK,
            summary="net",
            detail={"mandate": "judge", "indicator_lines": lines},
            evidence="e",
            source_tool="t",
        )
    )
    assert "other.example/u" in _deterministic_leads(kb)


def _linked(url: str, ref: str) -> Finding:
    """A reader's sighting of ``url`` in the work's own page, with how the text uses it."""
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=url,
        detail={"url": url, "reference": ref, "member": "site/index.html"},
        evidence="e",
        source_tool="web-probe",
        target_path="site/index.html",
    )


def test_gate_counts_only_fetched_hosts_and_notes_opened_and_mentioned() -> None:
    # 12 fetched hosts (over the cap) + 15 opened links + 15 addresses only named in text: only the
    # 12 fetched ones are counted and asked about; the rest are recorded as not gated.
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    fetched = [NetworkEndpoint(url=f"http://f{i}.example/data") for i in range(12)]
    kb.layers.network.endpoints = fetched
    _fetched(kb)
    opened = [f"http://o{i}.example/home" for i in range(15)]
    mentioned = [f"http://m{i}.example/doc" for i in range(15)]
    kb.layers.network.endpoints += [NetworkEndpoint(url=u) for u in opened + mentioned]
    kb.findings += [_linked(u, "link") for u in opened]
    asked: list[str] = []
    _network_scope_gate(kb, threshold=10, ask=lambda q: asked.append(q) or "f0 only")
    assert kb.network_scope_required is True
    flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
    assert flag.detail["endpoint_count"] == 12 and flag.detail["host_count"] == 12
    assert len(flag.detail["opened_not_gated"]) == 15
    assert len(flag.detail["mentioned_not_gated"]) == 15
    assert "o0.example" not in asked[0] and "m0.example" not in asked[0]
    assert "f0.example" in asked[0]
    assert any(
        "15 opened link host(s) and 15 mentioned address host(s) not gated" in t
        for t in kb.phase_trace
    )
    assert kb.layers.network.network_use.verdict == "fetches"
    assert len(kb.layers.network.endpoints) == 42  # extraction untouched


def test_gate_does_not_fire_when_the_work_only_mentions_addresses() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url=f"http://m{i}.example/doc/{chr(97 + i)}") for i in range(40)
    ]
    asked: list[str] = []
    _network_scope_gate(kb, threshold=10, ask=lambda q: asked.append(q) or "x")
    assert asked == [] and kb.network_scope_required is False
    assert not any(f.source_tool == "network-scope-gate" for f in kb.findings)
    assert any("40 mentioned address host(s) not gated" in t for t in kb.phase_trace)


def test_mandatory_review_tags_lines_naming_only_mentioned_addresses() -> None:
    from autopsy.ai.investigate.leads import _NAMED_ONLY, _deterministic_leads

    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.network_use.mentioned = ["doc.example"]
    lines = [
        {"source": "Mod.pm", "offset": 1, "line": "e.g. http://doc.example/usage"},
        {"source": "a.ls", "offset": 2, "line": 'getNetText("http://live.example/q")'},
        # a net-op on a mentioned address is not "named only": no reader resolved the call
        {"source": "a.lasm", "offset": 4, "line": 'getNetText("http://doc.example/feed")'},
        {"source": "a.ls", "offset": 3, "line": "netDone()"},
    ]
    kb.findings.append(
        Finding(
            kind="network",
            layer=Layer.NETWORK,
            summary="net",
            detail={"mandate": "judge", "indicator_lines": lines, "indicator_total": 4},
            evidence="e",
            source_tool="t",
        )
    )
    rows = {ln.split(": ", 1)[1]: ln for ln in _deterministic_leads(kb).splitlines() if " @" in ln}
    assert rows["e.g. http://doc.example/usage" + _NAMED_ONLY]  # kept for review, tagged
    assert not any(k.endswith(_NAMED_ONLY) for k in rows if "doc.example/usage" not in k)
    assert len(rows) == 4


def test_undecided_scope_still_hands_the_analyst_one_address_per_cluster() -> None:
    """No reply, or a reply that only says the researcher does not know: the analyst must still
    review a bounded representative set (one per cluster) and record_endpoint each — not skip the
    network (the regression where an unanswered scope question left 0 endpoints recorded)."""
    from autopsy.ai.investigate.leads import _deterministic_leads

    for ask in (None, lambda q: "Unknown to the researcher. Answer from the contents only."):
        kb = _kb(30)
        _network_scope_gate(kb, threshold=10, ask=ask)
        leads = _deterministic_leads(kb)
        assert "BOUNDED REPRESENTATIVE SET" in leads and "record_endpoint" in leads
        assert "move on to the rest of the work" not in leads
        assert "http://other.example/x" in leads and "ftp://third.example" in leads
        flag = next(f for f in kb.findings if f.detail.get("signal") == "network-scope")
        assert len(flag.detail["representatives"]) == flag.detail["cluster_count"]


def test_undecided_scope_carries_a_representative_verdict_onto_its_cluster() -> None:
    """The undecided gate asks for one verdict per cluster; projection carries it to the rest."""
    from autopsy.domain.graph import project

    kb = _clustered_kb()
    for f in kb.findings:  # the same clusters, reached through the network-scope gate instead
        if f.detail.get("signal") == "network-clusters":
            f.detail["signal"] = "network-scope"
    grid = [e.url for e in kb.layers.network.endpoints if "/coords/" in e.url]
    for url in grid:
        kb.findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=url,
                detail={"url": url},
                evidence="strings",
                source_tool="t",
            )
        )
    kb.findings.append(
        Finding(
            kind="dead-link",
            layer=Layer.NETWORK,
            summary="judged",
            detail={"url": grid[0], "origin": "artwork", "transport": "http"},
            evidence="analyst",
            source_tool="investigate/x",
        )
    )
    project(kb)
    by_url = {e.url: e for e in kb.layers.network.endpoints}
    assert all(by_url[u].origin == "artwork" for u in grid)
