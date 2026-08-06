"""Parity gate for the JavaScript + HTML QUERY-FIRST codesem analyzers (feat/invocation-causality).

The ``web_behavior`` source-scanner (regex over HTML/JS text) was replaced by the query-first codesem
path: LOCATION in ``codesem/queries/{javascript,html}/*.scm`` (structural predicates only), DATAFLOW
in ``codesem/lang/js.py``. This test pins that the codesem path — the ``javascript``/``html`` analyzers
PLUS the generic ``causal`` pass, run BOTH directly and through :func:`facade.analyze_source` — carries
the same behaviours the scanner did on the same fixture, AND that the enrichment survives:

  * ``renders-content`` — the ``<title>`` + headings, verbatim;
  * ``interaction`` — the ``addEventListener`` + ``on*=`` events, in source order;
  * ``network-call`` — EVERY call (hosted OR relative) as a behaviour WITH its HTTP method + response
    gloss. This is the regression the review caught: a hosted call must NOT be dropped because causal
    owns its endpoint — causal owns the ENDPOINT node, this analyzer owns the call BEHAVIOUR (method +
    gloss). :func:`test_hosted_calls_keep_method_and_gloss` proves that division of labour directly.

:func:`test_live_parity_against_web_behavior` additionally diffs against the LIVE scanner while it is
still importable, and self-skips after the deletion.
"""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_source, causal_source
from autopsy.readers.codesem.lang.js import html_web, javascript_web

# ── fixture: fetch + XHR + addEventListener + <title> (the required shape), across HTML and JS ─────
FIX_HTML = b"""<!doctype html>
<html><head><title>Breaking the News</title></head>
<body>
<h1>Live Wire</h1>
<a href="page.html" onclick="fetch('http://tracker.example.net/hit')">next</a>
<script>
document.getElementById('composer').addEventListener('submit', function (e) {
  e.preventDefault();
  fetch("submit.php", { method: "POST", body: "x" })
    .then(function (r) { return r.text(); })
    .then(function (t) { document.getElementById('wire').innerHTML = t; })
    .catch(function () { document.title = "offline"; });
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "http://api.example.com/ingest");
  xhr.send();
});
</script>
</body></html>"""

FIX_JS = b"""
function boot() {
  fetch("http://api.example.com/state")
    .then(function (r) { return r.json(); })
    .then(function (d) { document.title = d.title; })
    .catch(function () { document.title = "offline"; });
  var xhr = new XMLHttpRequest();
  xhr.open("POST", "http://api.example.com/submit");
  xhr.send();
  var ws = new WebSocket("wss://live.example.com/feed");
  navigator.sendBeacon("http://beacon.example.org/hit", payload);
  $.ajax("http://api.example.com/j", { type: "DELETE" });
  document.body.onclick = boot;
}
document.addEventListener("keydown", boot);
"""

# ── golden: (mechanism, method, host, url) for every network-call behaviour the analyzer must emit ─
# NOTE these are BEHAVIOURS with method — the hosted ones (non-empty host) are exactly what the lossy
# dedup used to delete. Endpoints (causal) are asserted separately.
GOLDEN_JS_NET = {
    ("fetch", "GET", "api.example.com", "http://api.example.com/state"),
    ("XMLHttpRequest", "POST", "api.example.com", "http://api.example.com/submit"),
    ("WebSocket", "WS", "live.example.com", "wss://live.example.com/feed"),
    ("sendBeacon", "POST", "beacon.example.org", "http://beacon.example.org/hit"),
    ("jQuery.ajax", "DELETE", "api.example.com", "http://api.example.com/j"),  # NOT "AJAX"
}
GOLDEN_JS_EVENTS = ["click", "keydown"]

GOLDEN_HTML_NET = {
    ("fetch", "GET", "tracker.example.net", "http://tracker.example.net/hit"),
    ("fetch", "GET", "", "submit.php"),
    ("XMLHttpRequest", "POST", "api.example.com", "http://api.example.com/ingest"),
}
GOLDEN_HTML_EVENTS = ["click", "submit"]
GOLDEN_HTML_TITLE = "Breaking the News"
GOLDEN_HTML_HEADINGS = ["Live Wire"]


def _grammars_present() -> bool:
    return all(P.availability(lang)[0] for lang in ("javascript", "html"))


pytestmark = pytest.mark.skipif(
    not _grammars_present(), reason="tree-sitter javascript/html grammars not installed"
)


# ── projections over the codesem Findings ─────────────────────────────────────────────────────────
def _behaviors(findings: list, bk: str) -> list:
    return [f for f in findings if f.kind == "behavior" and f.detail.get("behavior_kind") == bk]


def _net(findings: list) -> set[tuple[str, str, str, str]]:
    """(mechanism, method, host, url) for every network-call BEHAVIOUR (hosted and relative alike)."""
    return {
        (
            str(f.detail["mechanism"]),
            str(f.detail["method"]),
            str(f.detail["host"]),
            str(f.detail["url"]),
        )
        for f in _behaviors(findings, "network-call")
    }


def _net_by_host(findings: list, host: str) -> list:
    return [f for f in _behaviors(findings, "network-call") if f.detail.get("host") == host]


def _endpoint_hosts(findings: list) -> set[str]:
    return {str(f.detail.get("host")) for f in findings if f.kind == "fetch-mechanism"}


def _events(findings: list) -> list[str]:
    inter = _behaviors(findings, "interaction")
    return list(inter[0].detail["events"]) if inter else []


def _rendered(findings: list) -> tuple[str, list[str]]:
    rc = _behaviors(findings, "renders-content")
    if not rc:
        return "", []
    return str(rc[0].detail["title"]), list(rc[0].detail["headings"])


# ── HTML parity ───────────────────────────────────────────────────────────────────────────────────
def test_html_renders_content() -> None:
    title, headings = _rendered(analyze_source("index.html", FIX_HTML))
    assert title == GOLDEN_HTML_TITLE
    assert headings == GOLDEN_HTML_HEADINGS


def test_html_interactions() -> None:
    assert _events(analyze_source("index.html", FIX_HTML)) == GOLDEN_HTML_EVENTS


def test_html_network_calls() -> None:
    assert _net(analyze_source("index.html", FIX_HTML)) >= GOLDEN_HTML_NET


def test_html_relative_fetch_gloss() -> None:
    submit = [
        f
        for f in _net_by_host(analyze_source("index.html", FIX_HTML), "")
        if f.detail.get("url") == "submit.php"
    ]
    assert submit, "the relative fetch to submit.php must be a network-call behaviour"
    gloss = str(submit[0].detail.get("gloss", ""))
    assert "reads text" in gloss
    assert "innerHTML" in gloss
    assert "failure fallback" in gloss and "offline" in gloss


# ── JS parity ─────────────────────────────────────────────────────────────────────────────────────
def test_js_network_calls() -> None:
    assert _net(analyze_source("app.js", FIX_JS)) >= GOLDEN_JS_NET


def test_js_interactions() -> None:
    assert _events(analyze_source("app.js", FIX_JS)) == GOLDEN_JS_EVENTS


# ── the regression the review caught: hosted call method + gloss must SURVIVE (not deduped away) ───
def test_hosted_calls_keep_method_and_gloss() -> None:
    """A hosted call is a BEHAVIOUR with method + gloss AND (separately) a causal ENDPOINT — the
    analyzer must not drop the behaviour just because causal owns the host endpoint."""
    out = analyze_source("app.js", FIX_JS)
    net = _net(out)

    # every hosted call in the golden survives as a behaviour WITH a concrete method
    for mech, method, host, url in GOLDEN_JS_NET:
        if not host:
            continue
        assert (mech, method, host, url) in net, f"hosted {mech} {method} {url} was dropped"

    # the hosted fetch keeps its full response gloss (not just the bare endpoint)
    fetch = [f for f in _net_by_host(out, "api.example.com") if f.detail["mechanism"] == "fetch"]
    assert fetch, "hosted fetch must be a network-call behaviour, not only an endpoint"
    gloss = str(fetch[0].detail.get("gloss", ""))
    assert "parses JSON" in gloss
    assert "document.title" in gloss
    assert "failure fallback" in gloss and "offline" in gloss

    # …and causal STILL owns the endpoint for the same host (division of labour intact). Endpoints for
    # ORIGINAL source come from the central causal pass (``causal_source``), not the behaviour analyzer.
    assert "api.example.com" in _endpoint_hosts(
        causal_source("app.js", FIX_JS, source_kind="original")
    )


def test_jquery_ajax_method_is_not_literal_ajax() -> None:
    """Method fidelity: $.ajax reads the ``type``/``method`` option (here DELETE), never "AJAX"."""
    ajax = [
        f
        for f in _behaviors(analyze_source("app.js", FIX_JS), "network-call")
        if f.detail["mechanism"] == "jQuery.ajax"
    ]
    assert ajax and ajax[0].detail["method"] == "DELETE"


def test_hosted_reaches_are_endpoints() -> None:
    # Endpoints for ORIGINAL source come from the central causal pass (``causal_source``), which the
    # pipeline's ``_causal_phase`` runs over original members — not the behaviour analyzer pass.
    hosts = {"live.example.com", "beacon.example.org", "api.example.com"}
    assert hosts <= _endpoint_hosts(causal_source("app.js", FIX_JS, source_kind="original"))


# ── analyzers called DIRECTLY reproduce the facade behaviours ─────────────────────────────────────
def _direct(lang: str, analyzer, member: str, data: bytes) -> list:
    parsed = P.parse(data, lang)
    assert parsed is not None
    return analyzer(parsed, member)


def _net_facts(facts: list) -> set[tuple[str, str, str, str]]:
    return {
        (
            str(f.detail["mechanism"]),
            str(f.detail["method"]),
            str(f.detail["host"]),
            str(f.detail["url"]),
        )
        for f in facts
        if f.detail.get("behavior_kind") == "network-call"
    }


def test_direct_analyzer_matches_facade_html() -> None:
    facts = _direct("html", html_web, "index.html", FIX_HTML)
    bks = {str(f.detail.get("behavior_kind")) for f in facts}
    assert {"renders-content", "interaction", "network-call"} <= bks
    assert _net_facts(facts) >= GOLDEN_HTML_NET
    inter = [f for f in facts if f.detail.get("behavior_kind") == "interaction"]
    assert inter and list(inter[0].detail["events"]) == GOLDEN_HTML_EVENTS


def test_direct_analyzer_matches_facade_js() -> None:
    facts = _direct("javascript", javascript_web, "app.js", FIX_JS)
    assert _net_facts(facts) >= GOLDEN_JS_NET


# ── live diff against the scanner it replaces (self-skips once web_behavior is deleted) ────────────
def test_live_parity_against_web_behavior(tmp_path) -> None:
    try:
        from autopsy.static.tools.web_behavior import web_behavior
    except ImportError:
        pytest.skip("web_behavior deleted — golden tests cover parity")

    from autopsy.domain.model import IntakeReport, SourceInfo

    ctx = IntakeReport(job_id="parity", source=SourceInfo(key="local", filename="fixture"))
    for name, data in (("index.html", FIX_HTML), ("app.js", FIX_JS)):
        path = tmp_path / name
        path.write_bytes(data)
        scanned = web_behavior(str(path), ctx)
        code_net = _net(analyze_source(name, data))
        code = analyze_source(name, data)
        for f in scanned:
            if f.detail.get("behavior_kind") != "network-call":
                continue
            # the scanner recorded $.ajax method as "AJAX"; codesem corrects it — compare on
            # (mechanism, host, url) and require codesem to reproduce the same call.
            match = [
                n
                for n in code_net
                if n[0] == f.detail["mechanism"]
                and n[2] == str(f.detail.get("host") or "")
                and n[3] == str(f.detail["url"])
            ]
            assert match, f"{name}: scanner net call {dict(f.detail)} not reproduced by codesem"
        scan_inter = [f for f in scanned if f.detail.get("behavior_kind") == "interaction"]
        if scan_inter:
            assert _events(code) == list(scan_inter[0].detail["events"])
        scan_rc = [f for f in scanned if f.detail.get("behavior_kind") == "renders-content"]
        if scan_rc:
            title, headings = _rendered(code)
            assert title == scan_rc[0].detail["title"]
            assert headings == list(scan_rc[0].detail["headings"])
