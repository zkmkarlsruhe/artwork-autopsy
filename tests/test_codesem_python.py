"""Tests for the Python tree-sitter behaviour analyzer + its causal wiring.

The QUERY-FIRST ``codesem/lang/python.py`` analyzer replaces the Python coverage of the regex scanner
``static.tools.script_behavior``. This is a BAKED-GOLDEN parity test (like ``test_codesem_lingo.py``):
the ``GOLDEN`` constant is the behaviour-category mix MEASURED from the old regex scanner on the
fixture below (recorded here so the test survives the scanner's later deletion), and the analyzer must
reproduce that category SET over BOTH façade entries — ``analyze_text`` (analyzers only) and
``causal_source`` (the unified post-decompile path the pipeline's ``_causal_phase`` runs).

DIVISION OF LABOUR: the generic ``causal`` pass owns the URL-LITERAL ENDPOINT (it emits the
``fetch-mechanism`` node); this analyzer owns the network-call BEHAVIOUR and NEVER emits a
``fetch-mechanism`` — a hosted call is not a duplicate, both co-exist.

When the Python grammar is absent (the slim check env installs no grammars) every test SKIPS — the
same degradation contract as the rest of the code-semantics layer.
"""

from __future__ import annotations

import os
import tempfile
from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("python")[0],
    reason="tree-sitter Python grammar not installed (regex fallback)",
)

MEMBER = "recovered/backend.py"

#: A realistic decompiled/recovered net.art Python backend exercising EVERY behaviour category: a
#: network client (requests/urllib/http.client/httpx/socket), shell-out (os.*/subprocess.*), a fork
#: BOMB (fork inside a loop), input (argv/STDIN/CGI), and file-I/O. Faithful to the runme.org / net.art
#: corpus the scanner was written for.
SRC = '''#!/usr/bin/env python
"""A net.art CGI backend (recovered)."""
import os, sys, subprocess, socket, requests, urllib.request, http.client, cgi, io, httpx


def fetch():
    r = requests.get("http://api.example.com/data.json")
    requests.post("http://api.example.com/log", data=r.text)
    urllib.request.urlopen("http://mirror.example.org/list.txt")
    conn = http.client.HTTPConnection("legacy.example.net")
    httpx.get("http://cdn.example.com/asset")
    s = socket.socket()
    socket.create_connection(("relay.example.com", 6667))


def run_tools():
    os.system("rm -rf /tmp/cache")
    subprocess.run(["./deploy.sh", "--now"])
    subprocess.Popen("cleanup.py --all")
    os.popen("cat /etc/hostname")
    os.execv("/bin/sh", ["sh"])


def spawn():
    while True:
        os.fork()


def read_input():
    args = sys.argv
    name = input("name? ")
    form = cgi.FieldStorage()
    q = param("query")


def files():
    f = open("state.dat", "w")
    os.open("/var/run/x", 0)
    io.open("cfg.ini")
'''

#: BAKED GOLDEN — the ``behavior_kind`` Counter MEASURED from the old regex scanner
#: (``static.tools.script_behavior``) on :data:`SRC`, recorded so the test outlives the scanner. The
#: analyzer reproduces this CATEGORY SET (the counts differ by design — the scanner counts one
#: network-call per unique host and mis-fires ``shells-out`` on the bare word ``spawn``; the analyzer
#: counts one behaviour per real call site).
GOLDEN: dict[str, int] = {
    "network-call": 3,
    "shells-out": 6,
    "process-control": 1,
    "input": 1,
    "file-io": 1,
}

_CATEGORIES = set(GOLDEN)


def test_golden_is_the_old_scanner_measurement() -> None:
    """Re-measure the old regex scanner on :data:`SRC` (while it still exists) and confirm the baked
    GOLDEN. Skips gracefully once ``script_behavior`` is deleted — the constant is what survives."""
    try:
        from autopsy.domain.model import IntakeReport, SourceInfo
        from autopsy.static.tools.script_behavior import script_behavior
    except Exception:
        pytest.skip("script_behavior removed — GOLDEN constant is now the baked reference")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "backend.py")
        with open(path, "w") as fh:
            fh.write(SRC)
        ctx = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
        findings = script_behavior(path, ctx)
    measured = Counter(
        f.detail.get("behavior_kind") for f in findings if f.detail.get("behavior_kind")
    )
    assert dict(measured) == GOLDEN


# ── behaviour parity (the query-first analyzers) ───────────────────────────────────────────────────
def _behaviors(findings: list) -> Counter:
    """``Counter`` of ``behavior_kind`` over the Python categories only (excludes the generic causal
    pass's own facts — a ``fetch-mechanism`` endpoint is ``kind='fetch-mechanism'``, not behavior)."""
    return Counter(
        f.detail.get("behavior_kind", "")
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") in _CATEGORIES
    )


def _unified(src: str, member: str = MEMBER) -> list:
    """The REAL post-decompile path: ``causal_source`` over a decompiled member runs the per-language
    BEHAVIOUR analyzers AND the causal ENDPOINT pass, with provenance stamped."""
    return causal_source(member, src.encode(), source_kind="decompiled")


def _details(findings: list, behavior_kind: str) -> list[dict]:
    return [
        dict(f.detail)
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


def test_category_set_matches_golden_over_both_facade_entries() -> None:
    """The analyzer reproduces the GOLDEN category SET, and the behaviour MIX is identical whether
    reached via ``analyze_text`` (analyzers only) or the unified ``causal_source`` decompiled path."""
    at = _behaviors(analyze_text(SRC, "python", MEMBER))
    cs = _behaviors(_unified(SRC))
    assert set(at) == _CATEGORIES
    assert dict(at) == dict(cs)  # one source of behaviours, both entries agree


def test_network_calls_mechanisms_and_host() -> None:
    """Every network client/verb becomes a ``network-call`` behaviour; a literal URL carries its host;
    a bare-host / computed target is kept (behaviour, not dropped)."""
    net = _details(_unified(SRC), "network-call")
    mechs = {d["mechanism"] for d in net}
    for m in (
        "requests.get",
        "requests.post",
        "urllib.request.urlopen",
        "http.client.HTTPConnection",
        "httpx.get",
        "socket.socket",
        "socket.create_connection",
    ):
        assert m in mechs, m
    hosts = {d.get("host") for d in net if d.get("host")}
    assert {"api.example.com", "mirror.example.org", "cdn.example.com"} <= hosts
    # a no-URL client is a behaviour with no host, NOT dropped
    assert any(d.get("mechanism") == "socket.socket" and not d.get("host") for d in net)


def test_causal_owns_endpoint_analyzer_owns_behaviour() -> None:
    """The split: the causal pass emits the URL ENDPOINT (``fetch-mechanism``) AND the analyzer emits
    the ``network-call`` behaviour — both co-exist, neither deduped. The analyzer NEVER emits a
    ``fetch-mechanism`` (that is causal's job)."""
    at = analyze_text(SRC, "python", MEMBER)
    assert not any(f.kind == "fetch-mechanism" for f in at)  # analyzer owns behaviour only
    cs = _unified(SRC)
    assert any(f.kind == "fetch-mechanism" for f in cs)  # causal endpoint co-exists
    assert any(
        f.kind == "behavior"
        and f.detail.get("behavior_kind") == "network-call"
        and f.detail.get("host") == "api.example.com"
        for f in cs
    )
    assert cs and all(f.detail.get("source_kind") == "decompiled" for f in cs)  # provenance rides


def test_shells_out_mechanisms_and_argv_script_ref() -> None:
    """``os.*`` / ``subprocess.*`` → ``shells-out``; a script-naming first token rides in ``ref`` /
    ``argv_script`` for the causal linker. The scanner's bare-word ``spawn`` false-positive is gone."""
    sh = _details(_unified(SRC), "shells-out")
    mechs = {d["mechanism"] for d in sh}
    for m in ("os.system", "subprocess.run", "subprocess.Popen", "os.popen", "os.execv"):
        assert m in mechs, m
    assert "spawn" not in mechs  # the old scanner mis-fired on `def spawn():`
    refs = {d.get("ref") for d in sh if d.get("ref")}
    assert "./deploy.sh" in refs
    assert "cleanup.py" in refs
    # ref and argv_script agree (the C# argv_script contract)
    for d in sh:
        if d.get("ref"):
            assert d["ref"] == d["argv_script"]


def test_process_control_is_a_fork_bomb() -> None:
    """``os.fork`` inside a loop → ``process-control`` flagged as a FORK BOMB (higher-severity note)."""
    pc = _details(_unified(SRC), "process-control")
    assert len(pc) == 1
    assert pc[0]["forkbomb"] is True
    assert "FORK BOMB" in next(
        f.summary
        for f in _unified(SRC)
        if getattr(f, "kind", "") == "behavior"
        and f.detail.get("behavior_kind") == "process-control"
    )


def test_fork_without_loop_is_not_a_bomb() -> None:
    """A bare ``os.fork()`` (no enclosing loop) is process-control but NOT a fork bomb."""
    src = "import os\nos.fork()\n"
    pc = _details(analyze_text(src, "python", MEMBER), "process-control")
    assert len(pc) == 1
    assert pc[0]["forkbomb"] is False


def test_input_and_file_io_presence() -> None:
    """``sys.argv``/``input``/CGI → one ``input`` fact listing the mechanisms; ``open``/``os.open``/
    ``io.open`` → one ``file-io`` fact."""
    out = _unified(SRC)
    inp = _details(out, "input")
    assert len(inp) == 1
    mechs = set(inp[0]["mechanisms"])
    assert "sys.argv" in mechs
    assert any("FieldStorage" in m for m in mechs)
    assert any(m in ("input()", "param()") for m in mechs)
    assert len(_details(out, "file-io")) == 1


def test_no_regex_predicate_in_queries() -> None:
    """Enforce the doctrine at the query level: no ``#match?`` (regex) predicate in any .scm file."""
    import pathlib

    qdir = pathlib.Path(P.__file__).parent / "queries" / "python"
    for scm in qdir.glob("*.scm"):
        assert "#match?" not in scm.read_text(), scm


def test_network_call_http_method_and_request_options() -> None:
    """Beyond-parity enrichment (#14): a verb-named client leaf IS the method (``requests.post`` →
    POST), ``request(METHOD,…)`` reads the verb off arg 0, and body/header kwargs ride in ``request``.
    A non-HTTP primitive (``urlopen`` / ``socket``) emits NO ``method`` (never guessed)."""
    src = (
        "import requests, urllib.request, socket\n"
        'requests.post("http://a.example/x", json={"k": 1}, headers={"h": "v"})\n'
        'requests.get("http://a.example/y")\n'
        'requests.request("PUT", "http://a.example/z")\n'
        'urllib.request.urlopen("http://a.example/u")\n'
        "socket.socket()\n"
    )
    by_mech = {
        d["mechanism"]: d for d in _details(analyze_text(src, "python", MEMBER), "network-call")
    }
    assert by_mech["requests.post"]["method"] == "POST"
    assert by_mech["requests.post"]["request"] == "sends a body; sets headers"
    assert by_mech["requests.get"]["method"] == "GET"
    assert by_mech["requests.request"]["method"] == "PUT"
    assert "method" not in by_mech["urllib.request.urlopen"]  # not a verb-named client
    assert "method" not in by_mech["socket.socket"]  # raw socket, no HTTP verb


def test_network_calls_are_per_call_site() -> None:
    """Two distinct call sites with the same mechanism + host each surface their own behaviour."""
    src = (
        'import requests\nrequests.get("http://a.example/x")\nrequests.get("http://a.example/x")\n'
    )
    net = _details(analyze_text(src, "python", MEMBER), "network-call")
    assert len([d for d in net if d["mechanism"] == "requests.get"]) == 2


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "python", MEMBER) == []
    assert analyze_text("   \n  \n", "python", MEMBER) == []
