"""Tests for the Lua (``.lua``) query-first code-semantics analyzers.

Lua is a first-class source language a net.art / runme.org work ships (a bare crawler, a socket
piece, a launcher). ``tree-sitter-language-pack`` ships the Lua grammar; when it is absent (the slim
check env installs no grammars) every test here SKIPS — the same degradation contract as the rest of
the code-semantics layer.

The fixture is hand-written but faithful to real Lua idioms: ``require("socket")`` / luasocket
``http.request`` / ``socket.connect``, ``os.execute``/``io.popen`` shell-outs (one running ``curl`` at
a URL, one running a ``.sh`` script), ``io.open``/``io.lines``/``os.remove`` file-IO, and
``arg``/``io.read``/``io.stdin`` input.

Two façade entries are exercised: ``analyze_text`` (the per-language BEHAVIOUR analyzers ONLY, over
in-memory source) and ``causal_source`` (the UNIFIED post-decompile pass ``_causal_phase`` runs — for a
decompiled tree it produces BOTH the behaviours AND the causal ENDPOINTS, stamped with provenance).
The behaviour mix must match across both.

PARITY WITH THE OLD REGEX SCANNER (``static/tools/script_behavior.py``, measured before this port):
:data:`GOLDEN_OLD_SCANNER_MIX` is the exact ``Counter`` the deleted-in-spirit Lua path produced on
this fixture. The new analyzer is QUERY-FIRST and BEHAVIOUR-per-call, so it is strictly richer:

  * ``shells-out`` and ``file-io`` reproduce the old counts EXACTLY (2 and 1).
  * ``network-call`` is a SUPERSET: the old scanner deduped by URL host (2, from a whole-file URL
    scan); the behaviour analyzer names EVERY network primitive (``require``/``socket.*``/
    ``http.request``) plus the ``curl`` shell-out — but the load-bearing HOSTS (feed + cache) are all
    reproduced, and causal still owns the endpoint node.
  * ``input`` is NEW Lua coverage (the old Perl/Python-oriented regex had no ``arg``/``io.read``
    patterns, so it detected 0 — nothing was faked to hit it).
  * ``process-control`` is genuinely EMPTY for Lua — no native fork/exec primitive (spawning is
    ``shells-out``); the old scanner produced none either.
"""

from __future__ import annotations

from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("lua")[0],
    reason="tree-sitter Lua grammar not installed",
)

LUA_SRC = """#!/usr/bin/lua
-- teleharvest.lua — a net.art crawler piece
local socket = require("socket")
local http = require("socket.http")

function fetch_feed()
  local body, code = http.request("http://feed.example.org/live.txt")
  local conn = socket.connect("mirror.example.net", 8080)
  return body
end

function scrape()
  os.execute("curl -s http://cache.example.com/seed.txt")
  local pipe = io.popen("./harvest.sh --deep")
  return pipe:read("*a")
end

function archive(txt)
  local fh = io.open("/var/lib/piece/state.json", "w")
  fh:write(txt)
  os.remove("/var/lib/piece/prev.json")
  for row in io.lines("playlist.m3u") do print(row) end
end

function run()
  local target = arg[1]
  local line = io.stdin:read("*l")
  local reply = io.read("*l")
  archive(reply)
end
"""

MEMBER = "piece/teleharvest.lua"

#: The old ``script_behavior`` regex scanner's exact ``Counter(detail['behavior_kind'])`` on
#: :data:`LUA_SRC` (measured before this port; +2 ``fetch-mechanism`` findings which carry no
#: ``behavior_kind``). Baked as the parity data point.
GOLDEN_OLD_SCANNER_MIX: dict[str, int] = {"network-call": 2, "shells-out": 2, "file-io": 1}

#: The behaviour mix the query-first analyzers extract from :data:`LUA_SRC` — reproduced identically
#: over BOTH façade entries. Richer than the old scanner (see the module docstring): every network
#: primitive + the curl shell-out is a ``network-call``, and Lua input is newly covered.
GOLDEN_BEHAVIOR_MIX: dict[str, int] = {
    "network-call": 5,
    "shells-out": 2,
    "input": 1,
    "file-io": 1,
}


def _behaviors(findings: list) -> Counter:
    """``Counter`` of ``behavior_kind`` over the Lua behaviour categories only."""
    return Counter(
        f.detail.get("behavior_kind", "")
        for f in findings
        if getattr(f, "kind", "") == "behavior"
        and f.detail.get("behavior_kind") in GOLDEN_BEHAVIOR_MIX
    )


def _summaries(findings: list, behavior_kind: str) -> set[str]:
    return {
        f.summary
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    }


def _refs(findings: list, behavior_kind: str) -> set[str]:
    return {
        str(f.detail.get("ref", ""))
        for f in findings
        if getattr(f, "kind", "") == "behavior"
        and f.detail.get("behavior_kind") == behavior_kind
        and f.detail.get("ref")
    }


def _hosts(findings: list) -> set[str]:
    return {str(f.detail.get("host")) for f in findings if f.detail.get("host")}


def _unified(src: str, member: str = MEMBER) -> list:
    """Drive the REAL post-decompile path: ``causal_source`` over a decompiled member runs the
    per-language BEHAVIOUR analyzers AND the causal ENDPOINT pass, with provenance stamped."""
    return causal_source(member, src.encode(), source_kind="decompiled")


# ── grammar-level ──────────────────────────────────────────────────────────────────────────────────
def test_grammar_parses_without_error_nodes() -> None:
    parsed = P.parse(LUA_SRC.encode(), "lua")
    assert parsed is not None
    assert not parsed.tree.root_node.has_error


def test_callee_and_argument_node_shapes() -> None:
    """The shapes the queries rely on: ``function_call`` with ``name``/``arguments`` fields, a
    ``dot_index_expression`` callee (``table``/``field``), and ``bracket_index_expression`` for
    ``arg[n]``. Guards against a grammar bump silently changing node kinds under the queries."""
    parsed = P.parse(LUA_SRC.encode(), "lua")
    assert parsed is not None
    calls = P.descendants(parsed.root, {"function_call"})
    assert calls, "no function_call nodes"
    sample = calls[0]
    assert sample.child_by_field_name("name") is not None
    assert sample.child_by_field_name("arguments") is not None
    dot = P.descendants(parsed.root, {"dot_index_expression"})[0]
    assert dot.child_by_field_name("table") is not None
    assert dot.child_by_field_name("field") is not None
    assert P.descendants(parsed.root, {"bracket_index_expression"}), "no arg[n] shape"


# ── behaviour parity (the query-first analyzers) ────────────────────────────────────────────────────
def test_behavior_mix_matches_over_both_facade_entries() -> None:
    """The behaviour mix is identical whether reached via ``analyze_text`` (analyzers only) or the
    unified ``causal_source`` decompiled path — the analyzers are the one source of behaviours."""
    assert dict(_behaviors(analyze_text(LUA_SRC, "lua", MEMBER))) == GOLDEN_BEHAVIOR_MIX
    assert dict(_behaviors(_unified(LUA_SRC))) == GOLDEN_BEHAVIOR_MIX


def test_parity_with_old_scanner_reproduced_or_richer() -> None:
    """Every category the OLD regex scanner detected is reproduced; the query-first analyzer is a
    strict superset (network-call) and never LOSES a load-bearing signal."""
    mix = dict(_behaviors(_unified(LUA_SRC)))
    # shells-out + file-io reproduce the old counts exactly
    assert mix["shells-out"] == GOLDEN_OLD_SCANNER_MIX["shells-out"]
    assert mix["file-io"] == GOLDEN_OLD_SCANNER_MIX["file-io"]
    # network-call is a superset (behaviour-per-call) but never fewer than the old host-deduped count
    assert mix["network-call"] >= GOLDEN_OLD_SCANNER_MIX["network-call"]
    # process-control is genuinely absent for Lua (no native fork) — nothing to reproduce, not faked
    assert "process-control" not in mix


def test_network_primitives_and_hosts() -> None:
    """Every network primitive becomes a ``network-call`` behaviour; the load-bearing hosts (the
    ``http.request`` URL + the ``curl`` shell-out URL) are surfaced; a computed target is kept."""
    out = _unified(LUA_SRC)
    net = _summaries(out, "network-call")
    joined = " || ".join(net)
    assert 'require("socket")' in joined  # a network client library load
    assert "http.request" in joined
    assert "socket.connect" in joined
    assert any("computed at runtime" in s for s in net)  # a hostless primitive is kept, not dropped
    # both hosts are reachable — feed via the luasocket primitive, cache via the curl shell-out
    assert {"feed.example.org", "cache.example.com"} <= _hosts(out)


def test_shells_out_refs_and_script() -> None:
    """``os.execute``/``io.popen`` → ``shells-out``; a ``.sh`` first token rides in ``ref``/
    ``argv_script`` for the causal linker."""
    out = _unified(LUA_SRC)
    sh = " || ".join(_summaries(out, "shells-out"))
    assert "os.execute" in sh
    assert "io.popen" in sh
    assert "./harvest.sh" in _refs(out, "shells-out")


def test_input_is_new_lua_coverage() -> None:
    """``arg``/``io.read``/``io.stdin`` aggregate into one ``input`` behaviour — coverage the old
    Perl/Python-oriented regex scanner did not have for Lua."""
    out = _unified(LUA_SRC)
    inp = " || ".join(_summaries(out, "input"))
    assert "arg" in inp
    assert "io.read" in inp
    assert "io.stdin" in inp


def test_file_io_aggregated() -> None:
    """``io.open``/``io.lines``/``os.remove`` collapse into one ``file-io`` presence behaviour."""
    out = _unified(LUA_SRC)
    fio = " || ".join(_summaries(out, "file-io"))
    assert "io.open" in fio
    assert "os.remove" in fio


# ── causal / endpoint division of labour ────────────────────────────────────────────────────────────
def test_analyze_text_emits_no_endpoint() -> None:
    """``analyze_text`` runs the BEHAVIOUR analyzers only — it must NOT emit a ``fetch-mechanism``
    endpoint (causal owns that; a behaviour analyzer that emits one is smuggling causal's job)."""
    out = analyze_text(LUA_SRC, "lua", MEMBER)
    assert out
    assert not any(getattr(f, "kind", "") == "fetch-mechanism" for f in out)


def test_unified_path_emits_behaviours_endpoints_and_provenance() -> None:
    """For a DECOMPILED tree, ``causal_source`` produces the per-language BEHAVIOURS (network-call)
    AND a causal ENDPOINT (fetch-mechanism) — a hosted call is NOT deduped against the endpoint — and
    every finding carries ``source_kind='decompiled'`` provenance. This is the ``_causal_phase`` path."""
    out = _unified(LUA_SRC)
    assert any(
        f.kind == "behavior" and f.detail.get("behavior_kind") == "network-call" for f in out
    )
    assert any(f.kind == "fetch-mechanism" for f in out)  # causal endpoint co-exists (not deduped)
    assert out and all(f.detail.get("source_kind") == "decompiled" for f in out)
    # the hosted behaviour survives alongside causal's endpoint (no cross-dedup silently deleted it)
    assert any(
        f.kind == "behavior"
        and f.detail.get("behavior_kind") == "network-call"
        and f.detail.get("host") == "feed.example.org"
        for f in out
    )


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): a verb-named field (``http.post`` → POST), a table ``method``
    field (``http.request{method='PUT'}``), the luasocket default GET for ``http.request(url)``, and
    the verb of a ``curl -X`` shell cross-emit. A raw ``socket.*`` primitive names no verb."""
    src = (
        'local http = require("socket.http")\n'
        'http.request("http://a.example/x")\n'
        'http.post("http://a.example/y")\n'
        'http.request{url = "http://a.example/z", method = "PUT"}\n'
        'os.execute("curl -X DELETE http://a.example/w")\n'
    )
    by = {}
    for f in analyze_text(src, "lua", MEMBER):
        if f.detail.get("behavior_kind") == "network-call":
            by.setdefault(f.detail.get("mechanism"), []).append(f.detail)
    methods = {d.get("method") for ds in by.values() for d in ds}
    assert {"GET", "POST", "PUT", "DELETE"} <= methods
    assert any(d.get("method") == "PUT" for d in by.get("http.request", []))
    assert any(d.get("method") == "DELETE" for d in by.get("os.execute (curl)", []))


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "lua", MEMBER) == []
    assert analyze_text("   \n  \n", "lua", MEMBER) == []
