"""Tests for the Ruby QUERY-FIRST behaviour analyzers (``codesem/lang/ruby.py``) — the tree-sitter
replacement for the Ruby coverage of the old ``static/tools/script_behavior.py`` regex scanner.

Ruby appears in the runme.org / net.art corpus as bare CGI/utility scripts (a socket poker, a
``system``-shelling backend, a fork demo). The analyzers read what the member DOES and lift the
identity-defining call BEHAVIOURS: network-call / shells-out / process-control / input / file-io.

Two façade entries are exercised — ``analyze_text`` (the per-language BEHAVIOUR analyzers ONLY, over
in-memory source) and ``causal_source`` (the UNIFIED post-decompile pass the pipeline's
``_causal_phase`` runs — for a decompiled tree it produces BOTH the behaviours AND the causal
ENDPOINTS, stamped with provenance). The behaviour mix must match across both.

BAKED GOLDEN: :data:`OLD_MIX` is the behaviour-kind ``Counter`` the DELETED-scanner-to-be still emits
on :data:`RUBY_SRC` today (measured live in :func:`test_reproduces_old_scanner_categories`), and
:data:`NEW_MIX` is the tight pin on the new analyzers' output. The new pass is a strict SUPERSET — it
recovers what the old scanner missed (``Open3`` / ``%x()`` command substitution, a fork-in-a-loop as a
FORK BOMB) — so every old category is reproduced and no count regresses.
"""

from __future__ import annotations

import os
import tempfile
from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("ruby")[0],
    reason="tree-sitter Ruby grammar not installed",
)

MEMBER = "cgi-bin/backend.rb"

#: A realistic Ruby member covering every behaviour category — net libs + Net::HTTP + open-uri + a
#: raw socket, a full shell-out surface (bare verbs, backticks, %x(), Open3, IO.popen), a lone fork
#: AND a fork-in-a-loop (the bomb), argv/stdin/cgi input, and local file I/O.
RUBY_SRC = """#!/usr/bin/env ruby
require "net/http"
require "open-uri"
require "socket"

def fetch
  body = Net::HTTP.get(URI("http://one.example.com/data"))
  page = URI.open("https://two.example.com/feed")
  legacy = open("http://three.example.com/legacy")
  sock = TCPSocket.new("host.example", 80)
end

def run
  system("ls -la /tmp")
  exec("/bin/sh")
  out = `whoami`
  d = %x(date -u)
  IO.popen("cat /etc/passwd")
  spawn("echo hello")
  Open3.capture2("uname -a")
  `./helper.sh --run`
end

def files
  File.open("data.dat", "r")
  open("local.cfg")
  IO.read("notes.log")
end

pid = fork do
  puts "child"
end

loop do
  fork { work }
end

name = ARGV[0]
line = gets
data = STDIN.read
q = CGI.new.params["query"]
"""

#: The behaviour-kind mix the OLD regex scanner emits on :data:`RUBY_SRC` (host-deduped network, a
#: single fork, a single input/file-io line, no Open3/%x). Asserted LIVE below while it still exists.
OLD_MIX: dict[str, int] = {
    "network-call": 3,
    "shells-out": 5,
    "process-control": 1,
    "input": 1,
    "file-io": 1,
}

#: The tight pin on the NEW analyzers (measured — a strict superset of OLD_MIX). network-call = 3 net
#: libs + Net::HTTP + URI.open + open-uri + a socket; shells-out = system/exec/spawn + backticks + %x
#: + IO.popen + Open3; process-control = a lone fork AND a fork-bomb; input = ARGV/gets/STDIN/CGI;
#: file-io = File.open / open / IO.read.
NEW_MIX: dict[str, int] = {
    "network-call": 7,
    "shells-out": 8,
    "process-control": 2,
    "input": 4,
    "file-io": 3,
}

_CATS = frozenset(NEW_MIX)


def _behaviors(findings: list) -> Counter:
    """``Counter`` of ``behavior_kind`` over the Ruby behaviour categories only (excludes the generic
    ``causal`` pass's own facts — a ``navigation`` seam, or a hosted ``fetch-mechanism`` endpoint)."""
    return Counter(
        f.detail.get("behavior_kind")
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") in _CATS
    )


def _summaries(findings: list, behavior_kind: str) -> set[str]:
    return {
        f.summary
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    }


def _mechs(findings: list, behavior_kind: str) -> set[str]:
    return {
        str(f.detail.get("mechanism", ""))
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    }


def _hosts(findings: list) -> set[str]:
    return {str(f.detail.get("host")) for f in findings if f.detail.get("host")}


def _unified(src: str = RUBY_SRC, member: str = MEMBER) -> list:
    """The REAL post-decompile path: ``causal_source`` over a decompiled member runs the per-language
    BEHAVIOUR analyzers AND the causal ENDPOINT pass, with provenance stamped."""
    return causal_source(member, src.encode(), source_kind="decompiled")


# ── the baked golden ─────────────────────────────────────────────────────────────────────────────
def test_reproduces_old_scanner_categories() -> None:
    """MEASURE the old scanner NOW (it still exists): its behaviour-kind ``Counter`` is :data:`OLD_MIX`,
    and the new analyzers reproduce EVERY category with no count regression (a strict superset)."""
    from autopsy.domain.model import IntakeReport, SourceInfo
    from autopsy.static.tools.script_behavior import script_behavior

    with tempfile.NamedTemporaryFile("w", suffix=".rb", delete=False) as fh:
        fh.write(RUBY_SRC)
        path = fh.name
    try:
        ctx = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
        old = script_behavior(path, ctx)
    finally:
        os.unlink(path)
    old_mix = Counter(f.detail.get("behavior_kind") for f in old if f.detail.get("behavior_kind"))
    assert dict(old_mix) == OLD_MIX  # the golden is what the scanner-being-replaced emits today

    new_mix = _behaviors(analyze_text(RUBY_SRC, "ruby", MEMBER))
    for cat, count in OLD_MIX.items():
        assert cat in new_mix, f"new analyzers dropped category {cat}"
        assert new_mix[cat] >= count, f"{cat} regressed: {new_mix[cat]} < {count}"


def test_behavior_mix_matches_over_both_facade_entries() -> None:
    """The behaviour mix is identical whether reached via ``analyze_text`` (analyzers only) or the
    unified ``causal_source`` decompiled path — the analyzers are the one source of behaviours."""
    assert dict(_behaviors(analyze_text(RUBY_SRC, "ruby", MEMBER))) == NEW_MIX
    assert dict(_behaviors(_unified())) == NEW_MIX


# ── network: behaviour + causal endpoint co-exist (division of labour) ─────────────────────────────
def test_network_mechanisms_and_hosts() -> None:
    """Every net reach becomes a ``network-call`` behaviour; literal-URL hosts ride in ``detail``; a
    computed target (a socket / a var-URI) is kept as a behaviour, NOT dropped."""
    new = _unified()
    mechs = _mechs(new, "network-call")
    assert "Net::HTTP.get" in mechs
    assert "URI.open (open-uri)" in mechs
    assert "open (open-uri)" in mechs
    assert "require 'net/http'" in mechs  # a net-lib require is a reach signal
    assert "TCPSocket.new" in mechs  # a raw socket
    assert {"one.example.com", "two.example.com", "three.example.com"} <= _hosts(new)


def test_causal_owns_endpoint_behaviour_not_deduped() -> None:
    """DIVISION OF LABOUR: the causal pass emits the URL ENDPOINT (``fetch-mechanism``) AND the analyzer
    emits the network-call BEHAVIOUR with the same host — a hosted call is NOT deduped against causal."""
    new = _unified()
    assert any(f.kind == "fetch-mechanism" for f in new)  # causal endpoint present
    assert any(
        f.kind == "behavior"
        and f.detail.get("behavior_kind") == "network-call"
        and f.detail.get("host") == "one.example.com"
        for f in new
    )


def test_no_fetch_mechanism_from_the_ruby_analyzer() -> None:
    """The ruby analyzer emits BEHAVIOURS only (``kind='behavior'``) — every ``fetch-mechanism`` in the
    unified output is causal's, tagged ``via='seam-causal'``, never ``code-semantics-ruby``."""
    for f in _unified():
        if f.kind == "fetch-mechanism":
            assert f.detail.get("via") != "code-semantics-ruby"


# ── shells-out ─────────────────────────────────────────────────────────────────────────────────────
def test_shells_out_full_surface_and_script_ref() -> None:
    """The bare verbs + backticks + ``%x()`` + ``Open3`` + ``IO.popen`` all shell out; a ``.sh`` command
    token is welded via ``ref`` (the old scanner missed ``Open3`` / ``%x``)."""
    new = _unified()
    mechs = _mechs(new, "shells-out")
    assert {"system", "exec", "spawn", "backticks", "%x()", "IO.popen", "Open3.capture2"} <= mechs
    refs = {
        str(f.detail.get("ref"))
        for f in new
        if f.detail.get("behavior_kind") == "shells-out" and f.detail.get("ref")
    }
    assert "./helper.sh" in refs


# ── process-control: fork vs fork-bomb ─────────────────────────────────────────────────────────────
def test_fork_and_fork_bomb_are_distinct() -> None:
    """A lone ``fork`` is the terser signal; a ``fork`` inside a loop is a FORK BOMB (higher severity) —
    both surface, distinctly (the old scanner flagged neither the loop nor a bomb)."""
    summaries = _summaries(_unified(), "process-control")
    assert any("FORK BOMB" in s for s in summaries)
    assert any(s == "Forks child process(es)." for s in summaries)


def test_lone_fork_without_loop_is_not_a_bomb() -> None:
    """A fork with no enclosing loop yields exactly one process-control behaviour, NOT a bomb."""
    src = "pid = fork do\n  puts 1\nend\n"
    summaries = _summaries(analyze_text(src, "ruby", MEMBER), "process-control")
    assert summaries == {"Forks child process(es)."}


def test_bounded_iterator_fork_is_not_a_bomb() -> None:
    """A BOUNDED iterator (``3.times { fork }`` / a finite ``.each``) forks a fixed number of children —
    it is process-control but NOT a fork bomb; only an unbounded ``loop``/``while`` is the bomb."""
    for src in ("3.times { fork }", "[1, 2].each { fork }"):
        summaries = _summaries(analyze_text(src, "ruby", MEMBER), "process-control")
        assert summaries == {"Forks child process(es)."}, src
    assert any(
        "FORK BOMB" in s
        for s in _summaries(analyze_text("loop { fork }", "ruby", MEMBER), "process-control")
    )


def test_bare_fork_identifier_is_caught() -> None:
    """A bare ``fork`` (no block, no args — a plain identifier, e.g. ``pid = fork``) is still detected;
    a variable named ``fork`` / a ``def fork`` / an ``obj.fork`` method call is NOT."""
    assert ("process-control", "fork") in _kinds("pid = fork")
    assert _kinds("fork = 1") == set()
    assert _kinds("def fork\n 1\nend") == set()
    assert _kinds("repo.fork") == set()


def test_unix_domain_socket_is_not_a_network_reach() -> None:
    """``UNIXSocket``/``UNIXServer`` are local IPC, not a network reach — no network-call."""
    assert _kinds('UNIXSocket.new("/tmp/s")') == set()
    assert ("network-call", "TCPSocket.new") in _kinds('TCPSocket.new("h", 80)')


# ── input + file-io ────────────────────────────────────────────────────────────────────────────────
def test_input_sources() -> None:
    """``ARGV`` / ``gets`` / ``STDIN`` / CGI ``params`` each become a distinct ``input`` behaviour."""
    assert _mechs(_unified(), "input") == {"ARGV", "gets", "STDIN", "CGI params"}


def test_file_io_mechanisms() -> None:
    """``File.open`` / a bare local ``open`` / a read ``IO.read`` are file-io; a URL ``open`` is NOT
    (it is a network reach — the open-uri disambiguation)."""
    mechs = _mechs(_unified(), "file-io")
    assert mechs == {"File.open", "open", "IO.read"}


# ── false-positive rejection (receiver disambiguation + path helpers) ──────────────────────────────
def _kinds(src: str) -> set[tuple[str, str]]:
    return {
        (str(f.detail.get("behavior_kind")), str(f.detail.get("mechanism")))
        for f in analyze_text(src, "ruby", MEMBER)
        if getattr(f, "kind", "") == "behavior"
    }


def test_receiver_calls_are_not_kernel_verbs() -> None:
    """A method call on an object is NOT a bare Kernel verb: ``logger.system`` / ``repo.fork`` /
    ``io.gets`` produce nothing (the query captures the shape; Python rejects the receiver form)."""
    assert _kinds("logger.system('x')") == set()
    assert _kinds("repo.fork") == set()
    assert _kinds("line = io.gets") == set()


def test_pure_path_helpers_are_not_file_io() -> None:
    """``File.join`` / ``File.basename`` / ``File.extname`` are string path helpers, NOT file-io."""
    assert _kinds("p = File.join('a', 'b')") == set()
    assert _kinds("n = File.basename(path)") == set()
    assert ("file-io", "File.read") in _kinds("File.read('x')")  # a real read still fires


def test_require_relative_is_not_a_network_reach() -> None:
    """``require_relative`` is a LOCAL relative file load — never a net-lib reach (only ``require``)."""
    assert _kinds('require_relative "net/http"') == set()
    assert ("network-call", "require 'net/http'") in _kinds('require "net/http"')


def test_kernel_open_pipe_is_a_shell_spawn() -> None:
    """``open("|cmd")`` / ``Kernel.open("|cmd")`` run a shell pipeline (Ruby's Kernel#open footgun) —
    shells-out, NOT file-io; a normal path is file-io; a URL is a network reach."""
    assert ("shells-out", "open (pipe)") in _kinds('open("|date")')
    assert ("shells-out", "Kernel.open (pipe)") in _kinds('Kernel.open("|whoami")')
    assert _kinds('open("data.txt")') == {("file-io", "open")}
    assert ("network-call", "Kernel.open (open-uri)") in _kinds('Kernel.open("http://h/x")')


def test_interpolated_open_scheme_and_pipe_survive_fragments() -> None:
    """An interpolated-host URL (``open("http://#{h}/x")``) is still a NETWORK reach (computed host),
    and an interpolated pipe (``open("|#{cmd}")``) is still a shell SPAWN — the literal ``://``/``|``
    prefix survives dropping the interpolation, so neither is misread as file-io."""
    assert _kinds('open("http://#{host}/x")') == {("network-call", "open (open-uri)")}
    assert _kinds('open("|#{cmd}")') == {("shells-out", "open (pipe)")}


def test_cgi_helper_is_not_input_but_params_is() -> None:
    """CGI request input needs BOTH a ``params``/``param`` reader AND a ``CGI`` constant (context): a
    bare ``CGI.escape`` OR a bare ``config.params`` alone is NOT input; ``CGI.new.params`` is."""
    assert _kinds('s = CGI.escape("x")') == set()
    assert _kinds("x = config.params") == set()
    assert ("input", "CGI params") in _kinds('q = CGI.new.params["a"]')


def test_kernel_gets_is_stdin_input() -> None:
    """Explicit ``Kernel.gets`` is a real STDIN read (kept), unlike ``io.gets`` (a stream read)."""
    assert ("input", "gets") in _kinds("l = Kernel.gets")
    assert _kinds("l = io.gets") == set()


def test_gets_as_variable_or_definition_is_not_input() -> None:
    """A local named ``gets`` (``gets = 1``) or a definition (``def gets`` / ``def self.gets``) is NOT
    a STDIN read."""
    assert _kinds("gets = 1") == set()
    assert _kinds("def gets\n 1\nend") == set()
    assert _kinds("def self.gets\n 1\nend") == set()


def test_toplevel_namespaced_calls_are_captured() -> None:
    """Absolute-namespace calls (``::URI.open`` / ``::TCPSocket.new`` / ``::Open3.*`` / ``::File.*`` /
    ``::Process.fork``) resolve to the same behaviour as their un-prefixed forms (leaf-constant route)."""
    assert ("network-call", "URI.open (open-uri)") in _kinds('::URI.open("http://h/x")')
    assert ("network-call", "TCPSocket.new") in _kinds('::TCPSocket.new("h", 80)')
    assert ("shells-out", "Open3.capture2") in _kinds('::Open3.capture2("ls")')
    assert ("file-io", "File.read") in _kinds('::File.read("x")')
    assert ("process-control", "fork") in _kinds("::Process.fork { 1 }")


def test_interpolated_host_is_not_a_bogus_literal_host() -> None:
    """A URL whose HOST is interpolated (``URI.open("https://api.#{d}/x")``) is a network reach with a
    COMPUTED host — never a truncated literal like ``api.`` in ``detail['host']``."""
    nets = [
        f
        for f in analyze_text('URI.open("https://api.#{d}/x")', "ruby", MEMBER)
        if f.detail.get("behavior_kind") == "network-call"
    ]
    assert len(nets) == 1
    assert nets[0].detail.get("mechanism") == "URI.open (open-uri)"
    assert not nets[0].detail.get("host")  # computed host — NOT the truncated literal "api."


# ── provenance + degradation ───────────────────────────────────────────────────────────────────────
def test_unified_stamps_decompiled_provenance() -> None:
    """Every finding from the unified decompiled path carries ``source_kind='decompiled'``."""
    out = _unified()
    assert out and all(f.detail.get("source_kind") == "decompiled" for f in out)


def _net_details(src: str) -> list[dict]:
    return [
        dict(f.detail)
        for f in analyze_text(src, "ruby", "m.rb")
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == "network-call"
    ]


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): ``Net::HTTP.post`` → POST, ``.get`` → GET, an open-uri reach →
    GET. A raw ``TCPSocket.new`` and a bare ``require`` name no verb → NO ``method`` (never guessed)."""
    src = (
        'require "net/http"\n'
        'Net::HTTP.post(URI("http://a.example/x"))\n'
        'Net::HTTP.get(URI("http://a.example/y"))\n'
        'URI.open("http://a.example/z")\n'
        'TCPSocket.new("host.example", 80)\n'
    )
    by_mech = {d["mechanism"]: d for d in _net_details(src)}
    assert by_mech["Net::HTTP.post"]["method"] == "POST"
    assert by_mech["Net::HTTP.get"]["method"] == "GET"
    assert by_mech["URI.open (open-uri)"]["method"] == "GET"
    assert "method" not in by_mech["TCPSocket.new"]  # raw socket, no HTTP verb
    assert "method" not in by_mech["require 'net/http'"]  # a library load names no verb


def test_network_calls_are_per_call_site() -> None:
    """Two distinct call sites with the same mechanism + host each surface (the earlier (mechanism,
    host) key collapsed them into one)."""
    src = (
        'require "net/http"\n'
        'Net::HTTP.get(URI("http://a.example/x"))\n'
        'Net::HTTP.get(URI("http://a.example/x"))\n'
    )
    net = _net_details(src)
    assert len([d for d in net if d["mechanism"] == "Net::HTTP.get"]) == 2


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "ruby", MEMBER) == []
    assert analyze_text("   \n  \n", "ruby", MEMBER) == []
