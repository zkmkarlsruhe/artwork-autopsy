"""Tests for the PHP net/exec fold (``codesem.lang.php``) — the QUERY-FIRST replacement for the
regex ``static/tools/script_behavior`` PHP view. The exec FAMILY (exec/shell_exec/system/…) already
lives in ``sinks_php``; this covers the folded net-client / pcntl_fork / backtick views. Skips when
the tree-sitter PHP grammar is absent."""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_source

pytestmark = pytest.mark.skipif(
    not P.availability("php")[0], reason="tree-sitter PHP grammar not installed"
)


def _facts(findings: list, behavior_kind: str) -> list:
    return [
        f
        for f in findings
        if f.kind == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


def test_network_clients_and_url_gating() -> None:
    src = (
        b"<?php\n"
        b'$a = file_get_contents("http://a.example.com/x");\n'
        b"$c = curl_init(); curl_exec($c);\n"
        b'fopen("local.txt", "r");\n'  # local — must NOT be a network finding
        b'$f = fopen("http://b.example.net/y", "r");\n'
        b'fsockopen("host.example", 80);\n'
    )
    out = analyze_source("net.php", src)
    net = _facts(out, "network-call")
    mechs = {f.detail.get("mechanism") for f in net}
    assert {"file_get_contents", "curl_init", "curl_exec", "fopen", "fsockopen"} <= mechs
    hosts = {f.detail.get("host") for f in net if f.detail.get("host")}
    assert "a.example.com" in hosts and "b.example.net" in hosts
    # the URL-gated local fopen is not a network reach: only ONE fopen network-call (the http one)
    assert len([f for f in net if f.detail.get("mechanism") == "fopen"]) == 1


def test_pcntl_fork_bomb_in_loop() -> None:
    out = analyze_source("bomb.php", b"<?php\nwhile (true) { pcntl_fork(); }\n")
    pc = _facts(out, "process-control")
    assert pc and pc[0].detail.get("fork_bomb") and "FORK BOMB" in pc[0].summary


def test_plain_pcntl_fork_is_not_a_bomb() -> None:
    out = analyze_source("f.php", b"<?php\n$pid = pcntl_fork();\n")
    pc = _facts(out, "process-control")
    assert pc and not pc[0].detail.get("fork_bomb")


def test_backtick_shell_exec_is_an_exec_sink() -> None:
    out = analyze_source("bt.php", b"<?php\n$o = `./run.sh --now`;\n")
    ex = [f for f in out if f.kind == "exec-sink" and f.detail.get("sink") == "backtick"]
    assert ex and ex[0].detail.get("ref") == "./run.sh"


def test_exec_family_still_covered_by_sinks_php() -> None:
    """The fold does not remove the existing exec-family coverage (sinks_php)."""
    out = analyze_source("s.php", b"<?php\nshell_exec('ls -la');\nsystem('id');\n")
    sinks = {f.detail.get("sink") for f in out if f.kind == "exec-sink"}
    assert {"shell_exec", "system"} <= sinks


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): the URL-fetch functions default to a GET (a determinable verb);
    ``curl_*`` needs handle-scoped setopt tracking and a raw ``fsockopen`` has no HTTP verb → neither
    emits a ``method`` (never guessed)."""
    src = (
        b"<?php\n"
        b'file_get_contents("http://a.example.com/x");\n'
        b'get_headers("http://a.example.com/h");\n'
        b'curl_init("http://a.example.com/c");\n'
        b'fsockopen("host.example", 80);\n'
    )
    by_mech = {
        f.detail["mechanism"]: f.detail
        for f in _facts(analyze_source("net.php", src), "network-call")
    }
    assert by_mech["file_get_contents"]["method"] == "GET"
    assert by_mech["get_headers"]["method"] == "GET"
    assert "method" not in by_mech["curl_init"]  # verb needs curl_setopt tracking
    assert "method" not in by_mech["fsockopen"]  # raw socket, no HTTP verb
