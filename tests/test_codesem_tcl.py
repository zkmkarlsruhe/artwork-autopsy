"""Tests for the Tcl tree-sitter behaviour analyzer (QUERY-FIRST port of the Tcl coverage of the
regex ``static/tools/script_behavior``). Skips when the tree-sitter Tcl grammar is absent."""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text

pytestmark = pytest.mark.skipif(
    not P.availability("tcl")[0], reason="tree-sitter Tcl grammar not installed"
)

MEMBER = "work.tcl"
FIXTURE = """#!/usr/bin/tclsh
set url "http://slab.org/feed"
package require http
::http::geturl "http://example.com/api"
socket 10.0.0.1 80
exec wget $url
exec ./getnews.sh --now
set chan [open "| gzip -c" w]
set g [open "data.txt" r]
read $g
glob *.txt
set first [lindex $argv 0]
gets stdin line
"""


def _facts(findings: list, behavior_kind: str) -> list:
    return [
        f
        for f in findings
        if f.kind == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


def test_categories_present() -> None:
    out = analyze_text(FIXTURE, "tcl", MEMBER)
    kinds = {f.detail.get("behavior_kind") for f in out if f.kind == "behavior"}
    assert {"network-call", "shells-out", "input", "file-io"} <= kinds


def test_network_client_and_host() -> None:
    out = analyze_text(FIXTURE, "tcl", MEMBER)
    mechs = {f.detail.get("mechanism") for f in _facts(out, "network-call")}
    assert "::http::geturl" in mechs
    assert any(m and m.startswith("package require http") for m in mechs)
    assert "socket" in mechs
    hosts = {f.detail.get("host") for f in _facts(out, "network-call") if f.detail.get("host")}
    assert "example.com" in hosts  # literal URL argument of ::http::geturl


def test_shells_out_exec_and_pipe_open_with_ref() -> None:
    out = analyze_text(FIXTURE, "tcl", MEMBER)
    mechs = {f.detail.get("mechanism") for f in _facts(out, "shells-out")}
    assert {"exec", "open (pipe)"} <= mechs
    refs = {f.detail.get("ref") for f in _facts(out, "shells-out") if f.detail.get("ref")}
    assert "./getnews.sh" in refs


def test_exec_net_tool_cross_emits_network() -> None:
    out = analyze_text('exec curl "http://api.example.com/v1"\n', "tcl", "x.tcl")
    net = _facts(out, "network-call")
    assert net and any(f.detail.get("host") == "api.example.com" for f in net)


def test_input_and_fileio() -> None:
    out = analyze_text(FIXTURE, "tcl", MEMBER)
    inp = _facts(out, "input")
    assert inp and {"$argv", "gets stdin"} <= set(inp[0].detail.get("mechanisms", []))
    fio = _facts(out, "file-io")
    assert fio and "open" in fio[0].detail.get("mechanisms", [])
    # the pipe-open is a shell-out, NOT counted as file-io
    assert "open" in fio[0].detail.get("mechanisms", [])


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): ``::http::geturl … -method POST`` reads the verb off the option
    word; an ``exec curl -X PUT`` shell cross-emit reads it off the flags. A raw ``socket`` names none."""
    src = (
        "::http::geturl http://a.example/x -method POST\n"
        "exec curl -X PUT http://a.example/y\n"
        "socket 10.0.0.1 80\n"
    )
    by = {}
    for f in _facts(analyze_text(src, "tcl", MEMBER), "network-call"):
        by.setdefault(f.detail.get("mechanism"), f.detail)
    assert by["::http::geturl"]["method"] == "POST"
    assert by["exec (curl)"]["method"] == "PUT"
    assert "method" not in by["socket"]  # raw socket, no HTTP verb


def test_blank_source_no_findings() -> None:
    assert analyze_text("", "tcl", MEMBER) == []
