"""Tests for the AWK tree-sitter behaviour analyzer (QUERY-FIRST port of the AWK coverage of the
regex ``static/tools/script_behavior``). Skips when the tree-sitter AWK grammar is absent."""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text

pytestmark = pytest.mark.skipif(
    not P.availability("awk")[0], reason="tree-sitter AWK grammar not installed"
)

MEMBER = "work.awk"
FIXTURE = """#!/usr/bin/awk -f
BEGIN {
  system("curl http://api.example.com/v1")
  system("./run.sh")
  "date" | getline d
  print $0 | "sort"
  print $1 > "out.txt"
  while ((getline line < "input.txt") > 0) print line
  n = ARGV[1]
}
{ print $2 }
"""


def _facts(findings: list, behavior_kind: str) -> list:
    return [
        f
        for f in findings
        if f.kind == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


def test_categories_present() -> None:
    out = analyze_text(FIXTURE, "awk", MEMBER)
    kinds = {f.detail.get("behavior_kind") for f in out if f.kind == "behavior"}
    assert {"shells-out", "network-call", "input", "file-io"} <= kinds


def test_shells_out_mechanisms_and_ref() -> None:
    out = analyze_text(FIXTURE, "awk", MEMBER)
    mechs = {f.detail.get("mechanism") for f in _facts(out, "shells-out")}
    assert "system" in mechs
    assert any(m and m.startswith("pipe-out") for m in mechs)
    assert any(m and m.startswith("pipe-in") for m in mechs)
    refs = {f.detail.get("ref") for f in _facts(out, "shells-out") if f.detail.get("ref")}
    assert "./run.sh" in refs


def test_system_net_tool_cross_emits_host() -> None:
    out = analyze_text(FIXTURE, "awk", MEMBER)
    hosts = {f.detail.get("host") for f in _facts(out, "network-call") if f.detail.get("host")}
    assert "api.example.com" in hosts


def test_input_and_fileio() -> None:
    out = analyze_text(FIXTURE, "awk", MEMBER)
    inp = _facts(out, "input")
    assert inp
    mechs = set(inp[0].detail.get("mechanisms", []))
    assert "ARGV" in mechs and "$field" in mechs
    fio = _facts(out, "file-io")
    assert fio and "redirect > file" in fio[0].detail.get("mechanisms", [])


def test_network_call_http_method() -> None:
    """Beyond-parity enrichment (#14): a ``curl -X POST`` in a ``system(…)`` shell-out cross-emits a
    network-call whose method is read off the flags; a plain ``curl`` (no verb flag) emits no method."""
    src = 'BEGIN {\n  system("curl -X POST http://a.example/x")\n  system("curl http://b.example/y")\n}\n'
    by = {}
    for f in _facts(analyze_text(src, "awk", MEMBER), "network-call"):
        by[f.detail.get("host")] = f.detail
    assert by["a.example"]["method"] == "POST"
    assert "method" not in by["b.example"]  # a plain curl names no verb


def test_blank_source_no_findings() -> None:
    assert analyze_text("", "awk", MEMBER) == []
