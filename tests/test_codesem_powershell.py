"""Tests for the PowerShell tree-sitter behaviour analyzer (QUERY-FIRST port of the PowerShell
coverage of the regex ``static/tools/script_behavior``). Skips when the grammar is absent."""

from __future__ import annotations

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text

pytestmark = pytest.mark.skipif(
    not P.availability("powershell")[0], reason="tree-sitter PowerShell grammar not installed"
)

MEMBER = "work.ps1"
FIXTURE = """$url = "http://evil.example.org/x"
Invoke-WebRequest -Uri $url
$wc = New-Object System.Net.WebClient
$wc.DownloadString("http://files.example.net/p.zip")
Start-Process notepad.exe
iex $code
& "runner.ps1"
. .\\lib.ps1
Get-Content config.txt
Out-File -FilePath log.txt
$args[0]
Read-Host "prompt"
"""


def _facts(findings: list, behavior_kind: str) -> list:
    return [
        f
        for f in findings
        if f.kind == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    ]


def test_categories_present() -> None:
    out = analyze_text(FIXTURE, "powershell", MEMBER)
    kinds = {f.detail.get("behavior_kind") for f in out if f.kind == "behavior"}
    assert {"network-call", "shells-out", "input", "file-io"} <= kinds


def test_network_cmdlet_new_object_and_method_host() -> None:
    out = analyze_text(FIXTURE, "powershell", MEMBER)
    mechs = {f.detail.get("mechanism") for f in _facts(out, "network-call")}
    assert "Invoke-WebRequest" in mechs
    assert "New-Object (Net client)" in mechs
    assert ".DownloadString" in mechs
    hosts = {f.detail.get("host") for f in _facts(out, "network-call") if f.detail.get("host")}
    assert "files.example.net" in hosts  # literal URL in $wc.DownloadString("http://…")


def test_shells_out_cmdlets_operators_and_ref() -> None:
    out = analyze_text(FIXTURE, "powershell", MEMBER)
    mechs = {f.detail.get("mechanism") for f in _facts(out, "shells-out")}
    assert "Start-Process" in mechs
    assert "iex" in mechs
    assert "call-operator (&)" in mechs
    refs = {f.detail.get("ref") for f in _facts(out, "shells-out") if f.detail.get("ref")}
    assert "runner.ps1" in refs
    assert "notepad.exe" in refs


def test_input_and_fileio() -> None:
    out = analyze_text(FIXTURE, "powershell", MEMBER)
    inp = _facts(out, "input")
    assert inp and {"$args", "Read-Host"} <= set(inp[0].detail.get("mechanisms", []))
    fio = _facts(out, "file-io")
    assert fio and {"Get-Content", "Out-File"} <= set(fio[0].detail.get("mechanisms", []))


def test_case_insensitive_cmdlet_name() -> None:
    out = analyze_text('invoke-webrequest -uri "http://x.example/y"\n', "powershell", "x.ps1")
    assert _facts(out, "network-call")


def test_network_call_http_method_and_request() -> None:
    """Beyond-parity enrichment (#14): a web cmdlet's verb comes from ``-Method`` (default GET), a
    ``-Body``/``-Headers`` rides in ``request``; a ``.DownloadString`` is a GET and a ``.UploadString``
    a POST by the WebClient contract; a ``New-Object WebClient`` construction names no verb."""
    src = (
        'Invoke-WebRequest -Uri "http://a.example/x" -Method POST -Body $b\n'
        'Invoke-RestMethod "http://a.example/y"\n'
        "$wc = New-Object System.Net.WebClient\n"
        '$wc.DownloadString("http://a.example/z")\n'
        '$wc.UploadString("http://a.example/w", "d")\n'
    )
    by = {}
    for f in _facts(analyze_text(src, "powershell", MEMBER), "network-call"):
        by[f.detail.get("mechanism")] = f.detail
    assert by["Invoke-WebRequest"]["method"] == "POST"
    assert by["Invoke-WebRequest"]["request"] == "sends a body"
    assert by["Invoke-RestMethod"]["method"] == "GET"  # cmdlet default
    assert by[".DownloadString"]["method"] == "GET"
    assert by[".UploadString"]["method"] == "POST"
    assert "method" not in by["New-Object (Net client)"]  # construction names no verb


def test_blank_source_no_findings() -> None:
    assert analyze_text("", "powershell", MEMBER) == []
