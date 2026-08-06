"""Content-scan generic fallback → shared net_probe pass.

The generic strings reader picks a net_probe runtime from any module hint it fingerprints, else it
runs the "native" hunt (both include the generic URL-scheme fallback). All fixtures use synthetic
symbol strings and ``*.invalid`` / no hosts — the probe is driven by network PRIMITIVES, never hosts.
"""

from __future__ import annotations

from autopsy.readers.content_scan import _scan


def _net_findings(findings):
    return [f for f in findings if f.detail.get("via") == "content-scan net_probe"]


def test_content_scan_native_fallback_net_probe() -> None:
    # No runtime fingerprint → falls back to "native"; WinSock/BSD symbols are the net primitives.
    data = b"WSAStartup\x00gethostbyname\x00connect\x00socket\x00some artwork label"
    out = _scan("/x/mystery", "mystery", data)
    net = _net_findings(out)
    assert net and net[0].detail["reaches_network"] is True
    assert net[0].detail["runtime_probed"] == "native"
    assert net[0].detail["net_call_blocks"]


def test_content_scan_picks_runtime_from_hint() -> None:
    # A .NET runtime fingerprint → net_probe runs the "dotnet" family over the (cased) strings.
    data = b".NET Framework\x00mscorlib\x00var c = new HttpClient(); c.GetAsync(u);"
    out = _scan("/x/app.exe", "app.exe", data)
    net = _net_findings(out)
    assert net and net[0].detail["runtime_probed"] == "dotnet"
    assert net[0].detail["needs_llm_opinion"] is True


def test_content_scan_no_net_probe_finding_when_inert() -> None:
    data = b"just some harmless printable strings about a painting\x00no network here"
    out = _scan("/x/quiet", "quiet", data)
    assert _net_findings(out) == []
