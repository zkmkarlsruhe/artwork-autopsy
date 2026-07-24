"""Tests for the deterministic text/URL deep-read tool (STRUCTURAL_LOOP.md step 3)."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer, SourceInfo
from autopsy.static.tools.deep_text import deep_text


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def test_deep_text_extracts_url_and_ip_endpoint(tmp_path: Path) -> None:
    """The native-GL-exe params208.txt shape: a URL with an IP host -> a NETWORK finding."""
    p = tmp_path / "params208.txt"
    p.write_text("http://192.168.122.1/?query=\n0\n19.0\n1999 ZKM\nlink rot\n")
    findings = deep_text(str(p), _kb())
    net = [f for f in findings if f.layer is Layer.NETWORK]
    assert any("192.168.122.1" in str(f.detail.get("url")) for f in net), net
    # Deep-read confidence is HIGH (full content, not a strings-recon guess).
    assert all(f.confidence.value == "high" for f in net)


def test_deep_text_extracts_hostname(tmp_path: Path) -> None:
    p = tmp_path / "config.ini"
    p.write_text("server=backend.now-gone.org\nport=8080\n")
    findings = deep_text(str(p), _kb())
    assert any("now-gone.org" in str(f.detail.get("url")) for f in findings)


def test_deep_text_records_referenced_filenames(tmp_path: Path) -> None:
    p = tmp_path / "launch.cfg"
    p.write_text("load data.bin\nplay movie.mov\n")
    findings = deep_text(str(p), _kb())
    refs = [f for f in findings if f.kind == "file-reference"]
    assert refs and set(refs[0].detail["references"]) >= {"data.bin", "movie.mov"}


def test_deep_text_skips_binary(tmp_path: Path) -> None:
    p = tmp_path / "blob.bin"
    p.write_bytes(b"\x00\x01\x02\x03MZ\x90\x00" + bytes(range(256)))
    assert deep_text(str(p), _kb()) == []


def test_deep_text_does_not_treat_version_as_ip(tmp_path: Path) -> None:
    """A bare dotted version like 1.2.3.4 with no port/path is not surfaced as an endpoint."""
    p = tmp_path / "v.txt"
    p.write_text("app version 1.2.3.4 build ok\n")
    findings = deep_text(str(p), _kb())
    assert not [f for f in findings if f.layer is Layer.NETWORK]
