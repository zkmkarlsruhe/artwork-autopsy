"""Fixture-based test for the pure-Python ``scan_strings`` static tool (no binary needed)."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.scan_strings import scan_strings


def test_scan_strings_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401

    assert "scan_strings" in {spec.name for spec in REGISTRY.all()}
    assert 3 in REGISTRY.get("scan_strings").phases


def test_urls_and_hosts_are_network_layer(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """URLs + bare hostnames become NETWORK-layer dead-backend candidates (DESIGN §1B)."""
    blob = (
        b"\x00\x01garbage"
        b"connecting to http://now-gone.example/api/score please wait"
        b"\xff\xfebackup server highscores.deadgame.net online"
        b"\x00"
    )
    f = tmp_path / "PLAY.exe"
    f.write_bytes(blob)
    findings = scan_strings(str(f), empty_kb)

    net = [x for x in findings if x.layer is Layer.NETWORK]
    assert all(x.kind == "dead-link" for x in net)
    summaries = " ".join(x.summary for x in net)
    assert "http://now-gone.example/api/score" in summaries
    assert "highscores.deadgame.net" in summaries
    # network detail carries the conservation handling move
    assert net[0].detail["status"] == "likely-dead"


def test_paths_and_versions_are_guest_layer(empty_kb: IntakeReport, tmp_path: Path) -> None:
    blob = (
        b"loaded C:\\Director\\PLAY.exe ok "
        b"asset path /Applications/QuickTime.app/data "
        b"engine 7.7.9 build 1.11.0"
    )
    f = tmp_path / "log.bin"
    f.write_bytes(blob)
    findings = scan_strings(str(f), empty_kb)

    paths = [x for x in findings if x.kind == "portability-hint"]
    versions = [x for x in findings if x.kind == "version-hint"]
    assert paths and paths[0].layer is Layer.GUEST
    assert versions and versions[0].layer is Layer.GUEST
    found_paths = paths[0].detail["paths"]
    assert any("C:\\Director\\PLAY.exe" in p for p in found_paths)  # type: ignore[operator]
    assert any("/Applications/QuickTime.app/data" in p for p in found_paths)  # type: ignore[operator]
    assert "7.7.9" in versions[0].detail["versions"]  # type: ignore[operator]


def test_empty_file_yields_nothing(empty_kb: IntakeReport, tmp_path: Path) -> None:
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")
    assert scan_strings(str(f), empty_kb) == []


def test_url_hygiene_drops_garbage_keeps_real(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """FIX 3: version tokens / stray-byte prefixes / placeholders / garbage are dropped; the real
    Macromedia URLs survive (a bundled Director projector shape, in miniature)."""
    blob = (
        b"Bhttp://download.macromedia.com/pub/shockwave10.1/xtras/SWA real "
        b"5.12.01.701 4.12.1.170 version table "
        b"http://URLTOSERVER/id.aif http://www.myserver.com command.com x.com "
        b"rbQHC://JsvQG garbage end"
    )
    f = tmp_path / "windir-work.exe"
    f.write_bytes(blob)
    net = [x for x in scan_strings(str(f), empty_kb) if x.layer is Layer.NETWORK]
    eps = [str(x.detail["url"]) for x in net]
    # KEEP the real Macromedia URL, stripped of the stray leading 'B'.
    assert "http://download.macromedia.com/pub/shockwave10.1/xtras/SWA" in eps
    # DROP STRUCTURAL garbage only: version tokens, template variables, single-char labels, binary.
    assert not any("5.12.01.701" in e or "4.12.1.170" in e for e in eps)
    assert not any("URLTOSERVER" in e for e in eps)  # template variable (no TLD)
    assert "x.com" not in eps  # single-char registrable label (structural)
    assert not any("rbQHC" in e for e in eps)
    # NO semantic deny-list: a well-formed placeholder domain is now KEPT for the ANALYST to judge
    # (origin=placeholder) — deciding it isn't a real endpoint is AI work, not hardcoded hygiene.
    assert any("myserver.com" in e for e in eps)
