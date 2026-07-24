"""Tests for the ``FlashDeepReader`` — the SWF header/tag-stream scan + FFDec side-car.

The pure-Python SWF header + tag-stream pass runs against a synthetic, hand-built, UNCOMPRESSED
``FWS`` SWF (and a ``CWS``/zlib-compressed variant of the same body). The FFDec side-car half
DEGRADES to a flagged note when no container is configured (graceful-degradation contract). The
ActionScript-source parser is tested against a captured shape.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.reason.flash import (
    FlashDeepReader,
    _actionscript_to_findings,
    _net_probe_findings,
    _swf_header_findings,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.swf"))


def _swf_body(*, tag_code: int, tag_payload: bytes) -> bytes:
    """RECT(nbits=0) + frame-rate + frame-count + one tag(``tag_code``) + End tag."""
    rect = b"\x00"  # 5 bits nbits=0, padded to 1 byte
    frame_rate = struct.pack("<H", 0x1E00)  # 30.0 fps (8.8 fixed, LE)
    frame_count = struct.pack("<H", 1)
    tag_len = len(tag_payload)
    assert tag_len < 0x3F  # keep the test fixture in short-tag-header territory
    tag_header = struct.pack("<H", (tag_code << 6) | tag_len)
    end_tag = struct.pack("<H", 0)
    return rect + frame_rate + frame_count + tag_header + tag_payload + end_tag


def _make_fws(path: Path, *, tag_code: int, tag_payload: bytes, version: int = 6) -> None:
    body = _swf_body(tag_code=tag_code, tag_payload=tag_payload)
    blob = b"FWS" + bytes([version]) + struct.pack("<I", 8 + len(body)) + body
    path.write_bytes(blob)


def _make_cws(path: Path, *, tag_code: int, tag_payload: bytes, version: int = 6) -> None:
    body = _swf_body(tag_code=tag_code, tag_payload=tag_payload)
    compressed = zlib.compress(body)
    blob = b"CWS" + bytes([version]) + struct.pack("<I", 8 + len(body)) + compressed
    path.write_bytes(blob)


_DEAD_URL = b"http://example.com/dead.swf"


def test_swf_header_avm2_and_dead_link_uncompressed(tmp_path: Path) -> None:
    f = tmp_path / "work.swf"
    _make_fws(f, tag_code=82, tag_payload=_DEAD_URL)  # DoABC => AVM2
    out = _swf_header_findings(str(f))
    dep = next(x for x in out if x.kind == "dependency")
    assert dep.detail["version"] == 6
    assert dep.detail["compression"] == "none"
    assert dep.detail["avm"] == "avm2"
    assert dep.detail["frame_count"] == 1
    assert dep.confidence.value == "high"

    link = next(x for x in out if x.kind == "dead-link")
    assert link.detail["url"] == "http://example.com/dead.swf"
    assert link.layer.value == "network"


def test_swf_header_avm1_when_doaction_present(tmp_path: Path) -> None:
    f = tmp_path / "old.swf"
    _make_fws(f, tag_code=12, tag_payload=b"\x00")  # DoAction => AVM1
    out = _swf_header_findings(str(f))
    dep = next(x for x in out if x.kind == "dependency")
    assert dep.detail["avm"] == "avm1"


def test_non_swf_yields_nothing(tmp_path: Path) -> None:
    f = tmp_path / "not.swf"
    f.write_bytes(b"MZ\x90\x00not a flash file")
    assert _swf_header_findings(str(f)) == []


def test_cws_zlib_compressed_body_decompresses_and_parses(tmp_path: Path) -> None:
    f = tmp_path / "compressed.swf"
    _make_cws(f, tag_code=82, tag_payload=_DEAD_URL)
    out = _swf_header_findings(str(f))
    dep = next(x for x in out if x.kind == "dependency")
    assert dep.detail["compression"] == "zlib"
    assert dep.detail["avm"] == "avm2"
    link = next(x for x in out if x.kind == "dead-link")
    assert link.detail["url"] == "http://example.com/dead.swf"


@pytest.mark.asyncio
async def test_degrades_when_no_sidecar(tmp_path: Path) -> None:
    """No side-car → the header/tag scan still runs; FFDec degrades to a flagged note."""
    f = tmp_path / "work.swf"
    _make_fws(f, tag_code=82, tag_payload=_DEAD_URL)
    reader = FlashDeepReader(container=None)
    assert reader.available is False
    out = await reader.deep_read_binary(str(f), _kb())
    assert not reader.available

    kinds = [x.kind for x in out]
    assert "dependency" in kinds  # the header fact
    assert "dead-link" in kinds  # the URL found by the structural pass

    dep = next(x for x in out if x.kind == "dependency")
    assert dep.detail["avm"] == "avm2"

    flagged = [x for x in out if x.kind == "re-deep-read"]
    assert flagged and "FFDec" in str(flagged[0].detail.get("deep_reader"))
    assert flagged[0].detail.get("status") == "flagged"


def test_actionscript_parser_extracts_urls() -> None:
    src = (
        "package {\n"
        "  public class Main {\n"
        "    public function Main() {\n"
        '      navigateToURL(new URLRequest("http://www.example.com/gateway.php"));\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    out = _actionscript_to_findings("/x/work.swf", src)
    kinds = {x.kind for x in out}
    assert "dead-link" in kinds
    link = next(x for x in out if x.kind == "dead-link")
    assert link.detail["url"] == "http://www.example.com/gateway.php"
    assert link.detail["via"] == "actionscript"
    assert link.confidence.value == "high"


def test_actionscript_parser_flags_network_call_without_literal_url() -> None:
    src = (
        "function loadData(u:String):void {\n"
        "  var req:URLRequest = new URLRequest(u);\n"
        "  var loader:URLLoader = new URLLoader(req);\n"
        "}\n"
    )
    out = _actionscript_to_findings("/x/work.swf", src)
    assert any(x.kind == "dead-link" for x in out)
    assert any(x.confidence.value == "medium" for x in out)


def test_actionscript_parser_empty_source_yields_nothing() -> None:
    assert _actionscript_to_findings("/x/work.swf", "") == []


def test_net_probe_finding_emitted_over_actionscript() -> None:
    src = "var s:Socket = new Socket(); navigateToURL(req); s.connect(h, 80);"
    out = _net_probe_findings("/x/work.swf", src, via="actionscript", evidence="e")
    assert len(out) == 1
    f = out[0]
    assert f.kind == "dependency"
    assert f.detail["signal"] == "capability"
    assert f.detail["reaches_network"] is True
    assert f.detail["needs_llm_opinion"] is True
    assert f.detail["net_call_blocks"]  # non-empty code blocks for the LLM
    assert f.layer.value == "network"


def test_net_probe_finding_absent_when_no_net_ops() -> None:
    assert _net_probe_findings("/x/work.swf", "var a = 1; trace(a);", via="x", evidence="e") == []


def test_swf_header_scan_emits_net_probe_finding_from_body_strings(tmp_path: Path) -> None:
    # A DoAction (AVM1) tag whose payload carries an AS net primitive → net_probe fires on body.
    f = tmp_path / "net.swf"
    _make_fws(f, tag_code=12, tag_payload=b"flash.net.URLLoader")
    out = _swf_header_findings(str(f))
    net = [x for x in out if x.detail.get("via") == "swf-strings"]
    assert net and net[0].detail["reaches_network"] is True


# ---------------------------------------------------------------------------
# Side-car flow — the persisted ActionScript export (analysis/flash/<artifact>/export/)
# ---------------------------------------------------------------------------

from autopsy.reason._analysis_root import analysis_root  # noqa: E402


@pytest.mark.asyncio
async def test_sidecar_export_persists_actionscript(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full side-car flow with a stubbed ``docker exec``: FFDec 'exports' the .as tree onto the
    shared mount under analysis/flash/<artifact>/export/ (NOT /tmp); the reader harvests it
    HOST-side, emits a decompile finding with the HOST outdir, and scans the persisted source."""
    target = tmp_path / "work.swf"
    _make_fws(target, tag_code=82, tag_payload=b"")
    outdir = analysis_root(str(target), "flash") / "export"
    seen_argv: list[list[str]] = []

    async def fake_exec(self, argv, *, check=True):
        seen_argv.append(list(argv))
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
            return ""
        if argv[0] == "ffdec":
            out = Path(argv[3])
            (out / "frame_1").mkdir(parents=True, exist_ok=True)
            (out / "frame_1" / "DoAction.as").write_text(
                'getURL("http://dead.example.net/page.html");\n'
            )
            return ""
        raise AssertionError(f"unexpected argv: {argv}")

    monkeypatch.setattr(FlashDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(FlashDeepReader, "available", property(lambda self: True))
    reader = FlashDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())

    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["outdir"] == str(outdir)  # HOST path on the drive
    assert "ffdec-" not in dec.detail["outdir"]  # the old container-/tmp naming is gone
    assert dec.detail["status"] == "ok" and dec.detail["as_files"] == 1
    assert (outdir / "frame_1" / "DoAction.as").is_file()  # SURVIVES for the analyst
    assert any(
        f.kind == "dead-link"
        and f.detail.get("via") == "actionscript"
        and f.detail.get("url") == "http://dead.example.net/page.html"
        for f in out
    )
    # export ran as ARGV with the persisted outdir (never sh -c)
    assert ["ffdec", "-export", "script", str(outdir), str(target)] in seen_argv


@pytest.mark.asyncio
async def test_sidecar_rerun_clears_stale_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rerun must NOT inherit a prior run's .as (false success) — the export dir is cleared."""
    target = tmp_path / "work.swf"
    _make_fws(target, tag_code=82, tag_payload=b"")
    outdir = analysis_root(str(target), "flash") / "export"
    outdir.mkdir(parents=True)
    (outdir / "Stale.as").write_text('getURL("http://stale.example/x");\n')

    async def fake_exec(self, argv, *, check=True):
        if argv[0] == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return ""  # ffdec produces NOTHING this run

    monkeypatch.setattr(FlashDeepReader, "_exec", fake_exec)
    monkeypatch.setattr(FlashDeepReader, "available", property(lambda self: True))
    reader = FlashDeepReader(container="sidecar")
    out = await reader.deep_read_binary(str(target), _kb())
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "empty" and dec.detail["as_files"] == 0
    assert not (outdir / "Stale.as").exists()


@pytest.mark.asyncio
async def test_exec_runs_as_worker_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """The side-car exec passes the worker's uid:gid so the export tree is worker-owned."""
    import os

    users: list[str | None] = []

    async def fake_container_exec(container, argv, *, timeout, check=True, user=None):
        users.append(user)
        return ""

    monkeypatch.setattr("autopsy.reason.flash.container_exec", fake_container_exec)
    reader = FlashDeepReader(container="c")
    await reader._exec(["true"], check=False)
    assert users == [f"{os.getuid()}:{os.getgid()}"]
