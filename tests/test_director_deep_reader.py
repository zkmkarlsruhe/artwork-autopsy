"""Tests for the ``DirectorDeepReader`` (P1c) — a bundled Director projector deep-read.

The pure-Python RIFX chunk-map runs against a synthetic RIFX blob (no side-car). The ProjectorRays
side-car half DEGRADES to a flagged note when no container is configured (graceful-degradation
contract). The Lingo-source parser is tested against a captured shape.
"""

from __future__ import annotations

import json
import shutil
import struct
import zlib
from pathlib import Path

import pytest

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.readers import director as director_mod
from autopsy.readers._sidecar_client import SidecarResult
from autopsy.readers.director import (
    DirectorDeepReader,
    _cast_endpoint_findings,
    _director_run_mode,
    _lingo_source_to_findings,
    _net_probe_findings,
    _rifx_chunkmap_findings,
)


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))


def _clear(p: Path) -> None:
    """Emulate the side-car client's clear-outdir contract in a monkeypatched ``decompile``."""
    shutil.rmtree(p, ignore_errors=True)
    Path(p).mkdir(parents=True, exist_ok=True)


def _make_rifx(path: Path) -> None:
    """A minimal big-endian RIFX/MV93 container with two named sub-chunks."""
    body = b""
    for cc in (b"imap", b"mmap"):
        body += cc + struct.pack(">I", 4) + b"\x00\x00\x00\x00"
    blob = b"RIFX" + struct.pack(">I", len(body) + 4) + b"MV93" + body
    path.write_bytes(blob)


def test_rifx_chunkmap_reads_codec_and_chunks(tmp_path: Path) -> None:
    f = tmp_path / "front.dir"
    _make_rifx(f)
    out = _rifx_chunkmap_findings(str(f))
    assert len(out) == 1
    assert out[0].detail["format"] == "rifx"
    assert out[0].detail["codec"] == "MV93"
    assert "imap" in out[0].detail["chunks"]
    assert "mmap" in out[0].detail["chunks"]


def test_non_rifx_yields_nothing(tmp_path: Path) -> None:
    f = tmp_path / "not.dir"
    f.write_bytes(b"MZ\x90\x00not a director file")
    assert _rifx_chunkmap_findings(str(f)) == []


def _make_afterburned(path: Path, payload: bytes) -> None:
    """A minimal afterburned (FGDM) cast: RIFX header + a zlib-compressed resource holding `payload`.

    This is how an afterburned cast hides its Lingo string literals — the reader must inflate to
    recover the artwork's real endpoint (the classic-Mac Director projector www.example.ac.jp case)."""
    comp = zlib.compress(payload)
    body = b"FGDM" + b"Fver" + struct.pack(">I", 8) + b"\x00" * 8 + comp
    path.write_bytes(b"RIFX" + struct.pack(">I", len(body) + 4) + b"FGDM" + body)


def _make_uncompressed_cast(path: Path, payload: bytes) -> None:
    """A minimal UNCOMPRESSED RIFX/MV93 cast whose Lingo lives in plaintext (a bundled Director projector shape)."""
    body = b"MV93" + b"Lscr" + struct.pack(">I", len(payload)) + payload
    path.write_bytes(b"RIFX" + struct.pack(">I", len(body) + 4) + b"MV93" + body)


def test_cast_hunts_net_calls_and_lifts_blocks_neutrally(tmp_path: Path) -> None:
    """A cast that uses net-Lingo → one neutral needs_llm_opinion finding carrying the surrounding
    code blocks + candidate URLs. The tool makes NO artwork-vs-runtime / literal-vs-computed judgment
    (synthetic hosts; generic net-operation hunt via net_probe)."""
    f = tmp_path / "menubar.dir"
    _make_uncompressed_cast(
        f,
        b'on mouseUp\n  gotoNetPage "http://host-a.invalid/q=" & query\n  netTextResult()\nend\n'
        b'"http://host-b.invalid/x"',
    )
    out = _cast_endpoint_findings(str(f))
    cap = next(x for x in out if x.kind == "dependency")
    assert cap.detail["reaches_network"] and cap.detail["needs_llm_opinion"]
    blocks = cap.detail["net_call_blocks"]
    assert blocks and any("gotoNetPage" in b["block"] for b in blocks)  # surrounding Lingo captured
    # the hosts live IN the code blocks for the LLM to read — we do NOT regex/extract URLs ourselves
    joined = " ".join(b["block"] for b in blocks)
    assert "host-a.invalid" in joined  # the constructed base is in the block, unparsed
    assert "candidate_urls" not in cap.detail  # no URL regex/extraction anywhere
    assert all("origin" not in x.detail for x in out)  # no hardcoded judgment anywhere


def test_afterburned_cast_is_inflated_before_hunt(tmp_path: Path) -> None:
    """An afterburned (zlib) cast is inflated so the net-operation hunt sees the hidden Lingo."""
    f = tmp_path / "art.dcr"
    _make_afterburned(f, b'on startMovie\n  getNetText("http://host-c.invalid/feed")\nend')
    out = _cast_endpoint_findings(str(f))
    assert out and out[0].detail.get("net_call_blocks")


def test_cast_without_net_ops_yields_nothing(tmp_path: Path) -> None:
    """No network operations → no finding (the hunt is signal-gated, not always-on noise)."""
    f = tmp_path / "static.dir"
    _make_uncompressed_cast(f, b'on mouseUp\n  go to frame "credits"\nend')
    assert _cast_endpoint_findings(str(f)) == []


def _rt_finding(**detail) -> Finding:
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary="rt",
        detail=detail,
        evidence="t",
        source_tool="t",
        confidence=Confidence.MEDIUM,
    )


def test_director_run_mode_reuses_detector_signal_not_extension() -> None:
    """A director_cast projector marker → projector; a runtime-dispatch Shockwave-plugin engine label →
    plugin; no signal → unknown. Projector wins (it is the standalone run vehicle)."""
    kb = _kb()
    kb.findings.append(_rt_finding(kind="projector"))
    assert _director_run_mode(kb) == "projector"

    plugin_kb = _kb()
    plugin_kb.findings.append(
        _rt_finding(
            runtime="Macromedia Director / Shockwave",
            suggested_engine="DirPlayer (re-implementation) or Shockwave plugin",
        )
    )
    assert _director_run_mode(plugin_kb) == "plugin"

    # projector wins even alongside a plugin label (the standalone exe is what actually runs)
    both = _kb()
    both.findings.append(_rt_finding(kind="projector"))
    both.findings.append(_rt_finding(suggested_engine="Shockwave plugin"))
    assert _director_run_mode(both) == "projector"

    assert _director_run_mode(_kb()) == "unknown"


def test_shockwave_plugin_director_is_proxy_aware_via_reader_path() -> None:
    """The P1 fix: a browser-hosted (Shockwave plugin) Director classifies proxy_aware even through the
    director.py reader — the run-mode guard must NOT be bypassed there. The SAME getNetText source
    stays raw_socket as a projector (the flip is run mode, never file format)."""
    src = 'on startMovie\n  getNetText("http://host.invalid/feed")\nend'
    plugin = _net_probe_findings("m.dir", src, run_mode="plugin")
    assert plugin and plugin[0].detail["run_mode"] == "plugin"
    assert all(b["transport"] == "proxy_aware" for b in plugin[0].detail["net_call_blocks"])

    projector = _net_probe_findings("m.dir", src, run_mode="projector")
    assert all(b["transport"] == "raw_socket" for b in projector[0].detail["net_call_blocks"])


@pytest.mark.asyncio
async def test_degrades_when_no_sidecar(tmp_path: Path) -> None:
    """No side-car → the RIFX chunk-map still runs; ProjectorRays degrades to a flagged note."""
    f = tmp_path / "front.dir"
    _make_rifx(f)
    reader = DirectorDeepReader(url=None)
    assert reader.available is False
    out = await reader.deep_read_binary(str(f), _kb())
    kinds = [f.kind for f in out]
    assert "dependency" in kinds  # the chunk-map fact
    flagged = [f for f in out if f.kind == "re-deep-read"]
    assert flagged and "ProjectorRays" in str(flagged[0].detail.get("deep_reader"))


def test_lingo_parser_extracts_urls_net_lingo_and_casts() -> None:
    src = (
        'on mouseUp\n  gotoNetPage "http://www.example.net/enter"\n  go to movie "stanza.dir"\nend'
    )
    out = _lingo_source_to_findings("/x/windir-work.exe", src)
    kinds = {f.kind for f in out}
    assert "dead-link" in kinds
    link = next(f for f in out if f.kind == "dead-link")
    assert link.detail["url"] == "http://www.example.net/enter"
    ref = next(f for f in out if f.kind == "file-reference")
    assert "stanza.dir" in ref.detail["references"]


def test_lingo_net_handler_without_literal_url_flags_runtime_endpoint() -> None:
    src = 'on startMovie\n  getNetText member("feed").text\nend'
    out = _lingo_source_to_findings("/x/windir-work.exe", src)
    assert any(f.kind == "dead-link" for f in out)


# ---------------------------------------------------------------------------
# ProjectorRays harvest (host side) — inventory, version/era, MCsL, report
# ---------------------------------------------------------------------------

from autopsy.readers._analysis_root import analysis_root  # noqa: E402
from autopsy.readers.director import (  # noqa: E402
    _director_era,
    _harvest_mcsl_casts,
    _harvest_scripts,
    _read_lingo_source,
    _version_from_output,
)


def _make_dump_tree(prays: Path) -> None:
    """A synthetic ProjectorRays --dump-scripts/--dump-json tree (a captured bundled Director projector shape)."""
    casts = prays / "front" / "casts" / "Internal"
    casts.mkdir(parents=True)
    (casts / "MovieScript 3 - main handlers.ls").write_text(
        "on startMovie\n  createstrips()\nend\n\non createstrips\n  global striplist\nend\n"
        "on updatemaintext Section\nend\n"
    )
    (casts / "MovieScript 3 - main handlers.lasm").write_text("...")
    (casts / "BehaviorScript 94.lasm").write_text("...")  # bytecode only — no recovered source
    (casts / "CastScript 49 -   .ls").write_text("on mouseUp\n  go to frame 5\nend\n")
    chunks = prays / "front" / "chunks"
    chunks.mkdir(parents=True)
    (chunks / "MCsL-652.json").write_text(
        '{"entries": [{"name": "Internal", "filePath": "", "minMember": 1, "maxMember": 161},'
        ' {"name": "shared", "filePath": "libs\\\\shared.cst", "minMember": 1, "maxMember": 9}]}'
    )
    (chunks / "KEY_-3.json").write_text('{"broken": "\\x invalid json')  # upstream emitter bug
    (prays / "front_decompiled.dir").write_bytes(b"RIFX....")


def test_version_from_output_picks_director_line() -> None:
    out = "ProjectorRays 0.2.1-pre\nMacromedia Director MX 2004 (10.0)\n"
    assert _version_from_output(out) == "Macromedia Director MX 2004 (10.0)"
    assert _version_from_output("Codec unsupported: whatever\n") == ""


def test_director_era_maps_major_version() -> None:
    assert "MX 2004" in _director_era("Macromedia Director MX 2004 (10.0)")
    assert "Win98/2000" in _director_era("Macromedia Director 8.5 (8.5)")
    assert _director_era("Macromedia Director (99.0)") == ""
    assert _director_era("") == ""


def test_harvest_scripts_builds_inventory_with_handlers(tmp_path: Path) -> None:
    prays = tmp_path / "prays"
    _make_dump_tree(prays)
    inv = _harvest_scripts(prays)
    # 3 distinct members: MovieScript 3, BehaviorScript 94 (lasm-only), CastScript 49
    assert len(inv) == 3
    ms = next(e for e in inv if e.get("member") == 3)
    assert ms["script_type"] == "MovieScript"
    assert ms["name"] == "main handlers"
    assert ms["handlers"] == ["startMovie", "createstrips", "updatemaintext"]
    assert "source" in ms and "bytecode_asm" in ms
    bs = next(e for e in inv if e.get("member") == 94)
    assert bs["script_type"] == "BehaviorScript"
    assert "source" not in bs  # bytecode only — source recovery failed for this member
    cs = next(e for e in inv if e.get("member") == 49)
    assert "name" not in cs  # blank name is dropped, not stored as whitespace


def test_harvest_mcsl_reads_casts_and_survives_broken_json(tmp_path: Path) -> None:
    prays = tmp_path / "prays"
    _make_dump_tree(prays)
    casts = _harvest_mcsl_casts(prays)
    assert [c["name"] for c in casts] == ["Internal", "shared"]
    external = [c for c in casts if c["file_path"]]
    assert len(external) == 1 and external[0]["file_path"].endswith("shared.cst")


def test_read_lingo_source_concatenates_ls_only(tmp_path: Path) -> None:
    prays = tmp_path / "prays"
    _make_dump_tree(prays)
    src = _read_lingo_source(prays)
    assert "createstrips" in src and "mouseUp" in src
    assert "..." not in src  # .lasm content is not part of the source corpus


@pytest.mark.asyncio
async def test_sidecar_flow_harvests_dump_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full side-car flow with a stubbed ``docker exec``: the stub plays ProjectorRays by writing
    the dump tree onto the 'shared mount'; the reader harvests version/era, inventory, MCsL
    external casts, endpoints — and persists director-report.json under analysis/director/."""
    target = tmp_path / "front.dir"
    _make_rifx(target)

    async def fake_decompile(url, target, runtime, *, outdir, timeout, options=None):
        # emulate the side-car client contract: clear + repopulate outdir, return version/log/status
        _clear(outdir)
        _make_dump_tree(outdir)
        casts = outdir / "front" / "casts" / "Internal"
        (casts / "MovieScript 1 - net.ls").write_text(
            'on getdata\n  getNetText("http://www.example.net/cgi/search")\nend\n'
        )
        return SidecarResult(
            outdir=Path(outdir),
            version="Macromedia Director MX 2004 (10.0)",
            log="Decompiled Macromedia Director MX 2004 (10.0) movie front.dir",
            status="ok",
        )

    monkeypatch.setattr(director_mod, "decompile", fake_decompile)
    monkeypatch.setattr(DirectorDeepReader, "available", property(lambda self: True))
    reader = DirectorDeepReader(url="http://sidecar:8000")
    out = await reader.deep_read_binary(str(target), _kb())
    kinds = [f.kind for f in out]

    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "ok" and dec.detail["lingo_sources"] == 3
    assert dec.detail["unprotected_movie"] == "front_decompiled.dir"
    tool = next(f for f in out if f.kind == "toolchain")
    assert "MX 2004" in tool.detail["director_version"] and "XP" in tool.detail["era_hint"]
    inv = next(f for f in out if f.detail.get("via") == "projectorrays-scripts")
    assert inv.detail["script_counts"]["MovieScript"] == 2
    assert "startMovie" in inv.detail["handlers"]
    ext = next(f for f in out if f.detail.get("via") == "mcsl")
    assert ext.detail["references"][0].endswith("shared.cst")
    url = next(f for f in out if f.kind == "dead-link")
    assert url.detail["url"] == "http://www.example.net/cgi/search"
    net = next(f for f in out if f.detail.get("via") == "lingo-source")
    assert net.detail["needs_llm_opinion"]

    report_f = next(f for f in out if f.kind == "artifact")
    report = json.loads(Path(report_f.detail["report_path"]).read_text())
    assert report["director_version"] == "Macromedia Director MX 2004 (10.0)"
    assert report["lingo_source_count"] == 3
    assert report["external_casts"][0]["file_path"].endswith("shared.cst")
    assert report["urls"] == ["http://www.example.net/cgi/search"]
    assert report["run_recipe_hints"]["era_os_hint"]
    assert "re-deep-read" not in kinds  # nothing degraded


@pytest.mark.asyncio
async def test_sidecar_empty_decompile_is_honest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ProjectorRays producing nothing → decompile finding status=empty with the log tail, report
    still written (documents the failed recovery), no phantom inventory."""
    target = tmp_path / "locked.dxr"
    _make_rifx(target)

    async def fake_decompile(url, target, runtime, *, outdir, timeout, options=None):
        _clear(outdir)  # side-car produced nothing — empty tree
        return SidecarResult(
            outdir=Path(outdir),
            version="Codec unsupported: whatever",
            log="Error: could not read movie",
            status="empty",
        )

    monkeypatch.setattr(director_mod, "decompile", fake_decompile)
    monkeypatch.setattr(DirectorDeepReader, "available", property(lambda self: True))
    reader = DirectorDeepReader(url="http://sidecar:8000")
    out = await reader.deep_read_binary(str(target), _kb())
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "empty"
    assert "could not read movie" in dec.detail["log_tail"]
    assert not any(f.kind == "toolchain" for f in out)  # no version → no era fact
    report_f = next(f for f in out if f.kind == "artifact")
    report = json.loads(Path(report_f.detail["report_path"]).read_text())
    assert report["script_count"] == 0 and report["director_version"] is None


def test_rerun_clears_stale_dump(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rerun must NOT inherit a prior run's .ls (false success) — the prays dir is cleared."""
    target = tmp_path / "front.dir"
    _make_rifx(target)
    root = analysis_root(str(target), "director")
    stale = root / "prays" / "front" / "casts" / "Internal"
    stale.mkdir(parents=True)
    (stale / "MovieScript 9 - stale.ls").write_text("on stale\nend\n")

    async def fake_decompile(url, target, runtime, *, outdir, timeout, options=None):
        _clear(outdir)  # the client clears stale output before writing — a rerun inherits nothing
        return SidecarResult(outdir=Path(outdir), status="empty")

    monkeypatch.setattr(director_mod, "decompile", fake_decompile)
    monkeypatch.setattr(DirectorDeepReader, "available", property(lambda self: True))
    reader = DirectorDeepReader(url="http://sidecar:8000")
    import asyncio

    out = asyncio.run(reader.deep_read_binary(str(target), _kb()))
    dec = next(f for f in out if f.kind == "decompile")
    assert dec.detail["status"] == "empty" and dec.detail["scripts"] == 0


# ---------------------------------------------------------------------------
# Afterburner ABMP map parser + Xtra inventory
# ---------------------------------------------------------------------------

from autopsy.readers.director import (  # noqa: E402
    _afterburner_chunks,
    _read_cast_corpus,
    _read_varint,
    _xtra_findings,
)


def _varint(n: int) -> bytes:
    """Encode the Afterburner varint (7-bit groups, MSB-first, high bit = continue)."""
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    return bytes(reversed(out))


def _make_afterburner_file(path: Path, *, little_endian: bool = False) -> None:
    """A minimal REAL Afterburner container: Fver/Fcdr/ABMP/FGEI with an ILS chunk (Lnam) and a
    separately-deflated Lscr entry — the structure ProjectorRays' readAfterburnerMap parses."""

    def cc(tag: bytes) -> bytes:
        return tag[::-1] if little_endian else tag

    lscr_data = b'on startMovie\n  getNetText("http://host-ab.invalid/x")\nend\nNETLINGO.X32'
    lnam_data = b"startMovie\x00getNetText\x00"
    lscr_comp = zlib.compress(lscr_data)
    # ILS (map id 2) holds small chunks back-to-back: varint id + raw bytes
    ils_plain = _varint(3) + lnam_data
    ils_comp = zlib.compress(ils_plain)

    fver = _varint(0x400)
    fcdr_comp = zlib.compress(b"\x00\x00")  # 0 compression types — table is unused by the parser
    abmp_entries = (
        _varint(2)
        + _varint(0)
        + _varint(len(ils_comp))
        + _varint(len(ils_plain))
        + _varint(0)
        + cc(b"ILS ")
        + _varint(3)
        + _varint(0)
        + _varint(len(lnam_data))
        + _varint(len(lnam_data))
        + _varint(0)
        + cc(b"Lnam")
        + _varint(4)
        + _varint(len(ils_comp))
        + _varint(len(lscr_comp))
        + _varint(len(lscr_data))
        + _varint(0)
        + cc(b"Lscr")
    )
    abmp_plain = _varint(0) + _varint(0) + _varint(3) + abmp_entries
    abmp_comp = zlib.compress(abmp_plain)
    body = (
        cc(b"Fver")
        + _varint(len(fver))
        + fver
        + cc(b"Fcdr")
        + _varint(len(fcdr_comp))
        + fcdr_comp
        + cc(b"ABMP")
        + _varint(len(abmp_comp) + len(_varint(0)) + len(_varint(len(abmp_plain))))
        + _varint(0)
        + _varint(len(abmp_plain))
        + abmp_comp
        + cc(b"FGEI")
        + _varint(0)
        + ils_comp
        + lscr_comp
    )
    magic = b"XFIR" if little_endian else b"RIFX"
    codec = cc(b"FGDM")
    path.write_bytes(magic + struct.pack(">I", len(body) + 4) + codec + body)


def test_varint_roundtrip() -> None:
    for n in (0, 1, 127, 128, 300, 0xFFFF, 0x0FFFFFFF):
        assert _read_varint(_varint(n), 0) == (n, len(_varint(n)))
    with pytest.raises(ValueError):
        _read_varint(b"\x80\x80", 0)  # truncated continuation


def test_abmp_map_parses_big_endian(tmp_path: Path) -> None:
    f = tmp_path / "art.dcr"
    _make_afterburner_file(f)
    chunks = _afterburner_chunks(f.read_bytes())
    assert chunks is not None
    tags = [t for t, _ in chunks]
    assert "Lnam" in tags and "Lscr" in tags
    lscr = next(b for t, b in chunks if t == "Lscr")
    assert b"host-ab.invalid" in lscr  # the separately-deflated entry was inflated via the map
    lnam = next(b for t, b in chunks if t == "Lnam")
    assert b"getNetText" in lnam  # the ILS-carried chunk was recovered


def test_abmp_map_parses_little_endian(tmp_path: Path) -> None:
    f = tmp_path / "art-le.dcr"
    _make_afterburner_file(f, little_endian=True)
    chunks = _afterburner_chunks(f.read_bytes())
    assert chunks is not None
    assert {t for t, _ in chunks} >= {"Lnam", "Lscr"}


def test_abmp_non_afterburned_returns_none(tmp_path: Path) -> None:
    f = tmp_path / "plain.dir"
    _make_rifx(f)
    assert _afterburner_chunks(f.read_bytes()) is None
    assert _afterburner_chunks(b"garbage") is None


def test_corrupt_abmp_falls_back_to_sweep(tmp_path: Path) -> None:
    """A mangled map must not lose the corpus — the heuristic zlib sweep still recovers strings."""
    f = tmp_path / "corrupt.dcr"
    _make_afterburner_file(f)
    data = bytearray(f.read_bytes())
    idx = data.find(b"ABMP")
    data[idx : idx + 4] = b"XXXX"  # break the map walk
    f.write_bytes(bytes(data))
    corpus = _read_cast_corpus(str(f))
    assert "host-ab.invalid" in corpus  # sweep found the deflated Lscr anyway


def test_chunkmap_uses_abmp_histogram_for_afterburned(tmp_path: Path) -> None:
    f = tmp_path / "art.dcr"
    _make_afterburner_file(f)
    out = _rifx_chunkmap_findings(str(f))
    assert len(out) == 1
    assert out[0].detail["format"] == "rifx-afterburner"
    assert out[0].detail["chunk_counts"]["Lscr"] == 1
    assert "Lnam" in out[0].detail["chunks"]


def test_afterburned_net_hunt_via_map(tmp_path: Path) -> None:
    """The endpoint hunt now sees the map-inflated Lingo of an afterburned cast."""
    f = tmp_path / "art.dcr"
    _make_afterburner_file(f)
    out = _cast_endpoint_findings(str(f))
    assert out and any("getNetText" in b["block"] for b in out[0].detail["net_call_blocks"])


def test_xtra_scan_lists_declared_plugins(tmp_path: Path) -> None:
    f = tmp_path / "art.dcr"
    _make_afterburner_file(f)
    out = _xtra_findings(str(f))
    assert len(out) == 1
    assert out[0].detail["required_xtras"] == ["NETLINGO.X32"]
    assert "network" not in str(out[0].detail).lower().replace(
        "required", ""
    )  # names only, no judgment


def test_xtra_scan_dedups_case_insensitively(tmp_path: Path) -> None:
    f = tmp_path / "x.dir"
    _make_uncompressed_cast(f, b"Netlingo.x32 ... NETLINGO.X32 ... FileIO.x16")
    out = _xtra_findings(str(f))
    xtras = out[0].detail["required_xtras"]
    assert len([x for x in xtras if x.lower() == "netlingo.x32"]) == 1
    assert any(x.lower() == "fileio.x16" for x in xtras)


def test_corpus_cache_invalidates_on_rewrite(tmp_path: Path) -> None:
    """A job re-run that rewrites the same workspace path must never serve a stale corpus."""
    f = tmp_path / "art.dir"
    _make_uncompressed_cast(f, b"OldXtra.x32")
    assert "OldXtra.x32" in _read_cast_corpus(str(f))
    import os

    _make_uncompressed_cast(f, b"NewXtra.x32 padded differently")
    os.utime(f, ns=(1, 1))  # force a distinct mtime even on coarse filesystems
    fresh = _read_cast_corpus(str(f))
    assert "NewXtra.x32" in fresh and "OldXtra.x32" not in fresh


def test_lingo_urls_win_over_computed_endpoint_note() -> None:
    """When literal URLs exist, the 'computed at runtime' fallback note must NOT also fire."""
    src = (
        'on startMovie\n  getNetText("http://host-x.invalid/feed")\n'
        "  gotoNetPage computedBase & page\nend"
    )
    out = _lingo_source_to_findings("/x/a.dir", src)
    dead = [f for f in out if f.kind == "dead-link"]
    assert len(dead) == 1 and dead[0].detail["url"] == "http://host-x.invalid/feed"


def test_harvest_scripts_stray_dump_at_root(tmp_path: Path) -> None:
    """A .ls directly under the out dir gets empty cast attribution, not the out-dir name."""
    prays = tmp_path / "prays"
    prays.mkdir()
    (prays / "MovieScript 1 - loose.ls").write_text("on go\nend\n")
    inv = _harvest_scripts(prays)
    assert inv[0]["cast"] == "" and inv[0]["member"] == 1


import os  # noqa: E402

_FIXTURES = os.environ.get("AUTOPSY_TEST_DIRECTOR_FIXTURES", "")


@pytest.mark.skipif(
    not (_FIXTURES and any(Path(_FIXTURES).glob("*.dcr"))),
    reason="set AUTOPSY_TEST_DIRECTOR_FIXTURES=<dir with real .dcr> to run",
)
def test_real_dcr_abmp_parses() -> None:
    """Against a REAL afterburned movie (opt-in): the map parses, tags look like Director chunks."""
    for p in Path(_FIXTURES).glob("*.dcr"):
        data = p.read_bytes()
        chunks = _afterburner_chunks(data)
        assert chunks, f"{p.name}: ABMP map did not parse"
        tags = {t for t, _ in chunks}
        assert tags & {"CASt", "Lscr", "Lnam", "KEY*", "DRCF"}, f"{p.name}: unexpected tags {tags}"


def test_analysis_root_stays_outside_archive_unpacked_tree(tmp_path: Path) -> None:
    """A ``<archive>.unpacked/`` workspace member maps BESIDE the artwork tree, never inside it —
    injected analysis output must not surface as members on a later static round."""
    member = tmp_path / "jobs" / "j1" / "windir-work.zip.unpacked" / "sub" / "stanza.dir"
    root = analysis_root(str(member), "director")
    assert ".unpacked" not in str(root)
    assert root == tmp_path / "jobs" / "j1" / "analysis" / "director" / root.name


def test_director_era_parses_unparenthesised_version() -> None:
    """Pre-MX version lines have no parens — 'Macromedia Director 8.5#321' (the classic-Mac Director projector case)."""
    assert "Win98/2000" in _director_era("Macromedia Director 8.5#321")
    assert "1997" in _director_era("Macromedia Director 6.0")
