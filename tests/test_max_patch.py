"""Tests for the Max/MSP/Jitter patch reader (object graph + capability + endpoints + externals).

Fixtures are SYNTHETIC — a minimal ``.maxpat`` JSON built inline — so the repo carries no real
artwork. The module is validated against real Max/MSP installation patches out-of-tree.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.model import Confidence, IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.max_patch import max_patch

# --------------------------------------------------------------------------- fixtures


def _newobj(oid: str, text: str) -> dict:
    return {"box": {"maxclass": "newobj", "id": oid, "text": text, "numinlets": 1, "numoutlets": 1}}


def _message(oid: str, text: str) -> dict:
    return {"box": {"maxclass": "message", "id": oid, "text": text}}


def _ui(oid: str, maxclass: str) -> dict:
    return {"box": {"maxclass": maxclass, "id": oid}}


def _line(src: str, dst: str) -> dict:
    return {"patchline": {"source": [src, 0], "destination": [dst, 0]}}


def _maxpat(boxes: list[dict], lines: list[dict] | None = None, major: int = 5) -> str:
    return json.dumps(
        {
            "patcher": {
                "fileversion": 1,
                "appversion": {"major": major, "minor": 1, "revision": 9},
                "boxes": boxes,
                "lines": lines or [],
            }
        }
    )


def _write(tmp_path: Path, name: str, content: str) -> str:
    p = tmp_path / name
    p.write_text(content)
    return str(p)


# --------------------------------------------------------------------------- registration


def test_max_patch_self_registered() -> None:
    import autopsy.static.tools  # noqa: F401  triggers auto-import

    names = {spec.name for spec in REGISTRY.all()}
    assert "max_patch" in names
    spec = REGISTRY.get("max_patch")
    assert 1 in spec.phases and 3 in spec.phases
    assert ".maxpat" in spec.handles_ext and ".mxf" in spec.handles_ext
    assert ".mxb" in spec.handles_ext  # regression: .mxb was handled in code but not dispatched


def test_catalog_and_tool_extensions_agree() -> None:
    """Regression: the max_msp catalog extensions must be a subset of what the tool registers for —
    else an advertised extension (.mxb) never reaches the tool."""
    from autopsy.runtime.catalog import load_catalog

    spec = REGISTRY.get("max_patch")
    mod = next(m for m in load_catalog()[0] if m.id == "max_msp")
    assert set(mod.extensions) <= set(spec.handles_ext), (
        f"catalog advertises {set(mod.extensions) - set(spec.handles_ext)} the tool won't run on"
    )


# --------------------------------------------------------------------------- container / version


def test_reports_max_major_and_counts(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat(
        [_newobj("obj-1", "metro 100"), _newobj("obj-2", "+ 1"), _ui("obj-3", "toggle")],
        [_line("obj-3", "obj-1")],
        major=6,
    )
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    ct = next(f for f in findings if f.kind == "content-type")
    assert ct.layer is Layer.GUEST
    assert ct.detail["module_id"] == "max_msp"
    assert ct.detail["max_major"] == 6
    assert ct.detail["object_count"] == 3
    assert ct.detail["patchline_count"] == 1
    assert "Max 6" in ct.summary


# --------------------------------------------------------------------------- network capability


def test_jit_uldl_is_a_network_capability(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat([_newobj("obj-1", "jit.uldl"), _newobj("obj-2", "jit.str.regexp @re foo")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    cap = next(
        f for f in findings if f.kind == "dependency" and f.detail.get("signal") == "capability"
    )
    assert cap.layer is Layer.NETWORK
    assert cap.detail["capability"] == "http"
    assert cap.detail["reaches_network"] is True
    assert cap.confidence.value == "high"


def test_serial_is_a_host_capability_not_network(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat([_newobj("obj-1", "serial a 9600")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    cap = next(f for f in findings if f.detail.get("signal") == "capability")
    assert cap.detail["capability"] == "serial"
    assert cap.layer is Layer.HOST
    assert cap.detail["reaches_network"] is False


# --------------------------------------------------------------------------- endpoints


def test_url_in_message_box_becomes_an_endpoint(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat(
        [
            _newobj("obj-1", "jit.uldl"),
            _message("obj-2", "download http://example.org/feed.txt matrix"),
        ]
    )
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    eps = [f for f in findings if f.kind == "dead-link"]
    assert any(f.detail["url"] == "http://example.org/feed.txt" for f in eps)
    ep = next(f for f in eps if f.detail["url"] == "http://example.org/feed.txt")
    assert ep.layer is Layer.NETWORK
    assert "301" in ep.detail["handling"]  # flags the http→https redirect trap


def test_udpsend_host_port_becomes_an_endpoint(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat([_newobj("obj-1", "udpsend 192.168.0.42 7400")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    eps = [f for f in findings if f.kind == "dead-link"]
    assert any(f.detail["url"] == "192.168.0.42:7400" for f in eps)


def test_udpreceive_port_only_is_a_listen_endpoint(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Regression: `udpreceive <port>` (port-only listen) was missed by the host+port pattern."""
    src = _maxpat([_newobj("obj-1", "udpreceive 7000")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    eps = [f for f in findings if f.kind == "dead-link"]
    assert any(f.detail["url"] == "*:7000" for f in eps)


def test_sadam_camelcase_is_detected(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Regression: sadam.udpSender (CamelCase) vs lowercase capability keys — case-insensitive match."""
    src = _maxpat([_newobj("obj-1", "sadam.udpSender 224.0.0.1 7400")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    assert any(f.detail.get("capability") == "udp" for f in findings)  # capability detected
    assert any(f.kind == "dead-link" and f.detail["url"] == "224.0.0.1:7400" for f in findings)
    ext = [f for f in findings if f.detail.get("signal") == "candidate-externals"]
    assert not any("sadam" in c.lower() for f in ext for c in f.detail["candidate_externals"])


def test_rnbo_is_stock_not_external(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Regression: rnbo~ (RNBO, ships with modern Max, newer than the py2max DB) is stock."""
    src = _maxpat([_newobj("obj-1", "rnbo~"), _newobj("obj-2", "metro 100")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    ext = [f for f in findings if f.detail.get("signal") == "candidate-externals"]
    assert not any("rnbo" in c for f in ext for c in f.detail["candidate_externals"])


# --------------------------------------------------------------------------- externals + regression


def test_third_party_external_is_a_candidate(tmp_path: Path, empty_kb: IntakeReport) -> None:
    src = _maxpat([_newobj("obj-1", "cv.jit.faces"), _newobj("obj-2", "metro 100")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    ext = next(f for f in findings if f.detail.get("signal") == "candidate-externals")
    assert "cv.jit.faces" in ext.detail["candidate_externals"]
    assert "metro" not in ext.detail["candidate_externals"]  # stock


def test_message_data_is_not_mistaken_for_an_external(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """Regression: a message box's text ('download http://…', '200') is DATA, never an object class."""
    src = _maxpat(
        [
            _newobj("obj-1", "jit.uldl"),
            _message("obj-2", "download http://example.org/x.txt matrix"),
            _message("obj-3", "200"),
            _newobj("obj-4", "* 0.5"),  # stock math op, must not be flagged
        ]
    )
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    ext = [f for f in findings if f.detail.get("signal") == "candidate-externals"]
    candidates = ext[0].detail["candidate_externals"] if ext else []
    for polluter in ("download", "200", "*", "http://example.org/x.txt"):
        assert polluter not in candidates


def test_offline_patch_has_no_network_findings(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """The artist's '_recorded'/offline variant reaches nothing — a clean discriminator."""
    src = _maxpat([_newobj("obj-1", "metro 200"), _newobj("obj-2", "+ 1"), _ui("obj-3", "flonum")])
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    assert not [f for f in findings if f.kind == "dead-link"]
    assert not [f for f in findings if f.detail.get("signal") == "capability"]


# --------------------------------------------------------------------------- subpatcher recursion


def test_recurses_into_subpatchers(tmp_path: Path, empty_kb: IntakeReport) -> None:
    inner = {"boxes": [_newobj("obj-9", "jit.uldl")], "lines": []}
    boxes = [{"box": {"maxclass": "newobj", "id": "obj-1", "text": "p sub", "patcher": inner}}]
    src = _maxpat(boxes)
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    ct = next(f for f in findings if f.kind == "content-type")
    assert ct.detail["subpatcher_count"] == 1
    assert any(
        f.detail.get("capability") == "http" for f in findings
    )  # net object inside the subpatcher


# --------------------------------------------------------------------------- .mxf + degradation


def test_mxf_binary_degrades_and_scans_strings(tmp_path: Path, empty_kb: IntakeReport) -> None:
    p = tmp_path / "frozen.mxf"
    p.write_bytes(b"mx@c\x00\x00\x00\x10padding http://example.net/live.dat more\x00bytes")
    findings = max_patch(str(p), empty_kb)
    assert any(f.kind == "note" and "sidecar" in f.summary for f in findings)
    assert any(
        f.kind == "dead-link" and f.detail["url"] == "http://example.net/live.dat" for f in findings
    )


def test_garbage_maxpat_degrades_to_note(tmp_path: Path, empty_kb: IntakeReport) -> None:
    findings = max_patch(_write(tmp_path, "broken.maxpat", "{not valid json"), empty_kb)
    assert findings and all(f.kind == "note" for f in findings)


def test_non_max_json_says_nothing(tmp_path: Path, empty_kb: IntakeReport) -> None:
    findings = max_patch(_write(tmp_path, "other.maxpat", '{"unrelated": true}'), empty_kb)
    assert all(f.kind == "note" for f in findings)  # no 'patcher' → parse raises → single note


# --------------------------------------------------------------------------- analyst wiring
# The analyst consumes this module through TWO generic seams: (1) the static tool's findings fold
# into kb.findings (facts), and (2) the runtime catalog classifies the member as max_msp so the
# analyst gets the module's investigation_hints/env_recipe (guidance). Lock both so neither regresses.


def test_catalog_classifies_maxpat_and_mxf_as_max_msp() -> None:
    from autopsy.runtime.catalog import load_catalog

    mods, _ = load_catalog()
    mm = next(m for m in mods if m.id == "max_msp")

    # .maxpat JSON → content marker '"patcher"' → HIGH
    maxpat = mm.matches("x.maxpat", b'{"patcher":{"appversion":{"major":8},"boxes":[]}}', None)
    assert maxpat is not None and maxpat.module_id == "max_msp"
    assert maxpat.confidence.value == "high"

    # .mxf frozen → magic 'mx@c' @0 → HIGH
    mxf = mm.matches("x.mxf", b"mx@c\x00\x00\x00\x10rest of the frozen patch", None)
    assert mxf is not None and mxf.module_id == "max_msp"
    assert mxf.confidence.value == "high"


def test_static_findings_fold_into_kb(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """The tool's findings are what the analyst reads — confirm they're well-formed & module-tagged."""
    src = _maxpat(
        [_newobj("obj-1", "jit.uldl"), _message("obj-2", "download http://x.org/a matrix")]
    )
    findings = max_patch(_write(tmp_path, "p.maxpat", src), empty_kb)
    assert findings  # non-empty: the analyst has something to consume
    assert any(f.detail.get("module_id") == "max_msp" for f in findings)
    assert any(
        f.detail.get("needs_llm_opinion") for f in findings
    )  # explicit hand-off to the analyst


# ---------------------------------------------------------------------------
# The Max 2.x/3.x patcher generations: the binary ('pmax') stream and its text ('max v2;') twin.
# Both are the SAME statement language, so both must land on the same findings. Fixtures are
# synthetic bytes built to the format derived in the module docstring — no files on disk.
# ---------------------------------------------------------------------------

_PMAX_HEADER = b"\x02\x00\x00\x00pmax"


class _Pmax:
    """Builds a 'pmax' token stream the way Max wrote one: ids from 0x71, statements end with 0xa0."""

    def __init__(self) -> None:
        self.buf = bytearray(_PMAX_HEADER)
        self.ids: dict[str, int] = {}
        self.next_id = 0x71

    def _sym(self, name: str) -> None:
        known = self.ids.get(name)
        if known is not None:  # back-reference: the bare id byte
            self.buf.append(known)
            return
        self.ids[name] = self.next_id
        self.buf.append(self.next_id)
        self.buf += name.encode("mac-roman") + b"\x00"
        self.next_id += 1

    def stmt(self, *tokens: object) -> _Pmax:
        for tok in tokens:
            if isinstance(tok, int):
                if tok <= 0x1F:  # inline small int
                    self.buf.append(0x50 + tok)
                elif tok <= 0xFF:  # 0x11 = one-byte payload
                    self.buf += bytes([0x11, tok])
                else:  # 0x12 = two-byte little-endian payload
                    self.buf += bytes([0x12]) + tok.to_bytes(2, "little")
            else:
                self._sym(str(tok))
        self.buf.append(0xA0)
        return self

    def bytes(self) -> bytes:
        return bytes(self.buf)


def test_pmax_binary_patch_is_walked(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """The tutorial patch, byte-identical in shape to the real one: objects, lines, full coverage."""
    p = (
        _Pmax()
        .stmt("v2")
        .stmt("#N", "vpatcher", 109, 79, 200, 211)
        .stmt("#P", "newex", 39, 81, 49, 10, 0, "print")
        .stmt("#P", "message", 39, 37, 50, 10, 0, "Hello!")
        .stmt("#P", "connect", 0, 0, 1, 0)
        .stmt("#P", "pop")
    )
    f = tmp_path / "1. Saying Hello"  # NO extension — the real Mac case
    f.write_bytes(p.bytes())

    out = max_patch(str(f), empty_kb)
    container = next(x for x in out if x.kind == "content-type")
    assert container.detail["container"] == "max-patch-binary"
    assert container.detail["distinct_classes"] == ["print"]  # 'pop' is structure, not an object
    assert container.detail["patchline_count"] == 1
    assert container.detail["walk_coverage"] == "full"
    assert container.confidence == Confidence.HIGH


def test_pmax_capability_object_reaches_the_network_layer(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A binary patch is mined for capability objects exactly like a .maxpat — same downstream path."""
    p = (
        _Pmax()
        .stmt("v2")
        .stmt("#N", "vpatcher", 0, 0, 100, 100)
        .stmt("#P", "newex", 10, 10, 40, 10, 0, "serial", "a", 9600)
        .stmt("#P", "pop")
    )
    f = tmp_path / "robocam"
    f.write_bytes(p.bytes())

    out = max_patch(str(f), empty_kb)
    caps = [x for x in out if x.kind == "dependency" and "reaches host IO" in x.summary]
    assert any("serial" in x.summary for x in caps), [x.summary for x in out]


def test_pmax_back_references_resolve(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A symbol is named ONCE; later statements carry only its id. Both boxes must be counted."""
    p = (
        _Pmax()
        .stmt("v2")
        .stmt("#N", "vpatcher", 0, 0, 100, 100)
        .stmt("#P", "newex", 10, 10, 40, 10, 0, "metro")
        .stmt("#P", "newex", 10, 30, 40, 10, 0, "metro")  # '#P'/'newex'/'metro' are all back-refs
        .stmt("#P", "pop")
    )
    f = tmp_path / "twice"
    f.write_bytes(p.bytes())

    container = next(x for x in max_patch(str(f), empty_kb) if x.kind == "content-type")
    assert container.detail["object_count"] == 2
    assert container.detail["distinct_classes"] == ["metro"]


def test_pmax_truncated_stream_reports_partial_coverage(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    """A stream that never reaches '#P pop' is reported PARTIAL — never passed off as complete."""
    p = _Pmax().stmt("v2").stmt("#N", "vpatcher", 0, 0, 100, 100)
    p.stmt("#P", "newex", 10, 10, 40, 10, 0, "print")
    f = tmp_path / "cut"
    f.write_bytes(p.bytes() + b"\x0f\x0f\x0f")  # trailing bytes the walk cannot interpret

    container = next(x for x in max_patch(str(f), empty_kb) if x.kind == "content-type")
    assert container.detail["walk_coverage"].startswith("partial")
    assert container.confidence == Confidence.MEDIUM


def test_text_patch_reads_like_its_binary_twin(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """'max v2;' text form: same language, same state, same findings."""
    f = tmp_path / "patch.DK"
    f.write_bytes(
        b"max v2;\r"
        b"#N vpatcher 31 40 566 480;\r"
        b"#P newex 185 284 83 196617 serial a 9600;\r"
        b"#P comment 117 255 50 196617 MIDI chan;\r"
        b"#P connect 0 0 1 0;\r"
        b"#P pop;\r"
    )

    out = max_patch(str(f), empty_kb)
    container = next(x for x in out if x.kind == "content-type")
    assert container.detail["container"] == "max-patch-text"
    assert "serial" in container.detail["distinct_classes"]
    assert container.detail["patchline_count"] == 1
    assert any("serial" in x.summary and "reaches host IO" in x.summary for x in out)


def test_non_patch_binary_is_not_claimed(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """A file that merely contains the word does NOT get read as a patch (magic is at offset 0/4)."""
    f = tmp_path / "notes.txt"
    f.write_bytes(b"this text mentions pmax and max v2; in passing\n")
    assert max_patch(str(f), empty_kb) == []


def test_extension_less_patch_reaches_the_tool(tmp_path: Path, empty_kb: IntakeReport) -> None:
    """Regression: the classic-Mac case — no extension, so only ``handles_magic`` can route it.

    The static phase filtered tools by suffix alone, so a Max 2.x patch named ``patch_demo1&4.NY``
    was never handed to any tool: the reader worked, the pipeline just never called it.
    """
    from autopsy.domain.phases.static import _tool_applies

    spec = REGISTRY.get("max_patch")
    assert spec.handles_magic  # the tool declares content-based routing

    binary = tmp_path / "patch_demo1&4.NY"
    binary.write_bytes(_Pmax().stmt("v2").stmt("#N", "vpatcher", 0, 0, 10, 10).bytes())
    text = tmp_path / "patch_demo1&4.DK"
    text.write_bytes(b"max v2;\r#N vpatcher 0 0 10 10;\r#P pop;\r")
    other = tmp_path / "READ ME"
    other.write_bytes(b"just a note\n")

    for f in (binary, text):
        assert _tool_applies(
            str(f), spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS
        ), f.name
    assert not _tool_applies(
        str(other), spec.handles_ext, spec.handles_magic, analysis=STATIC_ANALYSIS
    )


# ---------------------------------------------------------------------------
# The recovered text form. A Max 2.x/3.x patch is a binary blob to every other tool, so without
# writing the statements back out the analyst only ever sees findings ABOUT the work, never the
# work: the report chapter "the artist's hand" stays empty while 46 of the artist's own comment
# boxes sit unread inside the file.
# ---------------------------------------------------------------------------


def test_pmax_writes_the_recovered_patcher_as_source(
    tmp_path: Path, empty_kb: IntakeReport
) -> None:
    work = tmp_path / "bundle.zip.unpacked" / "lc475"
    work.mkdir(parents=True)
    f = work / "artwork.NY"  # no extension of its own, as on the real disk
    f.write_bytes(
        _Pmax()
        .stmt("v2")
        .stmt("#N", "vpatcher", 0, 0, 100, 100)
        .stmt("#P", "newex", 10, 10, 40, 9, "metro", 34)
        .stmt("#P", "comment", 12, 30, 60, 9, "headtracking", "on/off")
        .stmt("#P", "connect", 0, 0, 1, 0)
        .stmt("#P", "pop")
        .bytes()
    )

    out = max_patch(str(f), empty_kb)
    dec = next(x for x in out if x.kind == "decompile")
    text = Path(dec.detail["path"]).read_text()

    assert text.splitlines()[0] == "max v2;"
    assert "#P newex 10 10 40 9 metro 34;" in text
    assert "#P comment 12 30 60 9 headtracking on/off;" in text  # the artist's own words
    assert dec.detail["runtime"] == "max" and dec.detail["tool"] == "max_patch-pmax"
    # the typed channel phases/causal.py consumes — a finding alone would be silently invisible
    assert [r.tool for r in empty_kb.decompile_results] == ["max_patch-pmax"]
    assert empty_kb.decompile_results[0].outdir == dec.detail["outdir"]


def test_recovered_source_extension_is_scanned_by_the_causal_pass() -> None:
    """Regression guard: writing the file is useless if the suffix filter drops it again."""
    from autopsy.domain.phases.causal import _CAUSAL_EXTS

    assert ".mxt" in _CAUSAL_EXTS


def test_pmax_decompile_failure_does_not_cost_the_findings(
    tmp_path: Path, empty_kb: IntakeReport, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read-only drive must not lose the analysis — the decompile is a bonus, not the contract."""
    import autopsy.static.tools.max_patch as mod

    monkeypatch.setattr(mod, "_write_pmax_source", lambda *_a, **_k: None, raising=True)
    f = tmp_path / "artwork.NY"
    f.write_bytes(
        _Pmax()
        .stmt("v2")
        .stmt("#N", "vpatcher", 0, 0, 10, 10)
        .stmt("#P", "newex", 1, 1, 20, 9, "metro")
        .stmt("#P", "pop")
        .bytes()
    )

    out = max_patch(str(f), empty_kb)
    assert any(x.kind == "content-type" for x in out)
    assert not [x for x in out if x.kind == "decompile"]


def test_pmax_signed_ints_floats_and_abstraction_args_decode() -> None:
    """Corrections verified against real patches: 0x12 is SIGNED (a clamp `limit -200 200`, not
    65336), 0x14 is a 4-byte int (the box font word 0x00030009 = 196617), 0x24 a 4-byte float, and
    0xc0..0xc9 are the abstraction arguments `#0`..`#9`."""
    from autopsy.static.tools.max_patch import _pmax_statements

    raw = (
        _PMAX_HEADER
        + b"\x71#P\x00\x72newex\x00"
        + b"\x12\x38\xff"
        + b"\x11\xc8"
        + b"\x14\x09\x00\x03\x00"
        + b"\x73limit\x00\xa0"
        + b"\x71\x72"
        + b"\x24"
        + struct.pack("<f", 63.661976)
        + b"\xc1\xa0"
    )
    stmts, lost = _pmax_statements(raw)
    assert lost == 0
    assert stmts[0] == ["#P", "newex", -200, 200, 196617, "limit"]
    assert stmts[1] == ["#P", "newex", 63.661976, "#1"]
