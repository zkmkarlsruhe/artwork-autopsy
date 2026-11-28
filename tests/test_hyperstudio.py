"""HyperStudio stacks: detection (header shape, Finder metadata, player identity), the structural
reader, the graph fold, and the entry-point stance — all on synthetic stacks built here from the
measured layout (see ``readers/hyperstudio.py``). No real stack is committed.
"""

from __future__ import annotations

import asyncio
import struct
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph import build_run_graph
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.runtime_graph import EdgeRelation, NodeRole
from autopsy.readers.hypercard import looks_like_hypercard_stack
from autopsy.readers.hyperstudio import (
    build_hyperstudio_deep_reader,
    looks_like_hyperstudio_stack,
    parse_stack,
)
from autopsy.runtime.catalog import load_catalog
from autopsy.static.tools.entry_point import entry_point
from autopsy.static.tools.mac_resource import carrier_verdict
from tests.test_mac_resource import _build_appledouble, _fork_with

# ---------------------------------------------------------------------------
# Synthetic stack builder (the measured layout)
# ---------------------------------------------------------------------------


def _pstr_even(s: str) -> bytes:
    raw = bytes([len(s)]) + s.encode("mac_roman")
    return raw + (b"\x00" if len(raw) % 2 else b"")


def _alias(mac_path: str) -> bytes:
    """The alias-like file-reference record: u32 0, path, s16 vRefNum<0, u32 dirID, leaf."""
    leaf = mac_path.rsplit(":", 1)[1]
    return b"\x00" * 4 + _pstr_even(mac_path) + struct.pack(">hI", -3, 601) + _pstr_even(leaf)


def _button(oid: int, name: str, top: int = 10, left: int = 20) -> bytes:
    rec = struct.pack(">HH4h", 0x0030, oid, top, left, top + 30, left + 90)
    rec += b"\x00" * (0x1C - len(rec))
    field = bytes([len(name)]) + name.encode("mac_roman")
    return rec + field + b"\x00" * (32 - len(field))


def _card(cid: int, name: str, body: bytes) -> bytes:
    head = bytearray(0x20)
    pname = bytes([len(name)]) + name.encode("mac_roman")
    block = bytes(head) + pname + b"\x00" * (0x40 - len(pname)) + body + b"\xfa\xce"
    return struct.pack(">HI", cid, len(block)) + block[6:]


def _resource(tag: bytes, rid: int, name: str, data: bytes) -> bytes:
    hdr = bytearray(0x44)
    hdr[0:4] = tag
    struct.pack_into(">H", hdr, 4, rid)
    hdr[8] = len(name)
    hdr[9 : 9 + len(name)] = name.encode("mac_roman")
    padded = (len(data) + 3) & ~3
    struct.pack_into(">II", hdr, 0x2C, len(data), padded)
    return bytes(hdr) + data + b"\x00" * (padded - len(data))


def _stack(cards: list[bytes], resources: list[bytes]) -> bytes:
    body = b"".join(cards)
    head = bytearray(0x80)
    struct.pack_into(">IHHHHH", head, 0, 0, len(cards), 0, 5, len(cards) + 1, 40)
    struct.pack_into(">HHI", head, 0x38, 640, 480, 0x80 + len(body))
    return bytes(head) + body + b"".join(resources)


def _home_stack() -> bytes:
    card1 = _card(
        1,
        "intro",
        _button(1, "New Button")
        + _alias("AUTHORDISK:WORK:rooms:room stack")
        + _button(2, "enter")
        + _alias("AUTHORDISK:WORK:SOUNDS:chime"),
    )
    card2 = _card(2, "", _button(3, "New Button"))
    return _stack(
        [card1, card2],
        [
            _resource(b"FntL", 128, "", b"\x00" * 12),
            _resource(b"Snd ", 1, "theme", b"\x80" * 33),  # odd length → padded chain
            _resource(
                b"Actn",
                9,
                "",
                b'\x00\x00MAKE "Cards [one two]\rMOVETOCARD 2\x00http://example.org/x\x00',
            ),
        ],
    )


def _write_work(root: Path) -> Path:
    """A delivered copy: the home stack links a stack in a sub-folder and a sound."""
    (root / "rooms").mkdir(parents=True)
    (root / "SOUNDS").mkdir()
    home = root / "HOME"
    home.write_bytes(_home_stack())
    (root / "rooms" / "room stack").write_bytes(
        _stack([_card(1, "", _alias("AUTHORDISK:WORK:HOME"))], [])
    )
    (root / "SOUNDS" / "chime").write_bytes(b"FORM\x00\x00\x00\x04AIFF")
    return home


def _hypercard_stack() -> bytes:
    """A HyperCard data fork: [u32 size]['STAK'] block header first."""
    return struct.pack(">I", 0x800) + b"STAK" + b"\x00" * (0x800 - 8)


def _finder_sidecar(type_code: bytes, creator: bytes) -> bytes:
    finder = type_code + creator + b"\x00" * 24
    return _build_appledouble({9: finder, 2: _fork_with(b"STR ", b"\x00")})


# ---------------------------------------------------------------------------
# Format reader
# ---------------------------------------------------------------------------


def test_parse_stack_walks_header_cards_and_resource_chain() -> None:
    parsed = parse_stack(_home_stack())
    assert parsed is not None
    assert parsed["chain_ok"] is True
    hdr = parsed["header"]
    assert hdr["card_count"] == 2 and hdr["card_width"] == 640 and hdr["format_word"] == 5
    cards = parsed["cards"]
    assert [c["name"] for c in cards] == ["intro", ""]
    assert cards[0]["buttons"] == 2 and cards[0]["named_buttons"] == ["New Button", "enter"]
    assert [r["path"] for r in parsed["references"]] == [
        "AUTHORDISK:WORK:rooms:room stack",
        "AUTHORDISK:WORK:SOUNDS:chime",
    ]
    assert [(r["tag"], r["name"]) for r in parsed["resources"]] == [
        ("FntL", ""),
        ("Snd ", "theme"),
        ("Actn", ""),
    ]
    assert any("MOVETOCARD 2" in t for t in parsed["action_text"])


def test_a_leaf_that_disagrees_with_its_path_is_not_a_reference() -> None:
    bogus = b"\x00" * 4 + _pstr_even("DISK:a:b") + struct.pack(">hI", -1, 2) + _pstr_even("zzz")
    parsed = parse_stack(_stack([_card(1, "", bogus)], []))
    assert parsed is not None and parsed["references"] == []


def test_detection_is_exclusive_between_hyperstudio_and_hypercard(tmp_path: Path) -> None:
    hs, hc = tmp_path / "hs", tmp_path / "hc"
    hs.write_bytes(_home_stack())
    hc.write_bytes(_hypercard_stack())
    assert looks_like_hyperstudio_stack(str(hs)) and not looks_like_hypercard_stack(str(hs))
    assert looks_like_hypercard_stack(str(hc)) and not looks_like_hyperstudio_stack(str(hc))


def test_a_resource_pointer_off_the_end_is_not_a_stack(tmp_path: Path) -> None:
    data = bytearray(_home_stack())
    struct.pack_into(">I", data, 0x3C, len(data) + 100)
    f = tmp_path / "x"
    f.write_bytes(bytes(data))
    assert not looks_like_hyperstudio_stack(str(f))
    f.write_bytes(b"\x00" * 4096)  # an all-zero blob has no card count
    assert not looks_like_hyperstudio_stack(str(f))


def test_deep_reader_emits_structure_references_and_navigation(tmp_path: Path) -> None:
    home = _write_work(tmp_path / "a.zip.unpacked" / "WORK")
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    findings = asyncio.run(build_hyperstudio_deep_reader().deep_read_binary(str(home), kb))
    runtime = next(f for f in findings if f.kind == "runtime")
    assert runtime.detail["module_id"] == "hyperstudio"
    assert runtime.detail["named_cards"] == ["intro"]
    assert runtime.detail["embedded_sounds"] == ["theme"]
    ref = next(f for f in findings if f.kind == "file-reference")
    # resolved by path tail on this copy, relative to the stack — not by bare basename
    assert ref.detail["references"] == ["SOUNDS/chime", "rooms/room stack"]
    assert ref.detail["navigates"] == ["rooms/room stack"]
    assert any(
        f.kind == "dead-link" and f.detail["url"] == "http://example.org/x" for f in findings
    )

    kb.findings.extend(findings)
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    home_id, room_id = "WORK/HOME", "WORK/rooms/room stack"
    assert graph.get(home_id).role is NodeRole.BINARY  # extension-less stack promoted to a target
    edges = {(e.src, e.dst): e.relation for e in graph.edges}
    assert edges[(home_id, room_id)] is EdgeRelation.NAVIGATES
    assert edges[(home_id, "WORK/SOUNDS/chime")] is EdgeRelation.READS


def test_deep_reader_flags_a_non_stack(tmp_path: Path) -> None:
    f = tmp_path / "blob"
    f.write_bytes(b"not a stack at all" * 20)
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    out = asyncio.run(build_hyperstudio_deep_reader().deep_read_binary(str(f), kb))
    assert len(out) == 1 and out[0].kind == "re-deep-read"


# ---------------------------------------------------------------------------
# Catalog module: header, Finder metadata (case-sensitive), player identity
# ---------------------------------------------------------------------------


def _module(mid: str):
    modules, _ = load_catalog()
    return next(m for m in modules if m.id == mid)


def _match(mid: str, f: Path):
    return _module(mid).matches(str(f), f.read_bytes()[: 64 * 1024], None)


def test_module_matches_stack_header_and_hypercard_does_not(tmp_path: Path) -> None:
    f = tmp_path / "HOME"
    f.write_bytes(_home_stack())
    m = _match("hyperstudio", f)
    assert m is not None and m.layer_fired == "container"
    assert _match("hypercard", f) is None
    hc = tmp_path / "card"
    hc.write_bytes(_hypercard_stack())
    assert _match("hyperstudio", hc) is None and _match("hypercard", hc) is not None


@pytest.mark.parametrize(
    ("type_code", "creator", "expected"),
    [
        (b"Stak", b"HSTU", True),
        (b"APPL", b"HSTU", True),  # the editor/player application (engine)
        (b"STAK", b"WILD", False),  # HyperCard — differs only in case
        (b"stak", b"hstu", False),
    ],
)
def test_finder_info_in_appledouble_sidecar_is_exact(
    tmp_path: Path, type_code: bytes, creator: bytes, expected: bool
) -> None:
    data = tmp_path / "stripped copy"
    data.write_bytes(b"\x00" * 64)  # data fork whose header was lost / is empty
    (tmp_path / "._stripped copy").write_bytes(_finder_sidecar(type_code, creator))
    m = _match("hyperstudio", data)
    assert (m is not None) is expected
    if expected:
        assert "AppleDouble" in m.evidence
    # the sidecar itself never carries the match — it belongs to the data fork
    assert _match("hyperstudio", tmp_path / "._stripped copy") is None


def test_player_bundle_pkginfo_identifies_the_engine(tmp_path: Path) -> None:
    pkg = tmp_path / "PkgInfo"
    pkg.write_bytes(b"APPLHSTU")
    assert _match("hyperstudio", pkg) is not None


def test_mac_resource_names_the_stack_kind_and_reads_nba_arch(tmp_path: Path) -> None:
    side = tmp_path / "._HOME"
    nba = _fork_with(b"NBAs", b"\x60\x0e\x00\x00NBAs" + b"\x00" * 32)  # 68k BRA.S header
    side.write_bytes(_build_appledouble({9: b"StakHSTU" + b"\x00" * 24, 2: nba}))
    verdict = carrier_verdict(str(side))
    assert verdict is not None
    assert verdict["kind"] == "hyperstudio"
    # the resource body is read from the fork INSIDE the AppleDouble, not from the carrier header
    assert verdict["arch"] == "68k"


# ---------------------------------------------------------------------------
# Entry point: the stacks are the work, the player is the engine
# ---------------------------------------------------------------------------


def _kb() -> IntakeReport:
    return IntakeReport(job_id="ep", source=SourceInfo(key="local", filename="disc.zip"))


def test_single_stack_is_the_entry(tmp_path: Path) -> None:
    (tmp_path / "HOME").write_bytes(_home_stack())
    out = entry_point(str(tmp_path), _kb())
    ep = next(f for f in out if f.kind == "entry-point").detail["entry_point"]
    assert ep["path"] == "HOME" and ep["kind"] == "hyperstudio-stack"


def test_several_stacks_yield_graph_candidates_not_a_guess(tmp_path: Path) -> None:
    _write_work(tmp_path / "WORK")
    player = tmp_path / "Player.app" / "Contents"
    (player / "Resources").mkdir(parents=True)
    (player / "PkgInfo").write_bytes(b"APPLHSTU")
    (player / "Resources" / "Home.stk").write_bytes(_home_stack())  # the engine's own stack
    out = entry_point(str(tmp_path), _kb())
    assert not any(f.kind == "entry-point" for f in out)
    cand = next(f for f in out if f.kind == "entry-candidates")
    rows = {r["path"]: r for r in cand.detail["stacks"]}
    assert set(rows) == {"WORK/HOME", "WORK/rooms/room stack"}  # the player's stack is excluded
    assert rows["WORK/HOME"]["links_to_stacks"] == 1
    assert rows["WORK/HOME"]["referenced_by_stacks"] == 1  # the room stack links back home
    assert cand.detail["unreferenced_stacks"] == []


def test_an_appledouble_sidecar_never_fires_on_its_data_forks_extension(tmp_path: Path) -> None:
    side = tmp_path / "._Home.stk"
    side.write_bytes(_finder_sidecar(b"Stak", b"HSTU"))
    assert _match("hyperstudio", side) is None
    assert _match("classic_mac", side) is not None  # the carrier module owns it


def test_references_keep_the_referring_stack_when_basenames_collide(tmp_path: Path) -> None:
    """Two folders with a same-named stack: each one's links must leave from ITS stack."""
    root = tmp_path / "a.zip.unpacked"
    for folder in ("A", "B"):
        (root / folder).mkdir(parents=True)
        (root / folder / "child").write_bytes(_stack([_card(1, "", b"")], []))
        (root / folder / "HOME").write_bytes(
            _stack([_card(1, "", _alias(f"DISK:{folder}:child"))], [])
        )
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    reader = build_hyperstudio_deep_reader()
    for folder in ("A", "B"):
        kb.findings.extend(asyncio.run(reader.deep_read_binary(str(root / folder / "HOME"), kb)))
    graph = build_run_graph(kb, tmp_path, analysis=STATIC_ANALYSIS)
    nav = {(e.src, e.dst) for e in graph.edges if e.relation is EdgeRelation.NAVIGATES}
    assert nav == {("A/HOME", "A/child"), ("B/HOME", "B/child")}


def test_action_text_is_bounded_per_run_and_in_total() -> None:
    from autopsy.readers import hyperstudio as hs

    big = b"MAKE " + b"x" * (3 * hs._MAX_TEXT_TOTAL)
    parsed = parse_stack(_stack([_card(1, "", b"")], [_resource(b"Actn", 1, "", big)]))
    assert parsed is not None
    texts = parsed["action_text"]
    assert texts and sum(len(t) for t in texts) <= hs._MAX_TEXT_TOTAL
    assert all(len(t) <= hs._MAX_TEXT_RUN for t in texts)


def test_autorun_manifest_outranks_the_stacks(tmp_path: Path) -> None:
    (tmp_path / "autorun.inf").write_text("[autorun]\nopen=PLAYER.exe HOME.stk\n")
    (tmp_path / "PLAYER.exe").write_bytes(b"MZ\x90\x00")
    (tmp_path / "HOME.stk").write_bytes(_home_stack())
    out = entry_point(str(tmp_path), _kb())
    ep = next(f for f in out if f.kind == "entry-point").detail["entry_point"]
    assert ep["kind"] == "windows-autorun"


def test_references_never_resolve_outside_the_delivered_tree(tmp_path: Path) -> None:
    from autopsy.readers.hyperstudio import resolve_reference

    (tmp_path / "outside").write_bytes(b"host file")  # sits ABOVE the bundle root
    stack = tmp_path / "a.zip.unpacked" / "W" / "HOME"
    stack.parent.mkdir(parents=True)
    stack.write_bytes(_home_stack())
    assert resolve_reference(stack, "DISK:outside") is None
    (stack.parent / "outside").write_bytes(b"in the bundle")
    assert resolve_reference(stack, "DISK:outside") == stack.parent / "outside"


def test_crafted_references_cannot_escape_the_delivered_tree(tmp_path: Path) -> None:
    """Untrusted stack bytes: an absolute component, ``..`` climbs, or an in-tree symlink pointing
    out must never name (and so get opened as) a host file."""
    from autopsy.readers.hyperstudio import resolve_reference

    secret = tmp_path / "secret"
    secret.write_bytes(b"host file")
    root = tmp_path / "a.zip.unpacked"
    stack = root / "W" / "HOME"
    stack.parent.mkdir(parents=True)
    stack.write_bytes(_home_stack())
    assert resolve_reference(stack, f"DISK:{secret}") is None
    assert resolve_reference(stack, "DISK:..:..:secret") is None
    assert resolve_reference(stack, "DISK:W:..:..:secret") is None
    (stack.parent / "link").symlink_to(secret)
    assert resolve_reference(stack, "DISK:link") is None
    (stack.parent / "inside").write_bytes(b"ok")
    (stack.parent / "inlink").symlink_to(stack.parent / "inside")
    assert resolve_reference(stack, "DISK:inlink") == stack.parent / "inlink"


def test_references_resolve_case_insensitively_keeping_the_delivered_spelling(
    tmp_path: Path,
) -> None:
    from autopsy.readers.hyperstudio import resolve_reference

    root = tmp_path / "a.zip.unpacked"
    home = _write_work(root / "WORK")
    hit = resolve_reference(home, "AUTHORDISK:work:ROOMS:Room Stack")
    assert hit == root / "WORK" / "rooms" / "room stack"


def test_a_resource_pointer_past_the_bytes_read_is_not_a_closed_chain() -> None:
    """The card chain ends exactly at EOF, but the header says the resource chain starts later:
    clamping that pointer to EOF used to make the walk look closed."""
    data = bytearray(_stack([_card(1, "", b"")], []))
    assert parse_stack(bytes(data))["chain_ok"] is True
    struct.pack_into(">I", data, 0x3C, len(data) + 100)
    parsed = parse_stack(bytes(data))
    assert parsed is not None and parsed["chain_ok"] is False
