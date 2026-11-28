"""Director score / text-member reader (``readers/director_rifx.py``) + the reader findings built on it.

All movies are synthesized in-test: a RIFX/XFIR container with imap/mmap and the VWCF/VWLB/VWSC/
CASt/KEY*/STXT chunks laid out as ScummVM/ProjectorRays read them.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.graph.build import build_run_graph
from autopsy.domain.model import IntakeReport, SourceInfo
from autopsy.domain.runtime_graph import EdgeRelation
from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.facade import analyze_text
from autopsy.readers.director import (
    _carved_aliases,
    _lingo_navigation_findings,
    _read_score,
    _resolve_director_ref,
    _score_findings,
)
from autopsy.readers.director_rifx import container_chunks, read_movie

_D4 = 0x45B
_D6 = 0x4C7


def _container(chunks: list[tuple[bytes, bytes]], *, little: bool = False) -> bytes:
    """RIFX (or XFIR) MV93 movie: header, imap, mmap, then ``chunks``. mmap entry i = chunk id i
    (0 RIFX, 1 imap, 2 mmap, 3.. the given chunks). Payloads are written verbatim (big-endian)."""
    e = "<" if little else ">"

    def cc(tag: bytes) -> bytes:
        return tag[::-1] if little else tag

    imap_off, mmap_off = 12, 12 + 8 + 24
    n = 3 + len(chunks)
    mmap_len = 24 + n * 20
    pos = mmap_off + 8 + mmap_len
    entries = [(b"RIFX", 0, 0), (b"imap", 24, imap_off), (b"mmap", mmap_len, mmap_off)]
    body = b""
    for tag, payload in chunks:
        entries.append((tag, len(payload), pos))
        pad = b"\x00" if len(payload) % 2 else b""
        body += cc(tag) + struct.pack(e + "I", len(payload)) + payload + pad
        pos += 8 + len(payload) + len(pad)
    imap = cc(b"imap") + struct.pack(e + "I", 24) + struct.pack(e + "6I", 1, mmap_off, 0, 0, 0, 0)
    mmap = (
        cc(b"mmap")
        + struct.pack(e + "I", mmap_len)
        + struct.pack(e + "hhiiiii", 24, 20, n, n, -1, -1, -1)
    )
    for tag, ln, off in entries:
        mmap += cc(tag) + struct.pack(e + "IIhhi", ln, off, 0, 0, 0)
    total = imap + mmap + body
    magic = b"XFIR" if little else b"RIFX"
    return magic + struct.pack(e + "I", len(total) + 4) + cc(b"MV93") + total


def _vwcf(version: int, fps: int, platform: int = 0) -> bytes:
    b = bytearray(80)
    struct.pack_into(">H", b, 36, version)
    struct.pack_into(">h", b, 54, fps)
    struct.pack_into(">H", b, 56, platform)  # 1 = Mac, 2 = Windows, 0 = not recorded
    return bytes(b)


def _vwlb(labels: list[tuple[int, bytes]]) -> bytes:
    strings = b""
    pairs = b""
    for frame, text in labels:
        pairs += struct.pack(">HH", frame, len(strings))
        strings += text
    pairs += struct.pack(">HH", 0, len(strings))
    return struct.pack(">H", len(labels)) + pairs + strings


def _frame(patches: list[tuple[int, bytes]]) -> bytes:
    body = b"".join(struct.pack(">HH", len(p), at) + p for at, p in patches)
    return struct.pack(">H", 2 + len(body)) + body


def _vwsc_d4(frames: list[bytes]) -> bytes:
    data = b"".join(frames)
    hdr = struct.pack(">IIIHHHH", 20 + len(data), 20, len(frames), 4, 20, 50, 0)
    return hdr + data


def _vwsc_d6(frames: list[bytes]) -> bytes:
    """D6+: the D4-style frame stream is entry 0 of a sprite-detail list (list at 12, data at 28)."""
    data = b"".join(frames)
    inner = struct.pack(">IIIHHHH", 20 + len(data), 20, len(frames), 8, 24, 150, 0) + data
    return struct.pack(">IiI", len(inner), -3, 12) + struct.pack(">4I", 1, 1, len(inner), 0) + inner


def _cast_field(name: bytes) -> bytes:
    """A D4 ``CASt`` for a field member (type 3) whose info list item 1 is the pascal name."""
    items = b"\x00" + bytes([len(name)]) + name  # item0 = 1-byte empty script text, item1 = name
    info = (
        struct.pack(">5I", 20, 0, 0, 0, 0)
        + struct.pack(">H2I", 2, 0, 1)
        + struct.pack(">I", len(items))
        + items
    )
    spec = b"\x03\x00"
    return struct.pack(">HI", len(spec), len(info)) + spec + info


def _stxt(text: bytes, font: int | None = None) -> bytes:
    """``STXT``; with ``font``, one style run (20 bytes, font number at +8) after the text."""
    fmt = b"" if font is None else struct.pack(">HIHHHBBH6x", 1, 0, 12, 10, font, 0, 0, 12)
    return struct.pack(">III", 12, len(text), len(fmt)) + text + fmt


def _key(pairs: list[tuple[int, int]], *, little: bool = False) -> bytes:
    e = "<" if little else ">"
    out = struct.pack(e + "HHII", 12, 12, len(pairs), len(pairs))
    for sec, owner in pairs:
        out += struct.pack(e + "ii", sec, owner) + (b"STXT"[::-1] if little else b"STXT")
    return out


def _movie(*, little: bool = False, fps: int = 15, field_text: bytes = b"") -> bytes:
    # ids: 3 VWCF, 4 VWLB, 5 VWSC, 6 CASt, 7 STXT, 8 KEY*
    return _container(
        [
            (b"VWCF", _vwcf(_D4, fps)),
            (b"VWLB", _vwlb([(1, b"start"), (10, b"net\rauthor comment")])),
            (
                b"VWSC",
                _vwsc_d4(
                    [
                        _frame([(4, b"\x1e")]),  # tempo 30
                        _frame([]),  # a frame with no channel changes keeps tempo 30
                        _frame([(4, b"\x00")]),  # 0 = no tempo set
                        _frame([(4, b"\xfd")]),  # 256-3 = wait 3 s
                    ]
                ),
            ),
            (b"CASt", _cast_field(b"nodes")),
            (b"STXT", _stxt(field_text or b"hello")),
            (b"KEY*", _key([(7, 6)], little=little)),
        ],
        little=little,
    )


@pytest.mark.parametrize("little", [False, True])
def test_read_movie_labels_tempo_and_named_field(little: bool) -> None:
    data = _movie(little=little, field_text=b"a.dir\rb.dir")
    chunks = container_chunks(data)
    assert {t for t, _, _ in chunks} >= {"VWCF", "VWLB", "VWSC", "CASt", "STXT", "KEY*"}
    m = read_movie(chunks, not little)
    assert m.director_version == _D4 and m.config_fps == 15
    assert m.labels == [(1, "start"), (10, "net")]  # the CR-separated comment is not the label
    assert m.frame_count == 4
    assert m.score_fps == {30: 2}  # tempo 0 = none set, not a rate
    assert m.score_waits == {"wait 3s": 1}
    assert m.texts == [("nodes", "field", "a.dir\nb.dir")]


def test_d6_score_tempo_instructions_use_the_cue_point() -> None:
    """D6+ stores a frame rate >120 as tempo 246 + the u16 field before it (500 fps here); 247 is a
    wait of that many seconds, 248 a click wait, 255 a sound-1 wait."""
    frames = [
        _frame([(28, b"\x01\xf4\xf6")]),
        _frame([(28, b"\x00\x04\xf7")]),
        _frame([(30, b"\xf8")]),
        _frame([(30, b"\xff")]),
    ]
    data = _container([(b"VWCF", _vwcf(_D6, 30)), (b"VWSC", _vwsc_d6(frames))])
    m = read_movie(container_chunks(data))
    assert m.score_fps == {500: 1}
    assert m.score_waits == {
        "wait 4s": 1,
        "wait for mouse click/key": 1,
        "wait for sound 1": 1,
    }


@pytest.mark.parametrize(
    "blob", [b"", b"RIFX", b"RIFX\x00\x00\x00\x10MV93imap\xff\xff\xff\xff", b"XFIR" + b"\xff" * 60]
)
def test_malformed_containers_yield_nothing(blob: bytes) -> None:
    assert container_chunks(blob) == []
    assert read_movie([("VWLB", 1, b"\xff\xff"), ("VWSC", 2, b"\x00")]).labels == []


def _index(*paths: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    by_path = {p.lower(): p for p in paths}
    by_name: dict[str, list[str]] = {}
    for p in paths:
        by_name.setdefault(p.rsplit("/", 1)[-1].lower(), []).append(p)
    return by_path, by_name


def test_resolve_director_ref_runtime_lookup_rules() -> None:
    idx = _index(
        "Files/H_HOME.DIR", "Files/1:1_Cover", "Files/node7.DIR", "Other/deep.dir", "top.dir"
    )
    assert _resolve_director_ref(":Files:H_HOME.DIR", "", idx) == "Files/H_HOME.DIR"  # Mac relative
    assert _resolve_director_ref("::top.dir", "Files", idx) == "top.dir"  # '::' = one folder up
    assert _resolve_director_ref("Disc:Files:h_home.dir", "x", idx) == "Files/H_HOME.DIR"  # volume
    assert (
        _resolve_director_ref("1/1_Cover", "Files", idx) == "Files/1:1_Cover"
    )  # '/' in an HFS name
    assert _resolve_director_ref("node7", "Files", idx) == "Files/node7.DIR"  # implicit extension
    assert (
        _resolve_director_ref("deep.dir", "Files", idx) == "Other/deep.dir"
    )  # search-path fallback
    nested = _index("img.iso.unpacked/Files/a.dir", "img.iso.unpacked/Backup/a.dir")
    assert (
        _resolve_director_ref("Disc:Files:a.dir", "img.iso.unpacked/Other", nested)
        == "img.iso.unpacked/Files/a.dir"
    )  # a volume path starts at the nested image's root, not the outer bundle root
    assert _resolve_director_ref("node7", "Files", idx, implicit_ext=False) is None  # data text
    assert _resolve_director_ref("http://host.invalid/x.dir", "", idx) is None
    assert _resolve_director_ref("Nowhere", "Files", idx) is None


def _bundle(tmp_path: Path, movie: bytes) -> Path:
    files = tmp_path / "work.zip.unpacked" / "Files"
    files.mkdir(parents=True)
    (files / "SHARED.DIR").write_bytes(movie)
    for n in ("284_A.DIR", "240_B.DIR"):
        (files / n).write_bytes(_container([(b"VWCF", _vwcf(_D4, 15))]))
    (files / "clip.MOV").write_bytes(b"\x00" * 8)
    (files / "castlib").write_bytes(b"RIFX\x00\x00\x00\x04MC95")  # a cast library, not a scene
    (files.parent / "Other").mkdir()
    (files.parent / "Other" / "102").write_bytes(b"\x00")
    (files.parent / "Other" / "speaker").write_bytes(b"\x00")
    return files / "SHARED.DIR"


def test_score_findings_data_references_tempo_and_timeline(tmp_path: Path) -> None:
    field = (
        b"284_A.DIR\r240_B.DIR, clip.MOV\rSPEAKER: a quote that names nothing\rSHARED.DIR\r"
        b"102\rspeaker\rcastlib"  # a number, a bare word elsewhere in the bundle: not references
    )
    target = _bundle(tmp_path, _movie(fps=60, field_text=field))
    score = _read_score(str(target))
    assert score is not None
    out = _score_findings(str(target), score)
    by_kind = {f.kind: f for f in out}

    meta = by_kind["metadata"]
    assert meta.detail["labels"] == [{"frame": 1, "label": "start"}, {"frame": 10, "label": "net"}]
    assert meta.detail["default_tempo_fps"] == 60 and meta.detail["frame_count"] == 4
    assert meta.detail["score_tempo_waits"] == {"wait 3s": 1}

    risk = by_kind["fidelity_risk"]
    assert risk.detail["max_tempo_fps"] == 60 and risk.detail["behavior"] == "cpu-paced-tempo"
    # A declared tempo is not measured playback: the projected risk is inferred, never observed.
    from autopsy.domain.graph.projection import _finding_risk_basis

    assert _finding_risk_basis(risk) == "inferred"

    ref = by_kind["file-reference"]
    assert ref.detail["via"] == "data-reference"
    assert ref.detail["from"] == "Files/SHARED.DIR"
    assert ref.detail["references"] == [
        "284_A.DIR",
        "240_B.DIR",
        "clip.MOV",
        "castlib",
    ]
    assert ref.detail["navigates"] == [
        "284_A.DIR",
        "240_B.DIR",
    ]  # movies, not the clip or the cast library
    assert ref.detail["provenance"]["240_B.DIR"] == 'field member "nodes"'
    assert ref.detail["data_references"][0]["member"] == "nodes"  # a self-reference is dropped


def test_slow_movie_has_no_pacing_risk_and_plain_text_no_refs(tmp_path: Path) -> None:
    target = _bundle(tmp_path, _movie(fps=15, field_text=b"just words\rnothing here"))
    score = _read_score(str(target))
    assert score is not None
    kinds = [f.kind for f in _score_findings(str(target), score)]
    assert kinds == ["metadata"]


def test_data_reference_edges_carry_the_field_as_provenance(tmp_path: Path) -> None:
    target = _bundle(tmp_path, _movie(field_text=b"284_A.DIR"))
    score = _read_score(str(target))
    assert score is not None
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))
    kb.findings.extend(_score_findings(str(target), score))
    graph = build_run_graph(kb, tmp_path / "work.zip.unpacked", analysis=STATIC_ANALYSIS)
    edges = [e for e in graph.edges if e.src == "Files/SHARED.DIR" and e.dst == "Files/284_A.DIR"]
    assert edges and edges[0].relation is EdgeRelation.NAVIGATES
    assert 'field member "nodes"' in (edges[0].evidence or "")


_needs_lingo = pytest.mark.skipif(
    not P.availability("lingo")[0], reason="tree-sitter Lingo grammar not installed"
)


@_needs_lingo
def test_lingo_navigation_resolves_movies_and_markers(tmp_path: Path) -> None:
    target = _bundle(tmp_path, _movie())
    prays = tmp_path / "prays" / "casts" / "Internal"
    prays.mkdir(parents=True)
    (prays / "MovieScript 1.ls").write_text(
        'on mouseUp\n  go to "NET"\n  go to frame "gone"\n  play movie ":284_A.DIR"\n'
        '  go(1, "240_B")\n  play movie "Missing"\nend\n'
    )
    score = _read_score(str(target))
    (f,) = _lingo_navigation_findings(str(target), tmp_path / "prays", score)
    d = f.detail
    assert d["movie_targets"] == {":284_A.DIR": "Files/284_A.DIR", "240_B": "Files/240_B.DIR"}
    assert d["unresolved_movie_targets"] == ["Missing"]
    assert d["marker_targets"] == {"NET": 10}  # labels match case-insensitively
    assert d["unresolved_marker_targets"] == ["gone"]
    assert d["navigates"] == ["284_A.DIR", "240_B.DIR"]


@_needs_lingo
def test_pacing_analyzer_flags_cpu_loops_and_clock_busy_waits() -> None:
    src = (
        "on exitFrame\n"
        "  repeat while the mouseH > 590\n"
        "    set the locH of sprite 1 to the locH of sprite 1 - 4\n"
        "    updateStage\n"
        "  end repeat\n"
        "  repeat while the timer < 5\n"
        "  end repeat\n"
        "  repeat while the ticks < t\n"
        "    set the locH of sprite 2 to 3\n"
        "  end repeat\n"
        "  repeat while the locH of sprite 3 < 100\n"
        "    set the locH of sprite 3 to the locH of sprite 3 + 1\n"
        "  end repeat\n"
        "  repeat while the mouseDown\n"
        "    put the locH of sprite 1 into x\n"  # a READ of a motion property is not a move
        "  end repeat\n"
        "  repeat while the mouseUp\n"
        "    cache[sprite(1).locH] = 1\n"  # a property READ inside the destination is not a move
        "  end repeat\n"
        "  repeat while the stillDown\n"
        "    sprite(4).locV = the mouseV\n"  # dot-syntax write
        "  end repeat\n"
        "  repeat with i = 1 to 10\n"
        "    updateStage\n"
        "  end repeat\n"
        "end\n"
    )
    risks = [f for f in analyze_text(src, "lingo", "Movie.ls") if f.kind == "fidelity_risk"]
    assert sorted(f.detail["behavior"] for f in risks) == [
        "clock-busy-wait",
        "clock-busy-wait",
        "cpu-paced-loop",
        "cpu-paced-loop",  # the moved property is also in the condition — still a CPU-paced move
        "cpu-paced-loop",  # sprite(4).locV = …
    ]
    assert {f.detail["basis"] for f in risks} == {"inferred"}
    cpu = next(f for f in risks if "mouseH" in f.detail["condition"])
    assert cpu.detail["moves_sprites"] and cpu.detail["updates_stage"]


@_needs_lingo
def test_score_navigation_reads_frame_label_and_paren_movie_forms() -> None:
    src = 'on x\n  go to frame "intro"\n  go(1, "next.dir")\n  play movie node\nend\n'
    navs = [
        (f.detail["mechanism"], f.detail.get("ref"))
        for f in analyze_text(src, "lingo", "M.ls")
        if f.detail.get("behavior_kind") == "score-navigation"
    ]
    assert ("go marker", "intro") in navs and ("go movie", "next.dir") in navs
    assert ("play movie", None) in navs  # a variable is a computed target, never a name


def test_marker_jump_is_not_a_stranded_component_ref() -> None:
    from autopsy.domain.behavior_linker import _stranded_ref

    assert (
        _stranded_ref({"behavior_kind": "score-navigation", "mechanism": "go marker", "ref": "net"})
        == ""
    )
    assert (
        _stranded_ref(
            {"behavior_kind": "score-navigation", "mechanism": "go movie", "ref": "a.dir"}
        )
        == "a.dir"
    )


def _projector(movie: bytes, original: bytes, *more: tuple[bytes, bytes]) -> bytes:
    """A classic-Mac projector data fork: ``PJ95`` + offset → an APPL RIFX container whose map holds a
    List (index → File chunk), a Dict (name table) and one File chunk per embedded ``(movie, name)``.
    Chunk offsets in the map are ABSOLUTE in the data fork, as in a real projector."""
    files = [(movie, original), *more]
    k = len(files)
    base = 16
    lst = struct.pack(">IIII", 0, 0, k, k) + struct.pack(">HH", 20, 8)
    lst += b"".join(struct.pack(">II", 5 + i, 0) for i in range(k))
    names = b""
    table = b""
    for i, (_m, nm) in enumerate(files):
        table += struct.pack(">II", len(names), i)
        names += struct.pack(">I", len(nm)) + nm
    dct = (
        struct.pack(">II", 28 + 8 * k, len(names))
        + struct.pack(">IIII", 0, 0, k, k)
        + struct.pack(">HHII", 28, 8, 0, 0)  # the list header is 28 bytes (2 unknown u32)
        + table
        + names
    )
    n = 5 + k
    mmap_at = base + 12 + 8 + 24
    pos = mmap_at + 8 + 24 + n * 20
    entries = [(b"RIFX", 0, base), (b"imap", 24, base + 12), (b"mmap", 24 + n * 20, mmap_at)]
    body = b""
    for tag, payload in ((b"List", lst), (b"Dict", dct), *((b"File", m) for m, _n in files)):
        entries.append((tag, len(payload), pos))
        # a File entry points AT the embedded RIFX (no chunk header of its own)
        chunk = payload if tag == b"File" else tag + struct.pack(">I", len(payload)) + payload
        body += chunk
        pos += len(chunk)
    imap = b"imap" + struct.pack(">I", 24) + struct.pack(">6I", 1, mmap_at, 0, 0, 0, 0)
    mmap = (
        b"mmap" + struct.pack(">I", 24 + n * 20) + struct.pack(">hhiiiii", 24, 20, n, n, -1, -1, -1)
    )
    for tag, ln, off in entries:
        mmap += tag + struct.pack(">IIhhi", ln, off, 0, 0, 0)
    inner = imap + mmap + body
    container = b"RIFX" + struct.pack(">I", len(inner) + 4) + b"APPL" + inner
    return b"PJ95" + struct.pack(">I", base) + b"\x00" * 8 + container


@_needs_lingo
def test_projector_movies_resolve_by_their_original_names(tmp_path: Path) -> None:
    """A carved movie loses its name; the projector's Dict gives it back, so a sibling's
    ``go(1, "a.dir")`` resolves to the carved member."""
    from autopsy.static.tools.director_cast import director_cast_extract

    files = tmp_path / "work.zip.unpacked" / "disc.iso.unpacked" / "Desktop"
    files.mkdir(parents=True)
    proj = files / "proj"
    proj.write_bytes(_projector(_movie(), b"Vol:dev:a.dir"))
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))
    cast = next(f for f in director_cast_extract(str(proj), kb) if f.kind == "director-cast")
    assert cast.detail["embedded_name"] == "Vol:dev:a.dir"
    carved = files / str(cast.detail["carved"])

    prays = tmp_path / "prays"
    prays.mkdir()
    (prays / "MovieScript 1.ls").write_text('on startMovie\n  go(1, "A.DIR")\nend\n')
    root = tmp_path / "work.zip.unpacked"
    aliases = _carved_aliases(str(carved), root)
    rel = "disc.iso.unpacked/Desktop/proj.director-cast-0.dir"
    assert aliases == {"a.dir": rel}
    (f,) = _lingo_navigation_findings(str(carved), prays, _read_score(str(carved)), aliases)
    assert f.detail["from"] == rel  # ids keep the nested image prefix, like the run graph's
    assert f.detail["unresolved_movie_targets"] == []  # "A.DIR" is the carved movie itself
    assert _resolve_director_ref("a", "elsewhere", ({}, {}), aliases=aliases) == rel


def _text_movie(platform: int, text: bytes, font: int | None = None) -> bytes:
    return _container(
        [
            (b"VWCF", _vwcf(_D4, 15, platform)),
            (b"VWLB", _vwlb([(5, b"About \xc9")])),
            (b"STXT", _stxt(text, font)),
        ]
    )


def test_mac_movie_text_is_mac_roman_not_guessed() -> None:
    """0xC9 is Mac Roman '…'; the guessing ladder read it as Shift-JIS half-width katakana."""
    m = read_movie(container_chunks(_text_movie(1, b"Credits\xc9")))
    assert m.text_codec == "mac_roman"
    assert m.labels == [(5, "About \u2026")]
    assert m.texts[0][2] == "Credits\u2026"


def test_mac_movie_in_a_japanese_font_is_shift_jis() -> None:
    sjis = "\u65e5\u672c".encode("cp932")
    m = read_movie(container_chunks(_text_movie(1, sjis, font=16384)))
    assert m.text_codec == "cp932" and m.texts[0][2] == "\u65e5\u672c"


def test_windows_movie_codec_is_unknown_and_guessed() -> None:
    m = read_movie(container_chunks(_text_movie(2, b"plain")))
    assert m.text_codec is None and m.texts[0][2] == "plain"


@_needs_lingo
def test_mac_lingo_marker_with_ellipsis_matches_its_label(tmp_path: Path) -> None:
    from autopsy.readers.director import _normalize_decompiled_utf8

    target = _bundle(tmp_path, _text_movie(1, b"x"))
    score = _read_score(str(target))
    assert score is not None
    prays = tmp_path / "prays"
    prays.mkdir()
    (prays / "MovieScript 1.ls").write_bytes(b'on mouseUp\r  go to "About \xc9"\rend\r')
    guessed = tmp_path / "guessed"
    guessed.mkdir()
    (guessed / "M.ls").write_bytes(b'"About \xc9"')
    _normalize_decompiled_utf8(guessed, None)
    assert "\uff89" in (guessed / "M.ls").read_text()  # the ladder's half-width katakana

    _normalize_decompiled_utf8(prays, score.text_codec)
    (f,) = _lingo_navigation_findings(str(target), prays, score)
    assert f.detail["marker_targets"] == {"About \u2026": 5}
    assert f.detail["unresolved_marker_targets"] == []


@_needs_lingo
def test_identical_movie_under_another_projector_resolves_to_its_own_siblings(
    tmp_path: Path,
) -> None:
    """Two byte-identical projectors: the movie is decompiled once (under p1), and the re-anchored
    references for p2's copy must name p2's carved movies, not p1's."""
    from autopsy.readers.director import reanchor_reference
    from autopsy.static.tools.director_cast import director_cast_extract

    root = tmp_path / "work.zip.unpacked"
    disc = root / "Desktop"
    disc.mkdir(parents=True)
    other = _container([(b"VWCF", _vwcf(_D4, 15, 1))])
    data = _projector(_movie(), b"Vol:start.dir", (other, b"Vol:next.dir"))
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))
    for proj in ("p1", "p2"):
        (disc / proj).write_bytes(data)
        director_cast_extract(str(disc / proj), kb)
    start1, start2 = disc / "p1.director-cast-0.dir", disc / "p2.director-cast-0.dir"
    prays = tmp_path / "prays"
    prays.mkdir()
    (prays / "M.ls").write_text('on startMovie\n  go(1, "next.dir")\nend\n')
    (f,) = _lingo_navigation_findings(
        str(start1), prays, _read_score(str(start1)), _carved_aliases(str(start1), root)
    )
    assert f.detail["movie_targets"] == {"next.dir": "Desktop/p1.director-cast-1.dir"}
    g = reanchor_reference(f, str(start2))
    assert g is not None
    assert g.detail["from"] == "Desktop/p2.director-cast-0.dir"
    assert g.detail["movie_targets"] == {"next.dir": "Desktop/p2.director-cast-1.dir"}
    assert g.detail["navigates"] == ["p2.director-cast-1.dir"]


def test_cast_library_under_a_movie_name_is_a_reads_edge(tmp_path: Path) -> None:
    """A cast library carved under a ``.dir`` name: the reader says READS, the edge builder obeys."""
    target = _bundle(tmp_path, _movie(field_text=b"lib.dir\r284_A.DIR"))
    (target.parent / "lib.dir").write_bytes(b"RIFX\x00\x00\x00\x04MC95")
    score = _read_score(str(target))
    assert score is not None
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))
    kb.findings.extend(_score_findings(str(target), score))
    ref = next(f for f in kb.findings if f.detail.get("via") == "data-reference")
    assert ref.detail["reads"] == ["lib.dir"] and ref.detail["navigates"] == ["284_A.DIR"]
    graph = build_run_graph(kb, tmp_path / "work.zip.unpacked", analysis=STATIC_ANALYSIS)
    rel = {
        e.dst: e.relation
        for e in graph.edges
        if e.src == "Files/SHARED.DIR" and "data-reference" in (e.evidence or "")
    }
    assert rel["Files/lib.dir"] is EdgeRelation.READS
    assert rel["Files/284_A.DIR"] is EdgeRelation.NAVIGATES


def test_mixed_script_mac_movie_decodes_each_member_by_its_own_font() -> None:
    sjis = "\u65e5\u672c".encode("cp932")
    data = _container(
        [
            (b"VWCF", _vwcf(_D4, 15, 1)),
            (b"STXT", _stxt(sjis, font=16384)),
            (b"STXT", _stxt(b"Credits\xc9", font=3)),
        ]
    )
    m = read_movie(container_chunks(data))
    assert [t for _n, _k, t in m.texts] == ["\u65e5\u672c", "Credits\u2026"]
    unstyled = _container(
        [(b"VWCF", _vwcf(_D4, 15, 1)), (b"STXT", _stxt(sjis, font=16384)), (b"STXT", _stxt(sjis))]
    )
    m = read_movie(container_chunks(unstyled))  # no style records → the movie's codec (cp932)
    assert [t for _n, _k, t in m.texts] == ["\u65e5\u672c", "\u65e5\u672c"]


def test_style_run_count_is_bounded_by_the_record_bytes() -> None:
    from autopsy.readers.director_rifx import _stxt_font_ids

    blob = struct.pack(">III", 12, 1, 2) + b"x" + b"\xff\xff"  # 65535 runs claimed, none present
    assert _stxt_font_ids(blob) == []
