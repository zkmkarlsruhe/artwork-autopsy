"""The artist's hand — harvest comments/provenance from source (art-historian layer)."""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.artist_hand import harvest_artist_hand
from autopsy.domain.kb import build_kb
from autopsy.domain.model import IntakeReport, SourceInfo


def test_harvest_comments_provenance_and_excludes_opaque(tmp_path: Path) -> None:
    ws = tmp_path
    (ws / "art").mkdir()
    # decompiled Lingo (-- comments)
    (ws / "art" / "movie.ls").write_text(
        "-- mac-work main handler, by the artist 2003\non startMovie\n  go to frame 1  -- kick it off\nend\n"
    )
    # Java with block + line comment + a contact
    (ws / "art" / "Main.java").write_text(
        "/* (c) 2001 the artist. all rights reserved. */\n"
        '// TODO: fix the timing hack\nclass Main { String url="mailto:me@artist.org"; }\n'
    )
    # a comment inside an OPAQUE runtime subtree — must NOT be harvested
    (ws / "MRJ Install").mkdir()
    (ws / "MRJ Install" / "Runtime.java").write_text("// sun microsystems runtime, do not edit\n")

    notes = harvest_artist_hand(ws, exclude_roots=["MRJ Install"])
    kinds = {n.detail["note_kind"] for n in notes}
    texts = " || ".join(n.detail["text"] for n in notes)
    assert "comment" in kinds
    assert "mac-work main handler" in texts and "TODO: fix the timing hack" in texts
    assert "copyright" in kinds  # "(c) 2001..." / "all rights reserved"
    # contact: a personal address is reported as present, masked (test_privacy_masking)
    assert any(n.detail["text"] == "contact address present (m…@artist.org)" for n in notes)
    assert "sun microsystems runtime" not in texts  # opaque subtree excluded


def test_artist_hand_doc_in_bundle() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert "65-artist-hand.md" in {d.name for d in build_kb(kb).docs}


def test_harvest_reads_the_sibling_analysis_tree(tmp_path: Path) -> None:
    """Regression: on the drive backend ``unpacked/`` and ``analysis/`` are SIBLINGS.

    Harvesting only the workspace missed every decompiled tree — which is the one thing this harvest
    exists for — so "the artist's hand" stayed empty even for works that WERE decompiled.
    """
    from autopsy.domain.artist_hand import harvest_artist_hand

    ws = tmp_path / "unpacked"
    (ws / "work").mkdir(parents=True)
    (ws / "work" / "readme.txt").write_text("contact: artist@example.org\n")
    dec = tmp_path / "analysis" / "director" / "movie"
    dec.mkdir(parents=True)
    (dec / "movie.ls").write_text("-- written by the artist, 1994\non startMovie\nend\n")

    kinds = {n.detail.get("note_kind") for n in harvest_artist_hand(ws)}
    assert "comment" in kinds, "the decompiled sibling tree must be harvested"
    assert "contact" in kinds, "the unpacked tree must still be harvested"


def test_harvest_reads_max_patcher_comment_boxes(tmp_path: Path) -> None:
    """A Max patch has no comment syntax — annotation is a BOX, and it is the only prose there is."""
    from autopsy.domain.artist_hand import harvest_artist_hand

    ws = tmp_path / "unpacked"
    ws.mkdir()
    dec = tmp_path / "analysis" / "max" / "patch"
    dec.mkdir(parents=True)
    (dec / "patch.NY.mxt").write_text(
        "max v2;\n"
        "#P comment 13 70 66 9 headtracking on/off;\n"
        "#P newex 1 1 20 9 metro;\n"  # not a comment: must not be harvested
    )

    notes = harvest_artist_hand(ws)
    texts = [n.summary for n in notes]
    assert any("headtracking on/off" in t for t in texts), texts
    assert not any("metro" in t for t in texts), texts
