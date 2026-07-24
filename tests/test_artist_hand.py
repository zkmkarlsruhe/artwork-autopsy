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
        "// TODO: fix the timing hack\nclass Main { String url=\"mailto:me@artist.org\"; }\n"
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
    assert any("me@artist.org" in n.detail["text"] for n in notes)  # contact
    assert "sun microsystems runtime" not in texts  # opaque subtree excluded


def test_artist_hand_doc_in_bundle() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    assert "65-artist-hand.md" in {d.name for d in build_kb(kb).docs}
