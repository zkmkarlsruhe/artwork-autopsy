"""identity_clues: the strings on a carrier naming the work, its makers, publisher and years.

Synthetic fixtures only: a tiny RIFX movie (text member + file info), an AppleDouble sidecar with
a ``vers`` resource, an ISO 9660 descriptor, an HFS catalog dump, document / metadata findings."""

from __future__ import annotations

import json
import plistlib
import struct
from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.phases.synthesis import identity_facts, report_fact_table
from autopsy.static.tools import identity_clues as ic
from autopsy.static.tools._hfs import appledouble_header
from tests.test_director_score import _container, _stxt
from tests.test_mac_resource import _fork_with


def _F(**kw: object) -> Finding:
    return Finding(**{"evidence": "test", "source_tool": "test", **kw})  # type: ignore[arg-type]


def _kb(*findings: Finding) -> IntakeReport:
    kb = IntakeReport(job_id="id", source=SourceInfo(key="local", filename="disc.zip"))
    kb.findings.extend(findings)
    return kb


def _pascal(s: bytes) -> bytes:
    return bytes([len(s)]) + s


def _vwfi(owner: bytes, folder: bytes) -> bytes:
    entries = [b"", _pascal(owner), _pascal(owner), _pascal(folder), b"\x00\x01"]
    offs = [0]
    for e in entries:
        offs.append(offs[-1] + len(e))
    return (
        struct.pack(">I", 20)
        + bytes(16)
        + struct.pack(">H", len(entries))
        + struct.pack(f">{len(offs)}I", *offs)
        + b"".join(entries)
    )


def _movie(text: bytes, owner: bytes = b"Jane Doe - Example Org") -> bytes:
    return _container([(b"STXT", _stxt(text)), (b"VWFI", _vwfi(owner, b"WORKDISK:project:"))])


def _vers(long_s: bytes) -> bytes:
    return struct.pack(">BBBBH", 1, 0, 0x80, 0, 0) + _pascal(b"1.0") + _pascal(long_s)


def _values(finding: Finding, kind: str) -> list[str]:
    return [str(c["value"]) for c in finding.detail.get(kind) or []]


def test_director_text_member_and_file_info(tmp_path: Path) -> None:
    root = tmp_path / "disc.zip.unpacked"
    (root / "Files").mkdir(parents=True)
    credits = (
        b"Concept & Design\r\rAda Example & Bo Sample\r"
        b"Programming: Cy Placeholder\r"
        b"\xa91995 Example Institute, Sample Press & the Speakers\r"
        b"contact: desk@example.org"
    )
    (root / "Files" / "ABOUT").write_bytes(_movie(credits))
    (root / "Files" / "COPY").write_bytes(_movie(credits))  # same text again: counted, not repeated
    f = ic.identity_clues(_kb(), root)
    assert f is not None and f.kind == "identity-clues"
    credit = {c["value"]: c for c in f.detail["credits"]}
    assert credit["Ada Example & Bo Sample"]["role"] == "Concept & Design"
    assert credit["Ada Example & Bo Sample"]["member"] == "Files/ABOUT"
    assert credit["Ada Example & Bo Sample"]["also_in"] == 1
    assert credit["Cy Placeholder"]["role"] == "Programming"
    (cr,) = f.detail["copyrights"]
    assert cr["years"] == ["1995"] and "Example Institute" in str(cr["holder"])
    assert "desk@example.org" in _values(f, "contacts")
    # the Director file-info user licensed the TOOL: never an owner/publisher clue
    assert "Jane Doe - Example Org" in _values(f, "tool_licensees")
    assert "Jane Doe - Example Org" not in _values(f, "owners") + _values(f, "publishers")
    lines = identity_facts(_kb(f))
    assert any(
        ln.startswith("authoring-software licensee")
        and "NOT the maker/publisher" in ln
        and "Jane Doe - Example Org" in ln
        for ln in lines
    )
    assert _values(f, "authoring_paths") == ["WORKDISK:project:"]
    assert "1995" in f.detail["years"]
    assert f.detail["scanned"]["director_movies"] == 2


def test_vers_get_info_string_is_an_owner_clue(tmp_path: Path) -> None:
    root = tmp_path / "u"
    root.mkdir()
    (root / "Projector").write_bytes(b"")
    fork = _fork_with(b"vers", _vers(b"OWNER@EXAMPLE.ORG"))
    (root / "._Projector").write_bytes(appledouble_header(b"APPLPJ00", len(fork)) + fork)
    f = ic.identity_clues(_kb(), root)
    assert f is not None
    (owner,) = f.detail["owners"]
    # a personal address is masked where the finding is made (test_privacy_masking)
    assert owner["value"] == "O…@EXAMPLE.ORG"
    assert owner["member"] == "Projector"
    assert "O…@EXAMPLE.ORG" in _values(f, "contacts")


def test_volume_names_from_iso_descriptor_and_hfs_catalog(tmp_path: Path) -> None:
    root = tmp_path / "disc.zip.unpacked"
    root.mkdir()
    iso = root / "a.iso"
    pvd = bytearray(2048)
    pvd[:6] = b"\x01CD001"
    pvd[40:72] = b"EXAMPLE VOLUME".ljust(32)
    pvd[318:446] = b"SAMPLE PRESS".ljust(128)
    pvd[813:829] = b"2005121319270000"
    iso.write_bytes(bytes(0x8000) + bytes(pvd))
    (root / "a.iso.unpacked").mkdir()
    hfs = root / "b.img.unpacked"
    hfs.mkdir()
    catalog = hfs / ".hfs-catalog.json"
    catalog.write_text(
        json.dumps(
            {
                "volume": {"name": "Sample Disc", "created": "1994-06-08T09:39:00"},
                "entries": [
                    {"kind": "file", "created": "1994-05-01T00:00:00", "creator": "XMPL"},
                    {"kind": "file", "created": "1993-10-17T00:00:00", "creator": "XMPL"},
                ],
            }
        )
    )
    tree = [
        _F(kind="tree", layer=Layer.GUEST, summary="iso", detail={"dest": f"{iso}.unpacked"}),
        _F(
            kind="tree",
            layer=Layer.GUEST,
            summary="hfs",
            detail={"dest": str(hfs), "hfs_catalog": str(catalog)},
        ),
    ]
    f = ic.identity_clues(_kb(*tree), root)
    assert f is not None
    titles = {c["value"]: c for c in f.detail["titles"]}
    assert titles["EXAMPLE VOLUME"]["source"] == "volume name (ISO 9660)"
    assert titles["Sample Disc"]["member"] == "b.img"
    publisher = {c["value"]: c for c in f.detail["publishers"]}["SAMPLE PRESS"]
    assert publisher["source"] == "ISO 9660 publisher id"
    assert {"2005", "1994"} <= set(f.detail["years"])
    assert f.detail["file_dates"]["basis"] == "HFS catalog created dates"
    assert f.detail["file_dates"]["creators"] == {"XMPL": 2}


def test_documents_metadata_and_info_plist(tmp_path: Path) -> None:
    root = tmp_path / "u"
    contents = root / "X.saver" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "x").write_bytes(b"\xfe\xed\xfa\xce")
    (contents / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleName": "Example Saver",
                "NSHumanReadableCopyright": "Copyright 2005, Ada Example & Bo Sample",
            }
        )
    )
    lproj = contents / "Resources" / "English.lproj"
    lproj.mkdir(parents=True)
    (lproj / "InfoPlist.strings").write_bytes(
        '/* localized */\nCFBundleGetInfoString = "Example Saver 1.0, (c) 2006 Cy Placeholder";\n'.encode(
            "utf-16"
        )
    )
    doc = _F(
        kind="authored-documentation",
        layer=Layer.GUEST,
        summary="doc",
        detail={
            "path": "Read Me.pdf",
            "excerpt": "Example Work a cd-rom by Ada Example\n\n"
            "Publisher\nSample Press, Example City\nISBN 1-234567-89-0",
            "credits": [],
        },
    )
    meta = _F(
        kind="metadata",
        layer=Layer.GUEST,
        summary="m",
        target_path=str(root.parent / "disc.zip.unpacked" / "x.msi"),
        detail={
            "tags": {
                "dc:creator": "Ada Example",
                "dc:title": ["Example Work"],
                "PDF:Producer": "Some Distiller 5",
                "File:FileName": "x.msi",
            }
        },
    )
    bundle = _F(
        kind="macos-bundle",
        layer=Layer.GUEST,
        summary="b",
        detail={"executable_path": str(contents / "MacOS" / "x")},
    )
    f = ic.identity_clues(_kb(doc, meta, bundle), root)
    assert f is not None
    titles = _values(f, "titles")
    assert "Example Work a cd-rom by Ada Example" in titles  # the document's first line
    assert "Example Saver" in titles and "Example Work" in titles
    assert "Ada Example" in _values(f, "credits")  # "a cd-rom by …"
    assert "Sample Press, Example City" in _values(f, "publishers")
    assert "ISBN 1234567890" in _values(f, "identifiers")
    assert _values(f, "names") == ["Ada Example"]  # the producer key names software, not the work
    rights = {c["value"]: c for c in f.detail["copyrights"]}
    assert rights["Copyright 2005, Ada Example & Bo Sample"]["years"] == ["2005"]
    strings = rights["Example Saver 1.0, (c) 2006 Cy Placeholder"]
    assert strings["source"] == "InfoPlist.strings CFBundleGetInfoString"


def test_nothing_named_is_no_finding(tmp_path: Path) -> None:
    root = tmp_path / "u"
    root.mkdir()
    (root / "data.bin").write_bytes(b"\x00" * 64)
    assert ic.identity_clues(_kb(), root) is None


def test_bounds_per_kind_and_movies(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "u"
    root.mkdir()
    lines = b"\r".join(b"\xa9%d Holder %d" % (1990 + i % 10, i) for i in range(60))
    (root / "m").write_bytes(_movie(lines))
    for i in range(5):
        (root / f"n{i}").write_bytes(_movie(b"Sound: Person %d" % i))
    monkeypatch.setattr(ic, "_MAX_MOVIES", 3)
    f = ic.identity_clues(_kb(), root)
    assert f is not None
    assert len(f.detail["copyrights"]) == ic._MAX_PER_KIND
    assert f.detail["scanned"]["clues_dropped_over_bound"] >= 60 - ic._MAX_PER_KIND
    assert f.detail["scanned"]["director_movies"] == 3 and f.detail["scanned"]["capped"]


def test_fact_table_carries_clues_and_research(tmp_path: Path) -> None:
    root = tmp_path / "u"
    root.mkdir()
    (root / "m").write_bytes(_movie(b"Design\r\rAda Example"))
    clue = ic.identity_clues(_kb(), root)
    assert clue is not None
    research = _F(
        kind="identity-research",
        layer=Layer.GUEST,
        summary="wikidata: Example Work — creative work by Ada Example",
        detail={
            "source": "wikidata",
            "title": "Example Work",
            "creator": "Ada Example",
            "url": "https://www.wikidata.org/entity/Q1",
            "retrieved": "2026-10-04",
            "query": "Ada Example",
        },
    )
    kb = _kb(clue, research)
    lines = identity_facts(kb)
    assert any(
        ln.startswith("credit [Design]: Ada Example (Director text member, m)") for ln in lines
    )
    assert any("https://www.wikidata.org/entity/Q1" in ln and "'Ada Example'" in ln for ln in lines)
    assert "--- IDENTITY" in report_fact_table(kb)


def test_pipeline_runs_identity_clues_after_the_deep_reads() -> None:
    from autopsy.domain.pipeline import _pipeline_plan

    names = [p.name for p in _pipeline_plan()]
    assert names.index("deep-read") < names.index("identity-clues") < names.index("investigate")


def test_a_dense_credits_screen_ranks_before_passing_mentions(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "u"
    root.mkdir()
    for i in range(3):  # essays that mention a maker in passing sort first by name
        (root / f"a{i}").write_bytes(_movie(b"The tool was designed by Person %d." % i, owner=b""))
    (root / "z_credits").write_bytes(
        _movie(
            b"Design\r\rAda Example\r\rSound\r\rBo Sample\r\rEditing\r\rCy Placeholder", owner=b""
        )
    )
    monkeypatch.setattr(ic, "_MAX_PER_KIND", 3)
    f = ic.identity_clues(_kb(), root)
    assert f is not None
    assert _values(f, "credits") == ["Ada Example", "Bo Sample", "Cy Placeholder"]
    assert f.detail["scanned"]["clues_dropped_over_bound"] == 3


def test_malformed_strings_file_and_opaque_root_boundary(tmp_path: Path) -> None:
    from autopsy.domain.model.report import OpaqueSubtreeRecord

    root = tmp_path / "u"
    contents = root / "X.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "x").write_bytes(b"")
    (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleName": "Example App"}))
    lproj = contents / "Resources" / "en.lproj"
    lproj.mkdir(parents=True)
    (lproj / "InfoPlist.strings").write_bytes(b"\xff\xfeX")  # truncated UTF-16
    (root / "Runtime").mkdir()
    (root / "Runtime" / "m").write_bytes(_movie(b"Design\r\rHidden Person"))
    (root / "RuntimeCredits").mkdir()
    (root / "RuntimeCredits" / "m").write_bytes(_movie(b"Design\r\rAda Example"))
    bundle = _F(
        kind="macos-bundle",
        layer=Layer.GUEST,
        summary="b",
        detail={"executable_path": str(contents / "MacOS" / "x")},
    )
    kb = _kb(bundle)
    kb.opaque_subtrees.append(OpaqueSubtreeRecord(root="Runtime", opaque=True))
    f = ic.identity_clues(kb, root)
    assert f is not None
    assert "Example App" in _values(f, "titles")
    assert _values(f, "credits") == ["Ada Example"]


def test_vendored_docs_licences_and_photo_metadata_never_name_the_work(tmp_path: Path) -> None:
    """A bundled package's Read Me and licence give no title / maker / year; a document-kind
    heading is no title; a photo's EXIF copyright is masked (street, mail, phone) and ranks below
    the extension manifest's own name and authors."""
    from autopsy.report.researcher import _identity_rows

    root = tmp_path / "w.zip.unpacked"
    for rel in ("work/ext/manifest.json", "work/photo.jpeg", "work/lib/pkg/LICENSE", "work/a.txt"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x")

    def doc(path: str, text: str) -> Finding:
        detail = {"path": path, "excerpt": text, "credits": []}
        return _F(kind="authored-documentation", layer=Layer.GUEST, summary="d", detail=detail)

    def meta(rel: str, tags: dict[str, str]) -> Finding:
        return _F(
            kind="metadata",
            layer=Layer.GUEST,
            summary="m",
            target_path=str(root / rel),
            detail={"tags": tags},
        )

    kb = _kb(
        doc(
            "work/lib/pkg/README.txt",
            "Pkgname Class 1.6-beta\nWritten by Lib Author\n"
            "Released under GNU General Public License\nCopyright 2004 Lib Author",
        ),
        doc(
            "work/lib/pkg/LICENSE", "GNU GENERAL PUBLIC LICENSE\nCopyright (C) 1989 Some Foundation"
        ),
        doc("work/a.txt", "Installation Notes\nto run it, open the extension"),
        meta(
            "work/photo.jpeg",
            {
                "EXIF:Artist": "Photo Grapher",
                "EXIF:Copyright": "Photo Grapher Hafenstraße 46/2 12345 Sampletown "
                "mail@grapher-example.org +4917600000000",
            },
        ),
        meta("work/ext/manifest.json", {"JSON:Name": "Example Work", "JSON:Author": "Ada Example"}),
    )
    f = ic.identity_clues(kb, root)
    assert f is not None
    kb.findings.append(f)
    every = json.dumps(f.detail, ensure_ascii=False)
    for gone in ("Pkgname", "Lib Author", "Some Foundation", "Installation Notes", "1989"):
        assert gone not in every
    for pii in ("Hafenstraße", "mail@grapher-example.org", "4917600000000"):
        assert pii not in every
    rows = _identity_rows(kb)
    assert rows["title"][0][0] == "Example Work"
    assert rows["maker"][0][0] == "Ada Example"
    assert all(conf == "low" for v, _s, conf in rows["maker"] if "Photo Grapher" in v)


def test_identity_rows_hold_names_only_and_rank_the_works_own_manifest() -> None:
    """Regressions from one verify run, all read off records harvested before the fix: a photo's
    copyright row kept its masked mail domain and phone stub; a forked extension's upstream vendor
    (a page comment) and a font's PostScript © vendor became makers; a Markdown link and a date
    fragment stayed in a maker; a keyword list became the title; a forked upstream's manifest
    outranked the work's own."""
    from autopsy.report.researcher import _identity_rows

    clues = {
        "titles": [
            {"value": "Alpha, net, tags", "source": "metadata dc:subject", "member": "w/p.html"},
            {
                "value": "Upstream Blocker",
                "source": "metadata JSON:Name",
                "member": "w/platform/other/manifest.json",
            },
            {"value": "Own Work", "source": "metadata JSON:Name", "member": "w/manifest.json"},
        ],
        "names": [
            {
                "value": "Upstream Dev & contributors",
                "source": "metadata JSON:Author",
                "member": "w/platform/other/manifest.json",
            },
        ],
        "copyrights": [
            {
                "value": "Photo Grapher … m…@grapher-example.org +491 …",
                "source": "metadata EXIF:Copyright",
                "member": "w/p.jpeg",
            },
            {
                "value": "Copyright (C) 2006-2015 Vendor Example GmbH",
                "source": "page source comment",
                "member": "w/block.html",
                "years": ["2006", "2015"],
                "holder": "Vendor Example GmbH",
            },
            {
                "value": "(C) 1987-1996 Type Example Systems Incorporated All Rights Reserved",
                "source": "metadata PostScript:Copyright",
                "member": "w/map",
                "years": ["1987", "1996"],
            },
            {
                "value": "7.0r198, © Player Example, Inc 1985-1998",
                "source": "vers resource",
                "member": "w/Projector",
                "years": ["1985", "1998"],
                "holder": "7.0r198, - Player Example, Inc",
            },
            {
                "value": "Copyright Ann One, Bob Two, 2011-03-11. [site.example](http://site.example/)",
                "source": "shipped document",
                "member": "README.md",
                "years": ["2011"],
                "holder": "Ann One, Bob Two, -03-11. [site.example](http://site.example/)",
            },
            {
                "value": "© 2009 [Cy Three](http://cy.example/)",
                "source": "shipped document",
                "member": "README.md",
                "years": ["2009"],
                "holder": "[Cy Three](http://cy.example/)",
            },
        ],
    }
    kb = _kb(_F(kind="identity-clues", layer=Layer.GUEST, summary="c", detail=clues))
    kb.source = SourceInfo(key="local", filename="own-work.zip")
    rows = _identity_rows(kb)
    assert rows["title"][0][0] == "Own Work"
    assert not any("Alpha" in v for v, _s, _c in rows["title"])
    assert all(c == "low" for v, _s, c in rows["title"] + rows["maker"] if "Upstream" in v)
    makers = " | ".join(v for v, _s, _c in rows["maker"])
    for gone in (
        "@",
        "+49",
        "…",
        "Vendor Example",
        "Type Example",
        "Player",
        "[",
        "http",
        "-03-11",
    ):
        assert gone not in makers, gone
    assert "Photo Grapher" in makers and "Ann One, Bob Two (© 2011)" in makers
    assert "Cy Three (© 2009)" in makers  # a linked name keeps the name
    assert not any(v in ("1985", "1987", "1996") for v, _s, _c in rows.get("year", []))
