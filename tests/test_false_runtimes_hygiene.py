"""False runtimes + endpoint hygiene on optical-disc bundles (synthetic fixtures only).

Each test pins one structural signal that used to fire on byte collisions or on documentation:
  * an AIFF ``FORM`` / a bare ``00 00 03 F3`` is not Amiga evidence;
  * digit-dot runs and case-mangled host-shaped bytes in binary data are not endpoints;
  * a plain documentation page beside a binary work does not make it a web work, and catalog
    placeholder rows never become endpoints;
  * decompiled output is never a runtime requirement;
  * members under an absolute, nested installer dest are counted by preflight.
"""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.graph.edges import _add_network_edges
from autopsy.domain.graph.projection import project
from autopsy.domain.model import (
    Authority,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
    SourceInfo,
)
from autopsy.domain.preflight import preflight
from autopsy.domain.runtime_graph import NodeRole, RunGraph
from autopsy.domain.url_hygiene import BARE_IPV4_RE, clean_bare_ip, clean_host
from autopsy.runtime.dispatch import dispatch
from autopsy.static.tools.amiga import hunk_kind, hunk_kind_of


def _kb(entry: str | None = None) -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="disc.zip"))
    if entry is not None:
        kb.entry_point = EntryPoint(
            path=entry, kind="windows-gui", authority=Authority.DETERMINISTIC, evidence="e"
        )
    return kb


def _u32(*values: int) -> bytes:
    return b"".join(struct.pack(">I", v) for v in values)


def _hunk_exe() -> bytes:
    code = b"\x4e\x75" * 4
    return _u32(0x3F3, 0, 1, 0, 0, len(code) // 4, 0x3E9, len(code) // 4) + code + _u32(0x3F2)


def _pe() -> bytes:
    head = bytearray(512)
    head[:2] = b"MZ"
    head[0x3C:0x40] = struct.pack("<I", 0x40)
    head[0x40:0x44] = b"PE\x00\x00"
    head[0x40 + 24 : 0x40 + 26] = struct.pack("<H", 0x10B)
    return bytes(head)


def _modules(tmp_path: Path, files: dict[str, bytes], kb: IntakeReport) -> list[str]:
    members = []
    for rel, data in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        members.append((rel, str(p)))
    return dispatch(members, kb).module_ids


# --------------------------------------------------------------------------- 1 amiga


def test_aiff_and_a_bare_hunk_magic_are_not_amiga(tmp_path: Path) -> None:
    """``FORM....AIFF`` is Apple audio; ``00 00 03 F3`` followed by data is a big-endian 1011."""
    aiff = b"FORM" + _u32(30) + b"AIFFCOMM" + _u32(18) + b"\x00" * 18
    fake_hunk = _u32(0x3F3) + b"\x12\x34\x56\x78" * 16
    mods = _modules(
        tmp_path,
        {"snd.AIF": aiff, "data.bin": fake_hunk, "icon.info": b"\x00" * 90, "d.adf": b"x" * 64},
        _kb(),
    )
    assert "amiga" not in mods
    assert hunk_kind(tmp_path / "data.bin") == ""


def test_real_amiga_evidence_still_fires(tmp_path: Path) -> None:
    ilbm = b"FORM" + _u32(4) + b"ILBM"
    boot = b"DOS\x01" + b"\x00" * 1020
    for name, data in {"pic": ilbm, "prog": _hunk_exe(), "floppy.adf": boot}.items():
        sub = tmp_path / name
        assert _modules(sub, {name: data}, _kb()) == ["amiga"], name
    assert hunk_kind(tmp_path / "prog" / "prog") == "executable"
    # SAS/C layout: a HUNK_DEBUG block right after the size table is still a valid executable.
    code = b"\x4e\x75" * 4
    sas = _u32(0x3F3, 0, 1, 0, 0, 2, 0x3F1, 1) + b"TEST" + _u32(0x3E9, 2) + code + _u32(0x3F2)
    assert hunk_kind_of(sas) == "executable"


# --------------------------------------------------------------------------- 2 endpoints


def test_digit_dot_runs_are_not_ip_endpoints() -> None:
    junk = "4.4.45.55/5545/4/4.454/5.54/4544.4..54 x 44.44.44.4/4.4.5.4.44/55/5545. 4.5.4.45/4"
    assert [c for c in BARE_IPV4_RE.findall(junk) if clean_bare_ip(c)] == []
    assert BARE_IPV4_RE.findall("v 4.4.5.4.44") == []  # a slice of a longer run never matches
    assert clean_bare_ip("192.168.122.1/?query=a") == "192.168.122.1/?query=a"
    assert clean_bare_ip("194.81.91.114:1626") == "194.81.91.114:1626"
    assert clean_bare_ip("10.0.0.5/1.2/3") is None  # digit-only path = the same run continuing
    assert [clean_bare_ip(c) for c in BARE_IPV4_RE.findall("x 194.81.91.114:123456 y")] == [None]
    assert clean_bare_ip("192.168.1.1:" + "9" * 5000) is None  # no int() on an unbounded port


def test_case_mangled_binary_hosts_are_not_endpoints() -> None:
    for junk in ("reservados.Com", "wwwE.EAPW.DE", "2u.CO", "a1.IO", "94.ME", "FM.FM"):
        assert clean_host(junk, binary=True) is None, junk
    assert clean_host("WWW.EXAMPLE.ORG", binary=True) == "www.example.org"  # all-caps convention
    assert clean_host("www.MyStudio.com", binary=True) == "www.mystudio.com"
    assert clean_host("www.xy.com", binary=True) == "www.xy.com"
    # text sources: DNS is case-insensitive and all-digit registrable names exist
    assert clean_host("www.Example.Com") == "www.example.com"
    assert clean_host("0110.org") == "0110.org"


def test_mail_domains_and_truncated_hosts_are_not_endpoints() -> None:
    """A contact address names a mailbox, not a host the work reaches; ``…co.jp`` must not be cut
    to a ``…co`` host; a real multi-label country host is taken whole."""
    graph = RunGraph()
    graph.upsert("movie.dir", NodeRole.ASSET)
    blob = (
        "e-mail: someone@lab.example.co.jp \x01 x 1234@mail.example.com \x02 see www.example.co.jp"
    )
    _add_network_edges(graph, "movie.dir", blob)
    assert [n.id for n in graph.network_nodes()] == ["www.example.co.jp"]


def test_binary_blob_yields_no_network_nodes() -> None:
    graph = RunGraph()
    graph.upsert("movie.dir", NodeRole.ASSET)
    blob = "4.45.4.44/4.5.5454.4.4 \x01 Derechos reservados.Com \x02 wwwE.EAPW.DE 4.4.54.45/5/4."
    _add_network_edges(graph, "movie.dir", blob + " see http://www.example.org/x", binary=True)
    assert [n.id for n in graph.network_nodes()] == ["http://www.example.org/x"]


# --------------------------------------------------------------------------- 3 documentation html


_DOC = (
    b"<html><body><table><tr><td>About this disc <a href='x.html'>more</a></td></tr></body></html>"
)


def test_documentation_page_beside_a_binary_work_is_not_a_web_work(tmp_path: Path) -> None:
    kb = _kb(entry="win/saver.scr")
    comp_ids = _modules(tmp_path, {"win/saver.scr": _pe(), "readme.html": _DOC}, kb)
    assert "web_html" not in comp_ids and "native_pe" in comp_ids


def test_active_page_entry_page_and_pure_html_stay_web(tmp_path: Path) -> None:
    active = _DOC.replace(b"<body>", b"<body><script>go()</script>")
    kb = _kb(entry="win/app.exe")
    assert "web_html" in _modules(tmp_path / "a", {"win/app.exe": _pe(), "i.html": active}, kb)
    form = _DOC.replace(b"<body>", b"<body><form action='/cgi-bin/q'><input name=q></form>")
    kb = _kb(entry="server.py")
    assert "web_html" in _modules(tmp_path / "f", {"win/app.exe": _pe(), "ui.html": form}, kb)
    redirect = _DOC.replace(b"<html>", b'<html><meta http-equiv="Refresh" content="0;url=a.html">')
    kb = _kb(entry="win/app.exe")
    assert "web_html" in _modules(tmp_path / "r", {"win/app.exe": _pe(), "go.html": redirect}, kb)
    late = _DOC.replace(b"<body>", b"<body>" + b"<p>text</p>" * 8000 + b"<a onclick='go()'>x</a>")
    kb = _kb(entry="win/app.exe")
    assert "web_html" in _modules(tmp_path / "d", {"win/app.exe": _pe(), "l.html": late}, kb)
    kb = _kb(entry="INDEX.HTML")  # an autorun line spells the entry differently from the member
    assert "web_html" in _modules(tmp_path / "e", {"win/app.exe": _pe(), "index.html": _DOC}, kb)
    kb = _kb(entry="index.html")
    assert "web_html" in _modules(tmp_path / "b", {"win/app.exe": _pe(), "index.html": _DOC}, kb)
    assert _modules(tmp_path / "c", {"index.html": _DOC}, _kb(entry="index.html")) == ["web_html"]


def test_catalog_placeholder_rows_never_become_endpoints(tmp_path: Path) -> None:
    p = tmp_path / "index.html"
    p.write_bytes(_DOC)
    comp = dispatch([("index.html", str(p))], _kb(entry="index.html"))
    urls = [str(f.detail.get("url")) for f in comp.findings if f.kind == "dead-link"]
    hosts = [str(e.get("host")) for e in comp.known_endpoints]
    for row in urls + hosts:
        assert "(" not in row and "per-artwork" not in row, row


# --------------------------------------------------------------------------- 4 decompile output


def test_decompiled_source_is_never_a_runtime_requirement() -> None:
    kb = _kb(entry="win/saver.scr")
    g = RunGraph()
    g.upsert("win/saver.scr", NodeRole.ENTRY)
    g.upsert("analysis/native/saver-1/src/saver.scr.c", NodeRole.RUNTIME, label="saver.c (src)")
    g.upsert("analysis:native/saver-1/src/other.c", NodeRole.RUNTIME, label="other.c")
    g.upsert("OPENGL32.dll", NodeRole.RUNTIME, detail={"runtime": "OpenGL"})
    kb.run_graph = g
    project(kb)
    assert kb.layers.guest.runtime == ["OpenGL"]
    assert ".c" not in kb.verdict


# --------------------------------------------------------------------------- 5 preflight


def test_preflight_counts_members_under_an_absolute_nested_installer_dest() -> None:
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="tree",
            layer=Layer.GUEST,
            summary="unpacked",
            detail={
                "dest": "/state/jobs/j/up.zip.unpacked/disc.iso.unpacked/win/setup.msi.unpacked",
                "members": 2,
                "container": "installer:msi",
            },
            evidence="e",
            source_tool="unpack",
        )
    )
    members = [
        "disc.iso.unpacked/win/setup.msi.unpacked/a.scr",
        "disc.iso.unpacked/win/setup.msi.unpacked/sub/b.dll",
        "disc.iso.unpacked/win/setup.msi",
        "disc.iso.unpacked/other/setup.msi.unpacked.txt",
        "disc.iso.unpacked/readme.html",
    ]
    pf = preflight(kb, members)
    assert (pf.installer_members, pf.total_members) == (2, 5)
    # the same tree reported again with a relative dest (relative storage root) is ONE installer
    rel = kb.findings[0].model_copy(deep=True)
    rel.detail["dest"] = "state/jobs/j/up.zip.unpacked/disc.iso.unpacked/win/setup.msi.unpacked"
    kb.findings.append(rel)
    pf = preflight(kb, members)
    assert len(pf.installers) == 1 and pf.installer_members == 2
    # ...but the same installer name on another disc of the bundle is a second installer
    other = rel.model_copy(deep=True)
    other.detail["dest"] = "/state/jobs/j/up.zip.unpacked/disc2.iso.unpacked/win/setup.msi.unpacked"
    kb.findings.append(other)
    pf = preflight(kb, [*members, "disc2.iso.unpacked/win/setup.msi.unpacked/c.scr"])
    assert len(pf.installers) == 2 and pf.installer_members == 3


def test_java_needs_an_applet_that_names_its_code_and_template_hosts_need_a_reference(
    tmp_path: Path,
) -> None:
    """Prose about an applet, a parser that matches "<APPLET", a plug-in installer's .jar trigger
    and ``navigator.javaEnabled()`` are no Java; an ``<applet code=>`` is. A runtime's catalog
    download hosts become endpoints only where the work's own files name them."""
    page = (
        b"<html><body><script>if (navigator.javaEnabled()) "
        b'trig.StartSoftwareUpdate("http://plug.example/Player.jar");'
        b'var tags = ["<A HREF", "<APPLET", "<LI"];</script>'
        b"A Java <APPLET> shows up as an animal</APPLET> in the picture.</body></html>"
    )

    def run(files: dict[str, bytes]) -> tuple[list[str], list[str]]:
        members = []
        for rel, data in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            members.append((rel, str(p)))
        comp = dispatch(members, _kb(entry="w/index.html"))
        urls = [str(f.detail.get("url")) for f in comp.findings if f.kind == "dead-link"]
        return comp.module_ids, urls

    mods, urls = run({"w/index.html": page})
    assert "java" not in mods and not any("java" in u for u in urls)

    applet = b'<html><body><applet code="art.Main" archive="art.jar"></applet></body></html>'
    mods, urls = run({"a/index.html": applet})
    assert "java" in mods and not any("java" in u for u in urls)  # template host not named

    named = applet + b'<a href="http://java.com/download">get the plug-in</a>'
    mods, urls = run({"b/index.html": named})
    assert "java" in mods and "java.com" in urls and not any("oracle" in u for u in urls)
