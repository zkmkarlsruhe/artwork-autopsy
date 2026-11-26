"""Roland S-7xx sampler floppies: performance parts become MIDI listeners, and the link to the code
that sends on their channel names the sample each sent note plays."""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.graph.projection import midi_links
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.static.tools.sampler_disk import parse, sampler_disk


def _name(s: str) -> bytes:
    return s.ljust(16).encode("latin-1")


def _disk() -> bytes:
    d = bytearray(0x1F800)
    d[4:14] = b"S770 MR25A"
    struct.pack_into("<4H", d, 0x108, 1, 1, 2, 2)  # performances, patches, partials, samples
    d[0x1200:0x1210] = _name("VOL")
    for i, smp in enumerate(("SHOT", "BLAST")):
        o = 0x18E00 + 48 * i
        d[o : o + 16] = _name(smp)
        d[o + 36], d[o + 44], d[o + 45] = 2, 1, 60  # one-shot, 44.1 kHz, root C4
    for i in range(2):
        o = 0x10E00 + 128 * i
        d[o : o + 16] = _name(f"PART{i}")
        struct.pack_into("<h", d, o + 16, i)
    d[0x8E00 : 0x8E00 + 16] = _name("KIT          /")
    for k in range(88):  # keys 21..59 -> partial 0, 60..108 -> partial 1
        d[0x8E00 + 32 + k] = 0 if k + 21 < 60 else 1
    p = 0x4E00
    d[p : p + 16] = _name("PERF")
    d[p + 0x10 : p + 0x30] = bytes([0, 0]) + b"\xff" * 30  # parts 1, 2 play patch 0
    d[p + 0x30] = 0x6 | (0x7 << 4)  # part 1 channel 7, part 2 channel 8
    d[p + 0x40] = 0x80  # only part 1 receives
    d[p + 0x60], d[p + 0x80] = 21, 108
    return bytes(d)


def test_parse_reads_parts_key_map_and_samples():
    d = parse(_disk())
    assert d is not None and d["volume"] == "VOL"
    [perf] = d["performances"]
    assert [(p["part"], p["channel"], p["receive"]) for p in perf["parts"]] == [
        (1, 7, True),
        (2, 8, False),
    ]
    assert d["patches"][0]["name"] == "KIT"
    assert d["patches"][0]["key_map"] == [
        {"keys": [21, 59], "sample": "SHOT"},
        {"keys": [60, 108], "sample": "BLAST"},
    ]
    assert d["samples"][0] == {"name": "SHOT", "rate": 44100, "root_key": 60, "mode": "one-shot"}
    assert parse(b"\0" * 0x20000) is None


def test_link_names_the_samples_the_code_plays(tmp_path: Path):
    img = tmp_path / "samples.img"
    img.write_bytes(_disk())
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += sampler_disk(str(img), kb)
    assert [f.detail["channel"] for f in kb.findings if f.kind == "midi-listen"] == [7]
    outputs = [
        # the settings set channel 7; notes 50 and 90 are in the key map
        {
            "patcher": "/a",
            "object": "noteout 5",
            "channels": [5, 7],
            "configured_channels": [7],
            "notes": [0, 50, 90],
        },
        # constant channel 7 but the settings say 3: an unconfigured default, not a link
        {
            "patcher": "/b",
            "object": "noteout 1",
            "channels": [7],
            "configured_channels": [3],
            "notes": [60],
        },
        # channel 7 but notes outside the part's key range
        {"patcher": "/c", "object": "noteout 7", "channels": [7], "notes": [5]},
    ]
    kb.findings.append(
        Finding(
            kind="midi-emit",
            layer=Layer.GUEST,
            summary="patch sends",
            detail={"from": "patch", "outputs": outputs},
            evidence="e",
            source_tool="t",
            confidence=Confidence.HIGH,
        )
    )
    [link] = midi_links(kb)
    assert link["senders"] == ["patch /a 'noteout 5'"]
    assert link["samples"] == ["BLAST", "SHOT"]
    assert "plays SHOT (note 50), BLAST (note 90)" in str(link["text"])
    assert link["plays"] == "SHOT (note 50), BLAST (note 90)"
