"""Static tool: ``sampler_disk`` — Roland S-7xx sampler floppies (S-750 / S-760 / S-770 / S-772).

Many 1990s installations made their sound with a hardware sampler driven over MIDI; the sounds survive
only on the sampler's own floppies. This reader turns such a disk image into what a restoration needs:
which MIDI channel each performance part listens on, which patch it plays, which keys map to which
sample, and the samples' names, rates, root keys and play modes. Each part becomes a ``midi-listen``
finding, so the code that sends on that channel (``midi-emit``) is linked to the sampler.

Layout after ConvertWithMoss (git-moss, LGPL-3.0, ``format/roland/s7xx``), reimplemented from the
offsets only: header ("S770 MR25A" at byte 4, counts at 0x108), names at 0x1200, performances at
0x4E00 (256 B), patches at 0x8E00 (256 B, key map for keys 21..108 at +32), partials at 0x10E00
(128 B, sample selector at +16), sample headers at 0x18E00 (48 B, 32 B padding after every 10).
Parse-never-execute; the audio is not decoded here.
"""

from __future__ import annotations

import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "sampler_disk (python)"
_MAGIC = b"S770 MR25A"
_RATES = {0: 48000, 1: 44100, 2: 24000, 3: 22050, 4: 30000, 5: 15000}
_MODES = {
    2: "one-shot",
    3: "forward loop",
    4: "alternate loop",
    5: "reverse one-shot",
    6: "reverse loop",
}
_MAX_READ = 4 * 1024 * 1024


def _asc(b: bytes) -> str:
    """Fixed-width name; the player pads with spaces and may close the field with '/'."""
    s = b.decode("latin-1").strip(" \x00")
    return s[:-1].rstrip() if s.endswith("/") and s[:-1].endswith(" ") else s


def _s8(b: int) -> int:
    return b - 256 if b > 127 else b


def parse(d: bytes) -> dict | None:
    if len(d) < 0x1F800 or d[4:14] != _MAGIC:
        return None
    n_perf, n_patch, n_part, n_smp = struct.unpack_from("<4H", d, 0x108)
    if max(n_perf, n_patch, n_part, n_smp) > 512:
        return None
    samples = []
    o = 0x18E00
    for i in range(n_smp):
        r = d[o : o + 48]
        samples.append(
            {
                "name": _asc(r[:16]),
                "rate": _RATES.get(r[44] & 0xF),
                "root_key": r[45],
                "mode": _MODES.get(r[36], str(r[36])),
            }
        )
        o += 48 + (32 if (i + 1) % 10 == 0 else 0)
    partials = []
    for i in range(n_part):
        r = d[0x10E00 + 128 * i : 0x10E00 + 128 * (i + 1)]
        (sel,) = struct.unpack_from("<h", r, 16)
        partials.append(
            {
                "name": _asc(r[:16]),
                "sample": samples[sel]["name"] if 0 <= sel < len(samples) else None,
            }
        )
    patches = []
    for i in range(n_patch):
        r = d[0x8E00 + 256 * i : 0x8E00 + 256 * (i + 1)]
        keys = [_s8(b) for b in r[32:120]]
        ranges, cur, lo = [], None, 0
        for k, part in enumerate([*keys, None]):
            if part != cur:
                if cur is not None and cur >= 0 and cur < len(partials):
                    ranges.append(
                        {"keys": [lo + 21, k - 1 + 21], "sample": partials[cur]["sample"]}
                    )
                cur, lo = part, k
        patches.append({"name": _asc(r[:16]), "key_map": ranges})
    performances = []
    for i in range(n_perf):
        r = d[0x4E00 + 256 * i : 0x4E00 + 256 * (i + 1)]
        chans = []
        for b in r[0x30:0x40]:
            chans += [b & 0xF, b >> 4]
        parts = []
        for p in range(32):
            sel = _s8(r[0x10 + p])
            if sel < 0 or sel >= len(patches):
                continue
            parts.append(
                {
                    "part": p + 1,
                    "channel": chans[p] + 1,
                    "receive": bool(r[0x40 + p] & 0x80),
                    "patch": patches[sel]["name"],
                    "keys": [r[0x60 + p], r[0x80 + p]],
                }
            )
        performances.append({"name": _asc(r[:16]), "parts": parts})
    return {
        "volume": _asc(d[0x1200:0x1210]),
        "disk_name": _asc(d[0x180:0x190]),
        "version": _asc(d[0x20:0x3F]),
        "performances": performances,
        "patches": patches,
        "samples": samples,
    }


@register_tool(
    name="sampler_disk",
    phases=(1,),
    handles_ext=(".img", ".ima", ".dsk", ".out"),
    handles_magic=((4, _MAGIC),),
    description="Roland S-7xx sampler floppies: performance parts (MIDI channel, patch), key map, samples.",
)
def sampler_disk(target: str, context: IntakeReport) -> list[Finding]:
    p = Path(target)
    try:
        if not p.is_file():
            return []
        with p.open("rb") as fh:
            d = fh.read(_MAX_READ)
    except OSError:
        return []
    disk = parse(d)
    if disk is None:
        return []
    name = p.name
    findings = [
        Finding(
            kind="content-type",
            layer=Layer.HOST,
            summary=f"{name}: Roland S-7xx sampler disk '{disk['volume'] or disk['disk_name']}' — "
            f"{len(disk['samples'])} sample(s): {', '.join(s['name'] for s in disk['samples'][:8])}",
            detail={"from": name, "container": "roland-s7xx-disk", **disk},
            evidence="'S770 MR25A' header; performance/patch/partial/sample tables",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    by_patch = {pt["name"]: pt for pt in disk["patches"]}
    seen: set[tuple[int, str]] = set()
    for perf in disk["performances"]:
        for part in perf["parts"]:
            if not part["receive"] or (part["channel"], part["patch"]) in seen:
                continue
            seen.add((part["channel"], part["patch"]))
            key_map = by_patch.get(part["patch"], {}).get("key_map", [])
            findings.append(
                Finding(
                    kind="midi-listen",
                    layer=Layer.HOST,
                    summary=f"{name}: sampler part {part['part']} listens on MIDI channel "
                    f"{part['channel']} (patch {part['patch']})",
                    detail={
                        "from": name,
                        "player": "Roland S-7xx sampler",
                        "channel": part["channel"],
                        "notes": part["keys"],
                        "messages": ["note-on", "note-off"],
                        "performance": perf["name"],
                        "patch": part["patch"],
                        "key_map": key_map,
                    },
                    evidence="performance part receive switch, channel nibble, patch selector",
                    source_tool=_SRC,
                    confidence=Confidence.HIGH,
                    target_path=target,
                )
            )
    return findings
