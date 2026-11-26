"""Static tool: ``hardware_bus`` — which hardware bus a classic-Mac code resource speaks through.

Runtime modules answer "what software runs this"; they cannot see the box on the other end of a
cable. That box often IS the work (a video analyser, a stepper rig, a MIDI interface), and the only
trace it leaves in the files is the operating-system call the code makes to reach it. On 68k Mac OS
those calls are A-line traps, one instruction word each: ``A815`` is ``_SCSIDispatch`` (every SCSI
Manager call goes through it). A serial port is opened by driver name (``.AOut`` = modem port,
``.BOut`` = printer port). ``_ADBOp`` (``A07C``) was tried and dropped: single stray hits in plain
applications, and a keyboard or mouse needs no conservation note.

A 1994 Max installation is why this exists: two of its own Max externals reach a custom camera
analyser over SCSI, seven ``_SCSIDispatch`` traps each, and the report said
nothing about SCSI because no tool looked at what the code calls.

Bus signatures and known devices are DATA in ``data/hardware_catalog.json``. Parse, never execute:
the scan reads instruction words at even offsets inside code resources only, so a trap word in a
picture or a string table does not count.
"""

from __future__ import annotations

import functools
import json
import re
import struct
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools.mac_resource import (
    _APPLEDOUBLE_MAGIC,
    _APPLESINGLE_MAGIC,
    _parse_resource_fork,
    resource_fork,
    resources,
)

_SRC = "hardware_bus (python)"

#: Resource types that hold 68k code: applications, Max externals (old ``mAxL`` and later ``CCOD``),
#: HyperCard externals, drivers, system extensions, control panels.
_CODE_TYPES = ("CODE", "CCOD", "mAxL", "XCMD", "XFCN", "DRVR", "INIT", "cdev", "NBAs")


@functools.cache
def catalog() -> dict:
    """The hardware catalog (buses + devices), parsed once per process."""
    path = Path(__file__).resolve().parent / "data" / "hardware_catalog.json"
    return json.loads(path.read_text(encoding="utf-8"))


_PRINTABLE = re.compile(rb"[\x20-\x7e]{8,160}")


def bus_strings(blob: bytes, bus: str, limit: int = 6) -> list[str]:
    """What the code itself says about the device on ``bus``: printable strings that name the bus.

    A work's own hardware is not in the catalog; its messages are in its code ("no device at this
    SCSI ID", "can't open serial port"). They name the device better than any guess, and they keep
    the module general: nothing about a specific work is written down here.
    """
    words = [w.lower() for w in catalog()["buses"][bus].get("keywords", [])]
    out: list[str] = []
    for m in _PRINTABLE.finditer(blob):
        raw = m.group()
        # A Pascal string's length byte is often printable itself ("(Found no …" = 40 bytes follow)
        # and the run continues into the next field; cut to the declared length when it fits.
        if 8 <= raw[0] < len(raw):
            raw = raw[1 : 1 + raw[0]]
        text = " ".join(raw.decode("ascii").split())
        if any(re.search(rf"\b{re.escape(w)}\b", text.lower()) for w in words) and text not in out:
            out.append(text)
            if len(out) >= limit:
                break
    return out


def _trap_counts(code: bytes, traps: dict[bytes, str]) -> dict[str, int]:
    """Occurrences of each trap word at even offsets of one code-resource body."""
    out: dict[str, int] = {}
    for i in range(0, len(code) - 1, 2):
        bus = traps.get(code[i : i + 2])
        if bus:
            out[bus] = out.get(bus, 0) + 1
    return out


def scan_fork(fork: bytes) -> tuple[dict[str, int], dict[str, list[str]], list[str]]:
    """``(trap count per bus, driver names per bus, device ids)`` for one resource fork."""
    cat = catalog()
    traps = {
        bytes.fromhex(t): bus
        for bus, spec in cat["buses"].items()
        for t in spec.get("mac68k_traps", [])
    }
    try:
        types = set(_parse_resource_fork(fork))
    except (ValueError, struct.error):  # truncated or hostile fork degrades to nothing
        return {}, {}, []
    code_bodies = [body for t in _CODE_TYPES if t in types for _id, body in resources(fork, t)]
    counts: dict[str, int] = {}
    for body in code_bodies:
        for bus, n in _trap_counts(body, traps).items():
            counts[bus] = counts.get(bus, 0) + n
    blob = b"".join(code_bodies)
    names: dict[str, list[str]] = {}
    for bus, spec in cat["buses"].items():
        hits = [s for s in spec.get("mac_strings", []) if s.encode("mac_roman") in blob]
        if hits:
            names[bus] = hits
    devices = [
        d["id"]
        for d in cat["devices"]
        if any(s.encode("mac_roman") in fork for s in d.get("strings", []))
    ]
    return counts, names, devices


@register_tool(
    name="hardware_bus",
    phases=(1,),
    handles_ext=(".rsrc", ".bin"),
    handles_magic=(_APPLEDOUBLE_MAGIC, _APPLESINGLE_MAGIC),
    description="Classic-Mac 68k code: hardware buses reached via Toolbox traps "
    "(SCSI _SCSIDispatch) and serial driver names; known devices by signature.",
)
def hardware_bus(target: str, context: IntakeReport) -> list[Finding]:
    """One HOST ``hardware`` finding per bus the file's 68k code calls. Never raises."""
    p = Path(target)
    name = p.name
    stem = name[2:] if name.startswith("._") else name.removesuffix(".rsrc")
    try:
        if not p.is_file():
            return []
        fork = resource_fork(target)
        counts, driver_names, device_ids = scan_fork(fork)
    except OSError:
        return []
    cat = catalog()
    devices = [d for d in cat["devices"] if d["id"] in device_ids]
    findings: list[Finding] = []
    for bus in sorted({*counts, *driver_names}):
        traps, names = counts.get(bus, 0), driver_names.get(bus, [])
        evidence = []
        if traps:
            evidence.append(
                f"{traps}x trap {'/'.join(cat['buses'][bus]['mac68k_traps'])} in 68k code"
            )
        if names:
            evidence.append(f"driver names {', '.join(names)}")
        findings.append(
            bus_finding(
                target,
                stem,
                bus,
                "mac68k",
                "; ".join(evidence),
                # Two or more trap words in code is a call-site pattern, not a stray data word.
                Confidence.HIGH if traps >= 2 or names else Confidence.MEDIUM,
                devices=[d["id"] for d in devices if d["bus"] == bus],
                extra={
                    "traps": traps,
                    "driver_names": names,
                    "device_strings": bus_strings(fork, bus),
                },
            )
        )
    return findings


def bus_finding(
    target: str,
    stem: str,
    bus: str,
    platform: str,
    evidence: str,
    confidence: Confidence,
    devices: list[str] | None = None,
    extra: dict[str, object] | None = None,
) -> Finding:
    """The one shape every reader uses to say "this file talks to hardware on ``bus``".

    Shared so the Mac trap scan, the Amiga ``*.device`` list and Max's ``serial`` object all land in
    ``host.peripherals`` the same way (domain/graph/projection.py reads ``kind == "hardware"``).
    """
    cat = catalog()
    spec = cat["buses"][bus]
    on_bus = [d for d in cat["devices"] if d["id"] in (devices or [])]
    what = f"{spec['label']} device: {on_bus[0]['label']}" if on_bus else spec["label"]
    return Finding(
        kind="hardware",
        layer=Layer.HOST,
        summary=f"{stem}: talks to a {what}",
        detail={
            "target": stem,
            "bus": bus,
            "bus_label": spec["label"],
            "platform": platform,
            "devices": [d["id"] for d in on_bus],
            "device_labels": [d["label"] for d in on_bus],
            "device_notes": [d.get("note", "") for d in on_bus],
            "emulation": spec["emulation"],
            "fidelity": spec["fidelity"],
            "flag": spec.get("flag", ""),
            **(extra or {}),
        },
        evidence=evidence,
        source_tool=_SRC,
        confidence=confidence,
        target_path=target,
    )
