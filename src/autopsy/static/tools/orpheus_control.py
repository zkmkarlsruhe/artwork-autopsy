"""Static tool: ``orpheus_control`` — control files of the Amiga "Orpheus" music-controlled video sequencer.

Orpheus (an authoring package for The Director on the Amiga, 1988-95) plays a frame list under MIDI
control. Its control files (``*.c`` in the project's ``Control`` folder; plain text, not C) hold one
action per line: eight zero-padded numbers and a three-letter opcode. The lines that matter for how a
work is driven:

* ``mid``  v = MIDI channel, x/y = lowest/highest accepted note;
* ``act``  v = action list, x/y = note range that triggers it;
* the move lines after an ``act`` (``mvf`` forward, ``mvb`` backward, ``mvo`` oscillate, ``mlf`` loop
  while the note is held, ``mvc`` …) with first/last frame in columns 2/3.

The result is a ``midi-listen`` finding: channel, accepted notes, and which note plays which frame
range. Paired with what another machine's code sends (``midi-emit``), it describes the MIDI link
between two computers of one installation.
"""

from __future__ import annotations

import re
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "orpheus_control (python)"
_LINE = re.compile(r"^\s*(\d{1,3})((?:\s+\d{3}){7})\s+([a-z0-9]{3})\s*$")
_MOVES = {
    "mvf": "forward",
    "mvb": "backward",
    "mvo": "oscillate",
    "mlf": "loop while held",
    "mvr": "random",
    "mvc": "first frame",
    "mtl": "first-last",
    "mtf": "last-first",
}
_MAX_READ = 256 * 1024
#: The editor's empty templates, one per music-listener type (the player copies them from
#: ``oc:newctl/newctl-mlt-<n>.c`` when a new control file is made): not a work's configuration.
_TEMPLATE = re.compile(r"^newctl-mlt-\d+\.c$", re.IGNORECASE)


def parse(text: str) -> dict | None:
    """Control file -> {channel, notes, lists}; None when the text is not an Orpheus control file."""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _LINE.match(line)
        if not m:
            return None
        nums = [int(m.group(1)), *map(int, m.group(2).split())]
        rows.append((nums, m.group(3)))
    if len(rows) < 3 or not any(op == "mid" for _n, op in rows):
        return None
    channel = lo = hi = None
    lists: list[dict] = []
    current: dict | None = None
    for nums, op in rows:
        if op == "mid":
            channel, lo, hi = nums[3], nums[4], nums[5]
        elif op == "act":
            current = {"list": nums[3], "notes": [nums[4], nums[5]], "moves": []}
            lists.append(current)
        elif op in _MOVES and current is not None:
            current["moves"].append({"op": op, "mode": _MOVES[op], "frames": [nums[1], nums[2]]})
    if lo is not None and hi is not None:
        for entry in lists:
            entry["reachable"] = lo <= entry["notes"][0] <= hi or entry["list"] == 0
    return {"channel": channel, "notes": [lo, hi], "lists": lists}


@register_tool(
    name="orpheus_control",
    phases=(1,),
    handles_ext=(".c",),
    description="Amiga Orpheus control files: MIDI channel, accepted notes, note -> frame sequence.",
)
def orpheus_control(target: str, context: IntakeReport) -> list[Finding]:
    p = Path(target)
    if _TEMPLATE.match(p.name):
        return []
    try:
        if not p.is_file():
            return []
        with p.open("rb") as fh:
            raw = fh.read(_MAX_READ)
    except OSError:
        return []
    parsed = parse(raw.decode("latin-1"))
    if parsed is None:
        return []
    ch, (lo, hi) = parsed["channel"], parsed["notes"]
    used = [e for e in parsed["lists"] if e.get("reachable") and e["moves"] and e["list"] != 0]
    if not used:
        return []  # an editor template (only the start list shows a frame): no MIDI-driven sequence
    return [
        Finding(
            kind="midi-listen",
            layer=Layer.GUEST,
            summary=f"{p.name}: Orpheus listens on MIDI channel {ch}, notes {lo}-{hi}; "
            f"{len(used)} note-triggered sequence(s)",
            detail={
                "from": p.name,
                "player": "Orpheus (Amiga)",
                "channel": ch,
                "notes": [lo, hi],
                "messages": ["note-on", "note-off"],
                "lists": parsed["lists"][:32],
            },
            evidence="control file 'mid' and 'act' lines",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
