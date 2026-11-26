"""What the work DOES, stated from its code — deterministic sentences for the understand layer.

The behaviour map lists files and edges; a conservator needs the behaviour: which states the work cycles
through, which parameters the artist exposed, which custom code drives which device, what the machines
send each other. The readers already extract that (patch structure, 68k code maps, hardware, firmware,
MIDI links, the restoration inventory). This module turns it into short sentences, each marked with its
evidence class: ``[observed]`` read from the files, ``[inferred]`` matched or derived across them.
"""

from __future__ import annotations

from typing import Any

from autopsy.domain.model import IntakeReport

_MIN_MENU = 4  # a menu of state names, not a two-item switch
_GENERIC_LABELS = {"x", "y", "state", "on/off", "number"}


def _as_list(v: object) -> list[Any]:
    return list(v) if isinstance(v, list) else []


def _join(items: list[str], limit: int) -> str:
    more = len(items) - limit
    return ", ".join(items[:limit]) + (f" (+{more})" if more > 0 else "")


def code_facts(kb: IntakeReport) -> list[str]:
    from autopsy.domain.graph.projection import hardware_users, midi_links, work_hardware
    from autopsy.domain.inventory import restoration_inventory

    facts: list[str] = []

    # state vocabularies and labelled parameters (Max patch structure)
    menus: dict[tuple[str, ...], str] = {}
    labels: list[str] = []
    tables: dict[str, list[str]] = {}
    for f in kb.findings:
        if f.kind != "patch-structure":
            continue
        name = str(f.detail.get("from") or "")
        for m in _as_list(f.detail.get("menus")):
            items = tuple(str(i) for i in _as_list(m.get("items")) if isinstance(m, dict))
            if len(items) >= _MIN_MENU and not any(set(items) <= set(k) for k in menus):
                menus[items] = f"{name} {m.get('patcher', '')}".strip()
        for p in _as_list(f.detail.get("parameters")):
            lab = str(p.get("label") or "").strip() if isinstance(p, dict) else ""
            if (
                lab
                and lab.lower() not in _GENERIC_LABELS
                and not lab.strip("()").isdigit()
                and lab not in labels
            ):
                labels.append(lab)
        for t in _as_list(f.detail.get("tables")):
            if isinstance(t, dict):
                keys = []
                for e in _as_list(t.get("entries")):
                    words = str(e).split()
                    if words and words[0] not in ("flags",):
                        keys.append(
                            words[1]
                            if words[0] in ("nstore", "store") and len(words) > 1
                            else words[0]
                        )
                if keys:
                    tables.setdefault(str(t.get("name")), keys)
    for items, where in menus.items():
        facts.append(
            f"[observed] A state menu in {where} names {len(items)} states: {_join(list(items), 14)}."
        )
    if labels:
        facts.append(
            f"[observed] The artist labelled {len(labels)} adjustable parameters: {_join(labels, 14)}."
        )
    for tname, keys in list(tables.items())[:4]:
        facts.append(f"[observed] Table `{tname}` holds {len(keys)} entries: {_join(keys, 10)}.")

    # devices, firmware, custom code that drives them
    hw_files: set[str] = set()
    for (bus, device), found in work_hardware(kb).items():
        users = hardware_users(found)
        said = [str(s) for f in found for s in _as_list(f.detail.get("device_strings"))][:2]
        what = f"{bus} device" + (f" ({device})" if device else "")
        facts.append(
            f"[observed] The code drives a {what} through {', '.join(users[:4])}"
            + (f"; its own messages: {'; '.join(repr(s) for s in said)}" if said else "")
            + "."
        )
        hw_files.update(str(f.target_path) for f in found if f.target_path)
    fw: dict[str, list[str]] = {}
    for f in kb.findings:
        if f.kind == "embedded-firmware":
            fw.setdefault(str(f.detail.get("from")), []).append(str(f.detail.get("label")))
    for host_file, labs in fw.items():
        facts.append(
            f"[observed] {host_file} stores device firmware ({', '.join(repr(x) for x in labs)}) and "
            "downloads it into the device at start."
        )
    custom = {
        str(x).rsplit("/", 1)[-1]
        for f in kb.findings
        for x in _as_list(f.detail.get("candidate_externals"))
    }
    maps: dict[str, Any] = {}
    for f in kb.findings:
        name = str(f.detail.get("from") or "")
        if (
            f.kind == "code-map"
            and name not in maps
            and (f.target_path in hw_files or name in fw or name in custom)
        ):
            maps[name] = f
    for name, f in sorted(
        maps.items(), key=lambda kv: -int(kv[1].detail.get("function_count") or 0)
    )[:6]:
        names = [str(n) for n in _as_list(f.detail.get("functions"))]
        names = names[1:] if names[:1] == ["main"] else names
        count = f.detail.get("function_count", len(names))
        facts.append(
            f"[observed] Custom 68k code {name}: {count} function(s), "
            + (f"named e.g. {_join(names, 8)}." if names else "without symbol names.")
        )

    # what the machines send each other
    listens = {str(f.detail.get("from")): f for f in kb.findings if f.kind == "midi-listen"}
    for link in midi_links(kb):
        lf = listens.get(str(link["listener"]))
        seqs = []
        for e in _as_list(lf.detail.get("lists")) if lf else []:
            if (
                not isinstance(e, dict)
                or not e.get("reachable")
                or not e.get("moves")
                or e.get("list") == 0
            ):
                continue
            mv = e["moves"][0]
            seqs.append(
                f"note {e['notes'][0]} -> frames {mv['frames'][0]}-{mv['frames'][1]} ({mv['mode']})"
            )
        if link.get("plays"):
            facts.append(
                f"[inferred] It plays sounds on the {link['player']} over MIDI channel "
                f"{link['channel']} ({link['listener']}): {link['plays']}."
            )
            continue
        facts.append(
            f"[inferred] It sends its state as MIDI notes on channel {link['channel']} to "
            f"{link['player']} ({link['listener']})"
            + (f": {'; '.join(seqs[:6])}" if seqs else "")
            + "."
        )
    gaps = [str(i["item"]) for i in restoration_inventory(kb) if i["status"] == "not in bundle"]
    if gaps:
        facts.append(
            f"[inferred] The code addresses equipment the bundle does not contain: {'; '.join(gaps)}."
        )
    return facts
