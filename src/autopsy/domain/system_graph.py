"""The work as a SYSTEM: machines, the devices their code drives, device firmware, MIDI and video links.

The run graph shows files and what they reference. A restoration first needs the other picture: which
computers there were, what hangs off each one, and what travels between them. This view is derived
from findings only (no extraction): per-file platform evidence assigns files to machines, hardware
findings hang devices off their machine, embedded firmware hangs off its device, MIDI links connect
machines, and what the code addresses but the bundle lacks is drawn dashed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from autopsy.domain.model import IntakeReport

_MACHINE_LABEL = {
    "mac": "classic Macintosh",
    "amiga": "Amiga",
    "max": "computer running Max",
}


@dataclass
class SystemGraph:
    nodes: dict[str, dict[str, str]] = field(default_factory=dict)  # id -> {label, kind, missing}
    edges: list[tuple[str, str, str, bool]] = field(default_factory=list)  # src, dst, label, dashed

    def node(self, nid: str, label: str, kind: str, missing: bool = False) -> str:
        self.nodes.setdefault(
            nid, {"label": label, "kind": kind, "missing": "1" if missing else ""}
        )
        return nid

    def edge(self, a: str, b: str, label: str, dashed: bool = False) -> None:
        if (a, b, label, dashed) not in self.edges:
            self.edges.append((a, b, label, dashed))


def _platforms(kb: IntakeReport) -> dict[str, str]:
    """file path -> platform, from the readers that recognised it."""
    out: dict[str, str] = {}
    for f in kb.findings:
        p = f.target_path
        if not p:
            continue
        tool = f.source_tool or ""
        if tool.startswith(("amiga_", "orpheus_")):
            out.setdefault(p, "amiga")
        elif tool.startswith(("mac_resource", "mac_code", "hardware_bus")):
            out.setdefault(p, "mac")
        elif tool.startswith("max_patch"):
            container = f.detail.get("container")
            classic = container in ("max-patch-binary", "max-patch-text") or any(
                g.target_path == p
                and g.detail.get("container") in ("max-patch-binary", "max-patch-text")
                for g in kb.findings
                if g.kind == "content-type"
            )
            out.setdefault(p, "mac" if classic else "max")
    return out


def build_system_graph(kb: IntakeReport) -> SystemGraph:
    from autopsy.domain.graph.projection import hardware_users, midi_links, work_hardware

    g = SystemGraph()
    plat = _platforms(kb)

    def machine(path: str | None) -> str | None:
        p = plat.get(path or "")
        return g.node(f"m:{p}", _MACHINE_LABEL[p], "machine") if p else None

    # devices on their machine
    device_of_file: dict[str, str] = {}
    for (bus, device), found in work_hardware(kb).items():
        did = g.node(
            f"d:{bus}:{device}", f"{bus} device" + (f": {device}" if device else ""), "device"
        )
        per_machine: dict[str, list[str]] = {}
        for f in found:
            m = machine(f.target_path)
            if m:
                per_machine.setdefault(m, []).extend(hardware_users([f]))
            if f.target_path:
                device_of_file.setdefault(f.target_path, did)
        for m, users in per_machine.items():
            g.edge(m, did, f"{bus} ({', '.join(sorted(set(users))[:4])})")
    # firmware: hangs off the device its host file drives, else off the machine
    for f in kb.findings:
        if f.kind != "embedded-firmware":
            continue
        fid = g.node(
            f"f:{f.detail.get('label')}", f"firmware '{f.detail.get('label')}'", "firmware"
        )
        target = device_of_file.get(f.target_path or "") or machine(f.target_path)
        if target:
            g.edge(fid, target, "downloaded at start", dashed=True)
    # MIDI links between machines
    emit_paths = {
        str(f.detail.get("from")): f.target_path for f in kb.findings if f.kind == "midi-emit"
    }
    listen_paths = {
        str(f.detail.get("from")): f.target_path for f in kb.findings if f.kind == "midi-listen"
    }
    linked: set[int] = set()
    for link in midi_links(kb):
        dst = machine(listen_paths.get(str(link["listener"])))
        senders = link["senders"] if isinstance(link["senders"], list) else []
        src = machine(emit_paths.get(str(senders[0]).split(" ")[0])) if senders else None
        if src and not dst and link["player"]:  # a device that listens (a sampler), not a computer
            dst = g.node(f"d:midi:{link['player']}", str(link["player"]), "device")
        if src and dst:
            g.edge(src, dst, f"MIDI ch {link['channel']}")
            linked.add(int(str(link["channel"])))
    # what the code sends to / receives from but the bundle lacks (from the restoration inventory)
    from autopsy.domain.inventory import restoration_inventory

    mac = next((n for n in g.nodes if n == "m:mac"), None) or next(
        (n for n in g.nodes if n.startswith("m:")), None
    )
    for item in restoration_inventory(kb):
        name = str(item["item"])
        if item["status"] != "not in bundle" or mac is None:
            continue
        if name.startswith("MIDI receiver"):
            nid = g.node(f"x:{name}", name, "missing", missing=True)
            g.edge(mac, nid, "MIDI", dashed=True)
        elif name.startswith("another machine"):
            nid = g.node(f"x:{name}", name, "missing", missing=True)
            g.edge(nid, mac, "MIDI in (merge)", dashed=True)
    # video out of the machine whose image files define the display mode
    host = kb.layers.host
    if host.display or host.resolution:
        img_machine = None
        for f in kb.findings:
            if f.detail.get("display_modes") and plat.get(f.target_path or ""):
                img_machine = machine(f.target_path)
                break
        if img_machine:
            vid = g.node(
                "v:display",
                f"display {host.display or ''} {host.resolution or ''}".strip(),
                "display",
            )
            g.edge(img_machine, vid, "video")
    return g


def system_graph_dot(kb: IntakeReport) -> str:
    """Graphviz source for the system graph ("" when the work is a single plain computer)."""
    g = build_system_graph(kb)
    if len(g.nodes) <= 1:
        return ""
    shape = {
        "machine": "box3d",
        "device": "box",
        "firmware": "note",
        "missing": "box",
        "display": "box",
    }
    fill = {
        "machine": "#dbe8f6",
        "device": "#fbe3c3",
        "firmware": "#e8f5e0",
        "missing": "#ffffff",
        "display": "#eeeeee",
    }

    def q(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [
        "digraph system {",
        '  rankdir=LR; node [fontname="Helvetica", fontsize=10, style="filled"];',
        '  edge [fontname="Helvetica", fontsize=9];',
    ]
    for nid, n in g.nodes.items():
        style = '"dashed"' if n["missing"] else '"filled"'
        lines.append(
            f"  {q(nid)} [label={q(n['label'])}, shape={shape.get(n['kind'], 'box')}, "
            f"fillcolor={q(fill.get(n['kind'], '#ffffff'))}, style={style}];"
        )
    for a, b, label, dashed in g.edges:
        lines.append(
            f"  {q(a)} -> {q(b)} [label={q(label)}" + (", style=dashed" if dashed else "") + "];"
        )
    lines.append("}")
    return "\n".join(lines) + "\n"
