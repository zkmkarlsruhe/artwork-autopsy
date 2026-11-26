"""Researcher-facing SYNTHESIS views over the accumulated findings — NO new extraction (charter):

  * DEPENDENCY MANIFEST — what the artwork BRINGS WITH IT: the bundled runtimes / installers /
    vendored subtrees it ships (``kb.opaque_subtrees``), the runtimes it REQUIRES (runtime findings
    from the catalog), and the dead servers it phones home to (dead-link findings). A conservator's
    provisioning + replacement list — an SBOM in spirit (purl added once hashlookup identifies a
    component).
  * ASSET CATALOGUE — the work's OWN media/data, grouped by kind (casts/movies/images/audio/fonts/
    data/code/docs), EXCLUDING the bundled-dependency subtrees + machine-generated files. "What is
    actually in the piece."

Both are pure functions of the ``IntakeReport``; ``domain.kb`` renders them as KB docs. Reuses the
scoping opaque set + the format-ID / runtime / network findings already in the KB.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any

from autopsy.domain.model import IntakeReport
from autopsy.domain.scoping import is_generated_file


def _conf(value: Any) -> str:
    return getattr(value, "value", None) or str(value)


def _opaque_roots(kb: IntakeReport) -> list[str]:
    return [r.root for r in kb.opaque_subtrees if r.opaque]


def _under_any(path: str, roots: list[str]) -> bool:
    return any(path == r or path.startswith(r + "/") for r in roots)


# ── dependency manifest ──────────────────────────────────────────────────────────────────────


def dependency_manifest(kb: IntakeReport) -> list[dict[str, Any]]:
    """The dependencies the artwork carries — bundled (opaque subtrees), required (runtime findings),
    and network (dead servers). Deduped; ordered bundled → required → network."""
    deps: list[dict[str, Any]] = []
    for r in kb.opaque_subtrees:
        if not r.opaque:
            continue
        deps.append(
            {
                "class": "bundled",
                "kind": r.kind,
                "name": r.label,
                "root": r.root,
                "members": r.member_count,
                "confidence": _conf(r.confidence),
                "judged_by": r.judged_by,
                "note": r.reason,
            }
        )
    seen_rt: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime" or "opaque_subtree" in f.detail:  # bundled ones already listed above
            continue
        name = str(f.detail.get("runtime") or f.summary)
        key = name.lower()
        if key in seen_rt:
            continue
        seen_rt.add(key)
        deps.append(
            {
                "class": "required",
                "kind": "runtime",
                "name": name,
                "base_vm": str(f.detail.get("base_vm", "")),
                "note": f.evidence,
            }
        )
    for ep in kb.layers.network.endpoints:
        deps.append(
            {
                "class": "network",
                "kind": "endpoint",
                "name": ep.url,
                "status": ep.status,
                "handling": ep.handling,
            }
        )
    return deps


# ── asset catalogue ──────────────────────────────────────────────────────────────────────────

#: format/content-type "group" (or a coarse mime prefix) → a researcher-facing asset category.
_ASSET_KIND: dict[str, str] = {
    "image": "images",
    "audio": "audio",
    "video": "video",
    "font": "fonts",
    "text": "text/data",
    "application": "data",
    "archive": "archives",
}
#: finding kinds that describe a concrete member (what we catalogue).
_CATALOGUE_KINDS = frozenset({"format", "content-type", "media", "director-cast"})


def _asset_group(detail: dict[str, Any]) -> str:
    """Coarse researcher category from a format/content-type finding's group + mime."""
    group = str(detail.get("group") or "").lower()
    if group in _ASSET_KIND:
        return _ASSET_KIND[group]
    mime = str(detail.get("mime_type") or detail.get("mime") or "").lower()
    prefix = mime.split("/", 1)[0]
    return _ASSET_KIND.get(prefix, "other")


# ── context material ─────────────────────────────────────────────────────────────────────────

#: A folder of material that belongs to the work but is not the work: device disks (a sampler's
#: floppies), manuals, photos and video of the installation. Read like everything else (a sampler
#: disk still names the channels its parts listen on), but kept out of the work's assets.
CONTEXT_DIRS = frozenset({"context", "_context"})
_CONTEXT_DEPTH = 2  # the folder sits at the top of the bundle or inside its one wrapper folder


def _member_tail(path: str) -> str:
    if ".unpacked/" in path:
        return path.split(".unpacked/", 1)[-1]
    return PurePosixPath(path).name if path.startswith("/") else path  # relative = member path


def is_context(path: str) -> bool:
    """True when ``path`` lies in the bundle's context folder (``context/`` or ``_context/``)."""
    dirs = PurePosixPath(_member_tail(path)).parts[:-1]
    return any(d.lower() in CONTEXT_DIRS for d in dirs[:_CONTEXT_DEPTH])


#: what a context file is, best description first
_CONTEXT_KINDS = ("content-type", "media", "format")


def context_material(kb: IntakeReport) -> list[dict[str, str]]:
    """The context folder's files, each with what the readers made of it."""
    best: dict[str, tuple[int, str]] = {}
    for f in kb.findings:
        if not f.target_path or f.kind not in _CONTEXT_KINDS or not is_context(f.target_path):
            continue
        tail = _member_tail(f.target_path)
        # a reader that recognised the container outranks a generic file-type guess
        rank = _CONTEXT_KINDS.index(f.kind) + (
            0 if f.detail.get("container") else len(_CONTEXT_KINDS)
        )
        if tail not in best or rank < best[tail][0]:
            best[tail] = (rank, f.summary)
    return [{"path": p, "what": w} for p, (_r, w) in sorted(best.items())]


def context_notice(kb: IntakeReport) -> str:
    """A request for related material, when the code addresses equipment the bundle lacks and no
    context folder came with it; '' otherwise."""
    if context_material(kb):
        return ""
    gaps = [
        str(i["item"])
        for i in restoration_inventory(kb)
        if i["status"] in ("not in bundle", "hardware not in bundle")
    ]
    if not gaps:
        return ""
    return (
        "Related material not submitted: the code addresses "
        + "; ".join(gaps[:4])
        + (f" (+{len(gaps) - 4})" if len(gaps) > 4 else "")
        + ". Device disks (sampler or controller floppies), manuals, and photos or video of the "
        "installation can be added in a 'context/' folder of the bundle: they are read, linked to "
        "the code, and kept apart from the work's own files."
    )


def asset_catalogue(kb: IntakeReport) -> dict[str, list[dict[str, str]]]:
    """The work's OWN assets grouped by kind, EXCLUDING bundled-dependency subtrees + generated files.
    One entry per member (deduped by path), from the deterministic format-ID / media findings."""
    opaque = _opaque_roots(kb)
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen: set[str] = set()
    for f in kb.findings:
        if f.kind not in _CATALOGUE_KINDS or not f.target_path or is_context(f.target_path):
            continue
        rel = PurePosixPath(f.target_path).as_posix()
        # normalise to the member-relative tail (target_path is often absolute)
        tail = rel.split(".unpacked/", 1)[-1] if ".unpacked/" in rel else PurePosixPath(rel).name
        if tail in seen or _under_any(tail, opaque) or is_generated_file(tail):
            continue
        seen.add(tail)
        fmt = str(
            f.detail.get("format") or f.detail.get("label") or f.detail.get("mime_type") or f.kind
        )
        kind = "casts/movies" if f.kind == "director-cast" else _asset_group(f.detail)
        groups[kind].append({"path": tail, "format": fmt})
    return {k: sorted(v, key=lambda e: e["path"]) for k, v in sorted(groups.items())}


# ---------------------------------------------------------------------------
# RESTORATION INVENTORY — the equipment a work needs, from its code, with quantities and gaps.
# ---------------------------------------------------------------------------

#: guest runtime label fragment -> the machine it runs on
_MACHINES = (
    ("amigaos", "Amiga computer (m68k, AmigaOS)"),
    ("classic mac", "classic Macintosh (Mac OS)"),
    ("hypercard", "classic Macintosh (Mac OS)"),
    ("max/msp", "computer running Max"),
)


def _as_list(v: object) -> list[Any]:
    return list(v) if isinstance(v, list) else []


def restoration_inventory(kb: IntakeReport) -> list[dict[str, Any]]:
    """What a restoration has to provide: machines, devices (with unit counts from the code), device
    firmware, MIDI interfaces, receivers the code sends to that are not in the bundle, the display
    mode, and the conservator's stated peripherals. Each item names its basis and a status."""
    from autopsy.domain.graph.projection import hardware_users, midi_links, work_hardware

    items: list[dict[str, Any]] = []

    def add(item: str, qty: str, status: str, basis: str) -> None:
        items.append({"item": item, "quantity": qty, "status": status, "basis": basis})

    # machines
    runtimes = " | ".join(kb.layers.guest.runtime).lower()
    if any(
        f.kind == "content-type"
        and f.detail.get("container") in ("max-patch-binary", "max-patch-text")
        for f in kb.findings
    ):
        runtimes += " | classic mac"  # Max 2/3 patches ran only on classic Mac OS
    seen_m: set[str] = set()
    for frag, machine in _MACHINES:
        if frag in runtimes and machine not in seen_m:
            if machine == "computer running Max" and "classic Macintosh (Mac OS)" in seen_m:
                continue
            seen_m.add(machine)
            arch = kb.layers.host.arch or "?"
            add(machine, "≥ 1", "software in bundle", f"runtime {frag}; work code {arch}")

    # device-driving object instances (how many units a device external drives)
    instances: dict[str, int] = {}
    for f in kb.findings:
        found_inst = f.detail.get("instances") if f.kind == "patch-structure" else None
        if isinstance(found_inst, dict):
            for cls, n in found_inst.items():
                instances[str(cls)] = max(instances.get(str(cls), 0), int(n))

    for (bus, device), found in work_hardware(kb).items():
        users = hardware_users(found)
        counts = ", ".join(f"{u} x{instances[u]}" for u in users if u in instances)
        name = f"{bus} device: {device}" if device else f"{bus} device"
        said = [str(s) for f in found for s in _as_list(f.detail.get("device_strings"))][:2]
        add(
            name,
            counts or "≥ 1",
            "hardware not in bundle",
            f"used by {', '.join(users)}" + (f"; code says: {'; '.join(said)}" if said else ""),
        )

    for f in kb.findings:
        if f.kind == "embedded-firmware":
            add(
                f"device firmware '{f.detail.get('label') or f.detail.get('resource')}'",
                "1",
                "preserved in bundle",
                f"{f.detail.get('from')} resource {f.detail.get('resource')}",
            )

    # MIDI: links, unmatched sends, inbound merges
    links = midi_links(kb)
    for link in links:
        add(
            f"MIDI connection, channel {link['channel']}",
            "1",
            "inferred from both sides",
            str(link["text"]),
        )
    listened = {link["channel"] for link in links}
    sent: dict[int, list[str]] = {}
    inbound: set[int] = set()
    emits = [f for f in kb.findings if f.kind == "midi-emit"]
    # a patch whose channels come from the work's settings file outranks variants with constants only
    # (an older version of the same patch with its settings as embedded presets)
    configured = [
        f
        for f in emits
        if any(
            _as_list(o.get("configured_channels"))
            for o in _as_list(f.detail.get("outputs"))
            if isinstance(o, dict)
        )
    ]
    for f in configured or emits:
        for o in _as_list(f.detail.get("outputs")):
            if not isinstance(o, dict):
                continue
            if any("notein" in str(s) for s in _as_list(o.get("note_from"))):
                inbound.update(int(c) for c in _as_list(o.get("channels")))
                continue
            # channels the work's settings configure win over constants in the patch
            chans = _as_list(o.get("configured_channels")) or _as_list(o.get("channels"))
            for c in chans:
                sent.setdefault(int(c), []).append(f"{f.detail.get('from')} '{o.get('object')}'")
    missing = sorted(c for c in sent if c not in listened)
    if missing:
        add(
            f"MIDI receiver(s) on channel(s) {', '.join(map(str, missing))}",
            str(len(missing)),
            "not in bundle",
            "the code sends there: " + "; ".join(sorted({s for c in missing for s in sent[c]})[:4]),
        )
    if inbound:
        add(
            f"another machine sending MIDI on channel(s) {', '.join(map(str, sorted(inbound)))}",
            "≥ 1",
            "not in bundle",
            "notein -> noteout pass-through (MIDI merge) in the code",
        )
    if links or sent:
        add(
            "MIDI interface",
            f"≥ {len(seen_m) or 1}",
            "hardware not in bundle",
            "one per machine on the MIDI line",
        )

    host = kb.layers.host
    if host.display or host.resolution:
        add(
            f"display: {host.display or ''} {host.resolution or ''}".strip(),
            "≥ 1",
            "to be sourced",
            "image files of the work",
        )
    for p in host.peripherals:
        if not any(
            p == i["item"] or p.startswith(("MIDI link", "SCSI", "serial", "parallel"))
            for i in items
        ):
            add(p, "?", "stated by conservator", "intake")
    return items
