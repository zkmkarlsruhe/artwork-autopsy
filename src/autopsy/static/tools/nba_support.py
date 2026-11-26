"""Static tool: ``nba_support`` — which of a stack's New Button Actions a bundled player re-implements.

A HyperStudio NBA is 68k code in the stack's resource fork, named after the action ("HideCursor").
A Mac OS X player cannot execute 68k code; one that handles NBAs at all carries native
replacements, looked up by NAME — so the replacement names sit in its binary as C strings. This
tool EXTRACTS, per bundled Mach-O player that mentions NBAs, which of the NBA names the stacks
reference occur there as a whole C string, and which do not. It judges nothing: a name in the
binary is a declared replacement whose behaviour still has to be verified.

Whole-bundle, like ``entry_point``: per-member calls are skipped, the bundle-root call walks the tree.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.macho import macho_kind
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

_TOOL = "nba_support (player strings vs stack NBA resources)"
#: Read cap per player binary (a Carbon player is a few MiB; a fat one tens).
_MAX_PLAYER_BYTES = 128 * 1024 * 1024


@register_tool(
    name="nba_support",
    phases=(1,),
    description="Stack NBA names vs the native replacements a bundled Mach-O player names.",
)
def nba_support(target: str, context: IntakeReport) -> list[Finding]:
    from autopsy.static.tools.entry_point import (
        _EXCLUDE_ROOTS,
        _files,
        _opaque_exclude_roots,
        _rel,
        _workspace_root,
    )
    from autopsy.static.tools.mac_resource import carrier_verdict

    if any(part.endswith(".unpacked") for part in Path(target).parts):
        return []
    root = _workspace_root(target)
    if not root.is_dir():
        return []
    token = _EXCLUDE_ROOTS.set(_opaque_exclude_roots(context, root))
    try:
        files = _files(root)
    finally:
        _EXCLUDE_ROOTS.reset(token)
    referenced: dict[str, int] = {}
    referenced_by: dict[str, list[str]] = {}
    for f in files:
        if not f.name.startswith("._"):
            continue
        verdict = carrier_verdict(str(f))
        if verdict and verdict.get("kind") == "hyperstudio":
            for name in verdict.get("nba_names") or []:  # type: ignore[attr-defined]
                referenced[name] = referenced.get(name, 0) + 1
                referenced_by.setdefault(name, []).append(_rel(root, f.with_name(f.name[2:])))
    if not referenced:
        return []
    out: list[Finding] = []
    for f in files:
        if f.parent.name != "MacOS" or not any(p.endswith(".app") for p in f.parts):
            continue
        try:
            data = read_capped(f, _MAX_PLAYER_BYTES)
        except OSError:
            continue
        if not macho_kind(data[:8]) or b"NBA" not in data:
            continue  # not a Mach-O, or a player that never mentions NBAs
        replaced = sorted(
            n for n in referenced if b"\x00" + n.encode("mac_roman") + b"\x00" in data
        )
        missing = sorted(set(referenced) - set(replaced))
        player = _rel(root, f)
        out.append(
            Finding(
                kind="nba-support",
                layer=Layer.GUEST,
                summary=(
                    f"{player}: names {len(replaced)} of the {len(referenced)} NBA(s) the stacks "
                    f"embed as native replacements"
                    + (f"; not named: {', '.join(missing)}" if missing else "")
                ),
                detail={
                    "player": player,
                    "referenced": referenced,
                    # which stacks embed each NBA — the projection keeps only the stacks the
                    # entry reaches (a stock sample library on the disc is not the work)
                    "referenced_by": referenced_by,
                    "replaced_natively": replaced,
                    "not_replaced": missing,
                },
                evidence="NBA resource names in the stacks' resource forks vs whole C strings in "
                "the player binary (which mentions NBAs)",
                source_tool=_TOOL,
                confidence=Confidence.MEDIUM,
                target_path=player,
            )
        )
    return out
