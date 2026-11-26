"""Seam test: the cross-module linker welds a multi-RUNTIME chain (Flash -> PHP -> bash -> net),
the shape of a PHP+Flash news work, from each module's outbound ref — no side-car / pipeline needed."""

from __future__ import annotations

from autopsy.domain.behavior_linker import link_behavior_map
from autopsy.domain.behavior_map import BehaviorMap, BehaviorNodeKind, BehaviorRelation
from autopsy.domain.model import IntakeReport


def _comp(bmap, member):
    bmap.upsert(
        f"component:{member}", BehaviorNodeKind.COMPONENT, label=member, source_refs=[member]
    )
    return f"component:{member}"


def _reachable(bmap, src, dst, seen=None):
    seen = seen or set()
    if src == dst:
        return True
    seen.add(src)
    for e in bmap.edges:
        if e.src == src and e.dst not in seen and _reachable(bmap, e.dst, dst, seen):
            return True
    return False


def test_flash_php_bash_net_welds(empty_kb: IntakeReport) -> None:
    bmap = BehaviorMap()
    front = _comp(bmap, "front.swf")
    _comp(bmap, "ticker.swf")
    rss = _comp(bmap, "rss.php")
    _comp(bmap, "getnews.sh")

    # Flash frontend: loads a sub-movie + calls a PHP backend (refs the actionscript module emits).
    bmap.upsert(
        "behavior:as-load",
        BehaviorNodeKind.BEHAVIOR,
        detail={"behavior_kind": "timeline-navigation", "ref": "ticker.swf"},
    )
    bmap.link(front, "behavior:as-load", BehaviorRelation.INVOKES)
    bmap.upsert(
        "behavior:as-net",
        BehaviorNodeKind.BEHAVIOR,
        detail={"behavior_kind": "net-navigation", "ref": "rss.php"},
    )
    bmap.link(front, "behavior:as-net", BehaviorRelation.INVOKES)
    # PHP backend shells out to a bash script.
    bmap.upsert(
        "behavior:php-exec",
        BehaviorNodeKind.BEHAVIOR,
        detail={"behavior_kind": "shells-out", "argv_script": "getnews.sh", "ref": "getnews.sh"},
    )
    bmap.link(rss, "behavior:php-exec", BehaviorRelation.INVOKES)
    # bash reaches the net.
    bmap.upsert(
        "endpoint:nun.ch",
        BehaviorNodeKind.NETWORK_ENDPOINT,
        label="nun.ch",
        detail={"status": "likely-dead"},
    )
    bmap.link("component:getnews.sh", "endpoint:nun.ch", BehaviorRelation.TALKS_TO)

    link_behavior_map(empty_kb, bmap)

    # The linker welded the cross-runtime hops from the refs:
    assert _reachable(bmap, front, "component:rss.php"), "Flash -> PHP not welded"
    assert _reachable(bmap, front, "component:ticker.swf"), "Flash -> sub-movie not welded"
    assert _reachable(bmap, "component:rss.php", "component:getnews.sh"), "PHP -> bash not welded"
    # The whole polyglot chain is one connected flow to the network boundary.
    assert _reachable(bmap, front, "endpoint:nun.ch"), "front.swf -> ... -> net not connected"
