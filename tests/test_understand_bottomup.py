"""Bottom-up narration context (reason.understand): the behavior map rendered dependency-ordered
(leaves first, entry last) so the narrator's higher-level claims rest on already-stated leaf facts."""

from __future__ import annotations

from autopsy.ai.understand import _bottom_up_digest, _bottom_up_order
from autopsy.domain.behavior_map import BehaviorMap
from autopsy.domain.behavior_map import BehaviorNodeKind as K
from autopsy.domain.behavior_map import BehaviorRelation as R


def _map() -> BehaviorMap:
    m = BehaviorMap()
    m.upsert("component:play.exe", K.COMPONENT, label="play.exe", summary="the projector")
    m.upsert(
        "state-store:config", K.STATE_STORE, label="config.ini", summary="reads the resolution"
    )
    m.upsert(
        "network-endpoint:api", K.NETWORK_ENDPOINT, label="art.example/api", summary="dead backend"
    )
    m.upsert("runtime-dependency:dx", K.RUNTIME_DEPENDENCY, label="d3d9.dll")
    m.link("component:play.exe", "state-store:config", R.READS)
    m.link("component:play.exe", "network-endpoint:api", R.TALKS_TO)
    m.link("component:play.exe", "runtime-dependency:dx", R.DEPENDS_ON)
    return m


def test_bottom_up_order_leaves_before_the_component():
    order = [n.id for n in _bottom_up_order(_map())]
    assert order[-1] == "component:play.exe"  # the root (entry) is narrated LAST
    for leaf in ("state-store:config", "network-endpoint:api", "runtime-dependency:dx"):
        assert order.index(leaf) < order.index("component:play.exe")
    assert set(order) == {
        "component:play.exe",
        "state-store:config",
        "network-endpoint:api",
        "runtime-dependency:dx",
    }  # nothing lost


def test_bottom_up_order_is_cycle_safe_and_keeps_disconnected():
    m = BehaviorMap()
    m.upsert("component:a", K.COMPONENT)
    m.upsert("component:b", K.COMPONENT)
    m.upsert("media-asset:orphan", K.MEDIA_ASSET)
    m.link("component:a", "component:b", R.INVOKES)
    m.link("component:b", "component:a", R.INVOKES)  # a cycle must not hang the DFS
    order = [n.id for n in _bottom_up_order(m)]
    assert set(order) == {"component:a", "component:b", "media-asset:orphan"}


def test_bottom_up_digest_renders_nodes_edges_and_is_surrogate_safe():
    m = _map()
    # a lone surrogate in a label (a surrogateescape'd Shift-JIS filename) must not crash the digest
    m.upsert("state-store:jp", K.STATE_STORE, label="cast\udce7.dat", summary="a shift-jis name")
    m.link("component:play.exe", "state-store:jp", R.READS)
    d = _bottom_up_digest(m)
    assert "[component] component:play.exe" in d
    assert "-reads-> state-store:config" in d
    assert "-talks-to-> network-endpoint:api" in d
    # the leaf line appears before the component's line (bottom-up ordering)
    assert d.index("state-store:config") < d.index("component:play.exe — play.exe: the projector")
    d.encode("utf-8")  # surrogate-safe: encodes without raising


def test_digest_surfaces_conflicts_and_low_confidence():
    """The compact digest must still carry the FITS signals the flat JSON did — a recorded conflict
    and a low-confidence node — so the narrator can hedge instead of over-asserting."""
    from autopsy.domain.model import Confidence

    m = BehaviorMap()
    m.upsert("component:x", K.COMPONENT, label="x", summary="the entry")
    m.get("component:x").conflicts.append("content-scan says Director; magika says Flash")
    m.upsert("state-store:cfg", K.STATE_STORE, label="cfg", summary="config")
    m.get("state-store:cfg").confidence = Confidence.LOW
    d = _bottom_up_digest(m)
    assert "[conflicts: content-scan says Director" in d
    assert "(confidence: low)" in d


def test_digest_aggregates_bulk_leaf_kinds_by_volume():
    """A LARGE sibling-set (a scraper reaching 40 endpoints) is aggregated by COUNT, not enumerated —
    volume-driven, no kind rule. A SMALL set stays individual (a work with one endpoint keeps it)."""
    big = BehaviorMap()
    big.upsert("component:x", K.COMPONENT, label="x", summary="entry")
    for i in range(40):
        big.upsert(f"network-endpoint:e{i}", K.NETWORK_ENDPOINT, label=f"host{i}.example")
        big.link("component:x", f"network-endpoint:e{i}", R.TALKS_TO)
    d = _bottom_up_digest(big)
    assert "-talks-to-> 40 network-endpoint nodes (e.g." in d  # aggregated by count
    assert "-talks-to-> network-endpoint:e" not in d  # not enumerated individually
    assert "40 network-endpoint" in d.rsplit("\n", 1)[-1]  # trailing aggregate note

    small = BehaviorMap()
    small.upsert("component:y", K.COMPONENT, label="y")
    small.upsert("network-endpoint:only", K.NETWORK_ENDPOINT, label="only.example")
    small.link("component:y", "network-endpoint:only", R.TALKS_TO)
    ds = _bottom_up_digest(small)
    assert "-talks-to-> network-endpoint:only" in ds  # small set kept individual (generic)
    assert "aggregated by count" not in ds


def test_digest_caps_huge_structural_fanout():
    """A node with a huge same-kind fan-out (a page referencing 20 other pages) is also collapsed to a
    count, so no single node blows the context — generic, not tied to any kind."""
    m = BehaviorMap()
    m.upsert("component:index", K.COMPONENT, label="index")
    for i in range(20):
        m.upsert(f"component:p{i}", K.COMPONENT, label=f"page{i}", summary="a page")
        m.link("component:index", f"component:p{i}", R.INVOKES)
    d = _bottom_up_digest(m)
    assert "-invokes-> 20 component nodes (e.g." in d  # >_EDGE_CAP -> collapsed


def test_digest_subtracts_commodity_tagged_nodes():
    """Bundled/commodity files the upstream scoping pass tagged (detail['commodity']) are SUBTRACTED
    from the authored structure — named as commodity, not authored flow — while the artist's own code
    stays. Generic: reads the tag, no hardcoded names. No-op on untagged maps."""
    m = BehaviorMap()
    m.upsert("component:work.jar", K.COMPONENT, label="Work.jar", summary="the artwork")
    m.upsert("runtime-dependency:bb", K.RUNTIME_DEPENDENCY, label="byte-buddy-1.15.11.jar")
    bb = m.get("runtime-dependency:bb")
    bb.detail["commodity"] = True
    bb.detail["commodity_reason"] = "library-artifact"
    m.link("component:work.jar", "runtime-dependency:bb", R.DEPENDS_ON)
    d = _bottom_up_digest(m)
    assert "[component] component:work.jar" in d  # authored code kept
    assert "[runtime-dependency] runtime-dependency:bb" not in d  # commodity gets no authored line
    assert "-depends-on-> 1 bundled/commodity runtime-dependency" in d  # named as commodity
    assert "commodity / bundled files SUBTRACTED" in d and "library-artifact" in d

    # a map with NO commodity tag is unchanged (no-op)
    m2 = BehaviorMap()
    m2.upsert("component:a", K.COMPONENT, label="a")
    m2.upsert("runtime-dependency:lib", K.RUNTIME_DEPENDENCY, label="somelib")
    m2.link("component:a", "runtime-dependency:lib", R.DEPENDS_ON)
    d2 = _bottom_up_digest(m2)
    assert "bundled/commodity" not in d2 and "SUBTRACTED" not in d2
    assert "-depends-on-> runtime-dependency:lib" in d2


def test_digest_keeps_ambiguous_commodity_for_researcher():
    """A CONFIDENT commodity tag is auto-subtracted; an AMBIGUOUS one (a version-named jar that might be
    the artist's own) is KEPT in the authored structure, marked for a researcher's call — never silently
    dropped. marc's rule: authored-vs-bundled on the undecidable case is a conservator's judgment."""
    m = BehaviorMap()
    m.upsert("component:work.jar", K.COMPONENT, label="work-2.3.jar", summary="the artwork?")
    m.get("component:work.jar").detail.update(
        {
            "commodity": True,
            "commodity_confidence": "ambiguous",
            "commodity_reason": "version-named library artifact",
        }
    )
    m.upsert("runtime-dependency:guava", K.RUNTIME_DEPENDENCY, label="guava-33.jar")
    m.get("runtime-dependency:guava").detail.update(
        {
            "commodity": True,
            "commodity_confidence": "confident",
            "commodity_reason": "vendored-runtime",
        }
    )
    m.link("component:work.jar", "runtime-dependency:guava", R.DEPENDS_ON)
    d = _bottom_up_digest(m)
    # ambiguous node KEPT + flagged
    assert "[component] component:work.jar" in d
    assert "(possible commodity — researcher review)" in d
    assert "flagged POSSIBLE commodity but KEPT pending a researcher" in d
    # confident node SUBTRACTED
    assert "[runtime-dependency] runtime-dependency:guava" not in d
    assert "SUBTRACTED from the authored structure" in d


def test_narration_prompt_is_bounded_to_the_model_context(monkeypatch):
    """Corpus regression 2026-10-07: the understand prompt of a large record overran gwdg-max's
    window (ContextWindowExceeded, then a paid fallback). The prompt now fits the configured
    budget and says what was cut."""
    import asyncio

    from autopsy.ai.understand import LLMUnderstander
    from autopsy.config import Settings
    from autopsy.domain.model import IntakeReport, SourceInfo

    m = BehaviorMap()
    m.upsert("component:entry.html", K.COMPONENT, label="entry.html", summary="the entry page")
    for i in range(3000):
        m.upsert(f"component:c{i}", K.COMPONENT, label=f"page{i}.html", summary="x" * 80)
        m.link(f"component:c{i}", "component:entry.html", R.INVOKES)
    kb = IntakeReport(job_id="job-big", source=SourceInfo(key="local", filename="w.zip"))
    kb.behavior_map = m
    settings = Settings()
    settings.llm.prompt_budget_tokens = 4000
    seen: list[str] = []

    class _Agent:
        async def run(self, prompt, output_type=None):
            seen.append(prompt)
            raise RuntimeError("stop here")

    u = LLMUnderstander(settings)
    monkeypatch.setattr(u, "_get_agent", lambda: _Agent())
    asyncio.run(u.narrate(kb))
    assert seen and len(seen[0]) <= 4000 * 3
    assert "omitted to fit the model's context window" in seen[0]


def test_fit_to_budget_never_returns_more_than_the_budget_allows():
    from autopsy.ai.understand import fit_to_budget

    big = "x" * 50_000
    out = fit_to_budget(big, 20, what="behavior-map")
    assert "xxxx" not in out and "omitted" in out  # no room: the marker alone, never the line
