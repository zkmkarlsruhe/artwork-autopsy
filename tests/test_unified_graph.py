"""unified_graph — the same file, seen by all three graphs under different id spellings, must collapse
to ONE canonical ``file:{MemberId}`` node so the projection is connected (no disconnected islands)."""

from __future__ import annotations

from types import SimpleNamespace as NS

from autopsy.domain.runtime_graph import NodeRole
from autopsy.domain.unified_graph import unified_graph


def _report() -> NS:
    # run-graph keys the BARE member; a nested cast + its archive.
    run_nodes = [
        NS(
            id="pkg.zip",
            role=NodeRole.ARCHIVE,
            label="pkg.zip",
            provenance=[],
            detail={},
            rank=0.0,
            important=False,
            digest="",
            confidence_tier=3,
            incomplete="",
        ),
        NS(
            id="sub/cast.dcr",
            role=NodeRole.ASSET,
            label="cast.dcr",
            provenance=[],
            detail={},
            rank=0.0,
            important=False,
            digest="",
            confidence_tier=3,
            incomplete="",
        ),
    ]
    run_edges = [
        NS(src="pkg.zip", dst="sub/cast.dcr", relation="contains", confidence_tier=3, evidence="")
    ]
    run = NS(nodes=run_nodes, edges=run_edges)

    # behavior-map keys file:{full member}; plus a behaviour hanging off the cast.
    beh_nodes = [
        NS(
            id="file:sub/cast.dcr",
            kind="component",
            label="cast.dcr",
            provenance=[],
            detail={},
            summary="",
            layer="",
            confidence="",
        ),
        NS(
            id="behavior:play:sub/cast.dcr",
            kind="behavior",
            label="play",
            provenance=[],
            detail={},
            summary="plays",
            layer="",
            confidence="",
        ),
    ]
    beh_edges = [
        NS(
            src="file:sub/cast.dcr",
            dst="behavior:play:sub/cast.dcr",
            relation="invokes",
            summary="",
            evidence="",
        )
    ]
    beh = NS(nodes=beh_nodes, edges=beh_edges)

    # causal finding keys only the BASENAME (the historical fragmenting bug).
    findings = [
        NS(
            target_path="cast.dcr",
            detail={
                "via": "seam-causal",
                "seam": "index.html",
                "trigger": "keyDown",
                "mechanism": "member.text =",
            },
        ),
    ]
    return NS(run_graph=run, behavior_map=beh, findings=findings)


def test_same_file_collapses_to_one_canonical_node() -> None:
    g = unified_graph(_report())
    ids = [n["id"] for n in g["nodes"]]
    cast = [i for i in ids if i.startswith("file:") and i.endswith("cast.dcr")]
    # ONE cast node, canonical (full member, file: prefix) — not three (bare / file:full / file:basename)
    assert cast == ["file:sub/cast.dcr"], cast
    assert len(ids) == len(set(ids)), "duplicate node ids in the projection"


def test_projection_is_connected() -> None:
    g = unified_graph(_report())
    ids = {n["id"] for n in g["nodes"]}
    adj: dict[str, set[str]] = {i: set() for i in ids}
    for e in g["edges"]:
        adj[e["src"]].add(e["dst"])
        adj[e["dst"]].add(e["src"])
    seen: set[str] = set()
    stack = [next(iter(ids))]
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        stack += [y for y in adj[x] if y not in seen]
    # run(contains) + behaviour(invokes) + causal(keyDown) all hang off the ONE cast node → connected
    assert seen == ids, f"islands: {ids - seen}"


def _report_endpoints() -> NS:
    # SAME server reached two ways: run-graph keys the full URL, causal keys the bare host.
    run_nodes = [
        NS(
            id="app.dir",
            role=NodeRole.ENTRY,
            label="app.dir",
            provenance=[],
            detail={},
            rank=0.0,
            important=False,
            digest="",
            confidence_tier=3,
            incomplete="",
        ),
        NS(
            id="http://www.x.org/a?q=1",
            role=NodeRole.NETWORK,
            label="http://www.x.org/a?q=1",
            provenance=[],
            detail={},
            rank=0.0,
            important=False,
            digest="",
            confidence_tier=3,
            incomplete="",
        ),
    ]
    run_edges = [
        NS(
            src="app.dir",
            dst="http://www.x.org/a?q=1",
            relation="connects",
            confidence_tier=3,
            evidence="",
        )
    ]
    run = NS(nodes=run_nodes, edges=run_edges)
    beh = NS(nodes=[], edges=[])
    findings = [
        NS(
            target_path="app.dir",
            detail={
                "via": "seam-causal",
                "host": "www.x.org",
                "seam": "http://www.x.org/a",
                "trigger": "load",
                "mechanism": "getNetText",
            },
        ),
    ]
    return NS(run_graph=run, behavior_map=beh, findings=findings)


def test_same_endpoint_collapses_by_host() -> None:
    g = unified_graph(_report_endpoints())
    ids = [n["id"] for n in g["nodes"]]
    eps = [i for i in ids if i.startswith("endpoint:")]
    # full URL (run) + bare host (causal) -> ONE endpoint node keyed by host
    assert eps == ["endpoint:www.x.org"], eps
    assert len(ids) == len(set(ids)), "duplicate node ids"


def _report_dynamic() -> NS:
    run = NS(
        nodes=[
            NS(
                id="net.java",
                role=NodeRole.ASSET,
                label="net.java",
                provenance=[],
                detail={},
                rank=0.0,
                important=False,
                digest="",
                confidence_tier=3,
                incomplete="",
            ),
        ],
        edges=[],
    )
    findings = [
        NS(
            target_path="net.java",
            detail={
                "via": "seam-causal",
                "seam": "../cgi/StoreObj.cgi?",
                "trigger": "click",
                "mechanism": "url =",
            },
        ),
    ]
    return NS(run_graph=run, behavior_map=NS(nodes=[], edges=[]), findings=findings)


def test_dynamic_cgi_seam_is_endpoint_not_file() -> None:
    g = unified_graph(_report_dynamic())
    kinds = {n["id"]: n["kind"] for n in g["nodes"]}
    # the relative CGI call is a server endpoint, NOT a bundled file node
    assert kinds.get("endpoint:storeobj.cgi") == "endpoint", kinds
    assert not any(i.startswith("file:") and "cgi" in i.lower() for i in kinds), kinds


def test_same_directory_copy_gets_its_representatives_causal_edges() -> None:
    """``a.dir`` and its byte-identical ``b.dir`` sit in one folder; the causal pass keeps findings
    only for the read (``a.dir``). The graph must still lead from ``b.dir`` to them: one
    ``identical-to`` edge per copy onto the read member, no re-stated causal edges."""
    from autopsy.domain.model import ContentCopies

    def node(i: str) -> NS:
        return NS(
            id=i,
            role=NodeRole.ASSET,
            label=i,
            provenance=[],
            detail={},
            rank=0.0,
            important=False,
            digest="",
            confidence_tier=3,
            incomplete="",
        )

    members = ["m/a.dir", "m/b.dir", "other/c.dir", "m/next.dir"]
    seam = NS(
        target_path="m/a.dir",
        detail={"via": "seam-causal", "seam": "m/next.dir", "trigger": "exitFrame"},
    )
    report = NS(
        run_graph=NS(nodes=[node(m) for m in members], edges=[]),
        behavior_map=None,
        findings=[seam],
        content_copies=[
            ContentCopies(
                read_as="m/a.dir", copies=["m/a.dir", "m/b.dir", "other/c.dir"], sha256="x"
            )
        ],
    )
    g = unified_graph(report)
    causal = {(e["src"], e["dst"]) for e in g["edges"] if e["kind"] == "causal"}
    assert causal == {("file:m/a.dir", "file:m/next.dir")}
    alias = {(e["src"], e["dst"]) for e in g["edges"] if e["label"] == "identical-to"}
    assert alias == {("file:m/b.dir", "file:m/a.dir"), ("file:other/c.dir", "file:m/a.dir")}
