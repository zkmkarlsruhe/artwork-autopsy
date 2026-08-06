"""causal_graph_dot node identity: with a MemberIndex, two DIFFERENT files that share a basename stay
two nodes (was one false-merged node); without an index it keeps the historical basename behaviour."""

from types import SimpleNamespace as NS

from autopsy.domain.graph_dot import causal_graph_dot
from autopsy.domain.member_id import MemberIndex


def _find(target: str, seam: str) -> NS:
    return NS(
        target_path=target,
        detail={"via": "seam-causal", "seam": seam, "trigger": "load", "mechanism": "include"},
    )


_FINDINGS = [_find("a/foo.php", "x.php"), _find("b/foo.php", "y.php")]


def test_no_false_merge_with_index() -> None:
    dot = causal_graph_dot(
        _FINDINGS, member_index=MemberIndex(["a/foo.php", "b/foo.php", "x.php", "y.php"])
    )
    # a/foo.php and b/foo.php are DIFFERENT files -> two distinct boxes, both labelled by basename
    assert dot.count('label="foo.php"') == 2, dot


def test_basename_merge_without_index() -> None:
    dot = causal_graph_dot(_FINDINGS)  # no index -> historical basename identity
    assert dot.count('label="foo.php"') == 1, dot


def test_dynamic_cgi_seam_is_endpoint_ellipse() -> None:
    import re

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
    dot = causal_graph_dot(findings, member_index=MemberIndex(["net.java"]))
    # server-call renders as an endpoint ellipse labelled by basename, not a file box
    assert re.search(r'label="StoreObj\.cgi",\s*shape=ellipse', dot), dot
