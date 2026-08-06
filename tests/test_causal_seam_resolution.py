"""Invoker-relative seam resolution: a relative seam PATH binds to the invoker's OWN copy, recovering
the folder a bare-basename tie-break would lose (and mis-attribute)."""

from autopsy.domain.member_id import MemberIndex
from autopsy.domain.phases.causal import _resolve_seam_against_invoker


def test_relative_seam_binds_to_invoker_local_file() -> None:
    midx = MemberIndex(["platform/mv3/extension/js/theme.js", "src/js/theme.js"])
    # from the mv3 dashboard, js/theme.js is the mv3 copy — NOT the basename tie-break (src/js/theme.js)
    assert (
        _resolve_seam_against_invoker("platform/mv3/extension/dashboard.js", "js/theme.js", midx)
        == "platform/mv3/extension/js/theme.js"
    )
    assert (
        midx.resolve("theme.js") == "src/js/theme.js"
    )  # the wrong file basename would have picked


def test_no_rewrite_for_bare_name_root_or_url() -> None:
    midx = MemberIndex(["a/foo.js"])
    assert _resolve_seam_against_invoker("x/y.js", "foo.js", midx) is None  # bare basename
    assert _resolve_seam_against_invoker("x/y.js", "/foo.js", midx) is None  # root-relative
    assert _resolve_seam_against_invoker("x/y.js", "http://h/foo.js", midx) is None  # url


def test_unshipped_relative_stays_none() -> None:
    midx = MemberIndex(["web/java/NetThread.java"])
    # a relative CGI the bundle does not ship -> None (stays a dynamic endpoint downstream)
    assert (
        _resolve_seam_against_invoker("web/java/NetThread.java", "../cgi/StoreObj.cgi?", midx)
        is None
    )
