"""ref_resolver.py — the name-based cross-format join that stitches one outbound reference string to
the node another format module registered. These pin the CONTRACT the BehaviorMap linker builds on:
the exact→path→basename→fuzzy ladder, the basename-collision alternatives, boilerplate penalisation,
and the doctrine that an unresolved ref is the work's external boundary (not an error)."""

from __future__ import annotations

from autopsy.domain.ref_resolver import (
    BOILERPLATE,
    Match,
    prepare_candidates,
    resolve_prepared,
    resolve_ref,
)


def test_exact_matches_node_id() -> None:
    m = resolve_ref("flash:front", {"flash:front": "ui/front.swf", "php:h": "handlers/h.php"})
    assert (m.target_id, m.how, m.score) == ("flash:front", "exact", 1.0)
    assert m.alternatives == []


def test_exact_matches_member_path() -> None:
    # the ref is a member path, written with a redundant ./ and backslashes — still exact
    m = resolve_ref(".\\ui\\front.swf", {"flash:front": "ui/front.swf"})
    assert m.target_id == "flash:front"
    assert m.how == "exact"
    assert m.score == 1.0


def test_path_relative_to_referrer_dir() -> None:
    cands = {"logo": "site/assets/logo.png", "front": "site/pages/index.html"}
    m = resolve_ref("../assets/logo.png", cands, referrer_dir="site/pages")
    assert m.target_id == "logo"
    assert m.how == "path"
    assert m.score == 0.9


def test_unique_basename() -> None:
    cands = {"a": "deep/nested/report.py", "b": "other/thing.py"}
    m = resolve_ref("report.py", cands)
    assert m.target_id == "a"
    assert m.how == "basename"
    assert m.score == 0.75
    assert m.alternatives == []


def test_basename_collision_ranks_best_and_records_alternatives() -> None:
    # two members share the basename config.php — the CHARON name-collision trap. The ref shares the
    # distinctive token "handlers" with candidate "a", so a wins and b rides in alternatives.
    cands = {"a": "app/handlers/config.php", "b": "legacy/config.php"}
    m = resolve_ref("handlers/config.php", cands)
    assert m.target_id == "a"
    assert m.how == "basename"
    assert m.score == 0.75
    assert m.alternatives == ["b"]


def test_fuzzy_hit_on_token_overlap() -> None:
    # no name lines up, but the ref shares distinctive tokens with one candidate's summary
    cands = {
        "writer": "backend/player_stats_writer.py",
        "noise": "vendor/jquery.min.js",
    }
    m = resolve_ref("player_stats.php", cands)
    assert m.target_id == "writer"
    assert m.how == "fuzzy"
    assert 0.3 <= m.score < 0.6


def test_fuzzy_below_floor_is_unresolved() -> None:
    cands = {"x": "server/config.py", "y": "vendor/jquery.min.js"}
    m = resolve_ref("alpha_beta_gamma", cands)
    assert m.target_id == ""
    assert m.how == "unresolved"
    assert m.score == 0.0


def test_url_with_query_string_is_unresolved_external() -> None:
    # a curl to the live net: the work's boundary. Not matched against local files, not an error.
    cands = {"h": "local/track_handler.py"}
    m = resolve_ref("https://api.example.com/track?uid=5&submit=1", cands)
    assert m.target_id == ""
    assert m.how == "unresolved"
    assert m.score == 0.0
    assert m.alternatives == []


def test_boilerplate_penalty_changes_ranking() -> None:
    # ref "data_report": "data" is boilerplate, "report" is distinctive. Candidate A overlaps on the
    # distinctive token, candidate B only on the boilerplate one — so A wins and, alone, B is noise.
    a_and_b = {"a": "report_generator.py", "b": "data_loader.py"}
    m = resolve_ref("data_report", a_and_b)
    assert m.target_id == "a"
    assert m.how == "fuzzy"

    # with only the boilerplate-overlap candidate present, the match falls below the floor
    only_b = {"b": "data_loader.py"}
    assert resolve_ref("data_report", only_b).how == "unresolved"


def test_prepared_index_matches_per_call_resolve_across_all_rungs() -> None:
    """``prepare_candidates`` + ``resolve_prepared`` (the batch path the linker uses) must give byte-for-
    byte the same verdict as the per-call ``resolve_ref`` — the candidate index is precomputed ONCE and
    reused, but the exact→path→basename→fuzzy ladder, iteration order, and score bands are identical."""
    cands = {
        "flash:front": "ui/front.swf front-controller",
        "php:submit": "handlers/submit.php submit-handler",
        "php:submit2": "other/submit.php duplicate basename",  # basename collision → alternatives
        "bash:news": "scripts/getUserNews.sh news fetcher",
        "data:cfg": "conf/config.dat",
    }
    rows = prepare_candidates(cands)
    refs = [
        "flash:front",  # exact (id)
        "ui/front.swf",  # exact (path)
        "handlers/submit.php",  # path
        "submit.php",  # basename collision → alternatives, best-ranked wins
        "getUserNews",  # fuzzy (camelCase token overlap)
        "https://api.example.com/track",  # external boundary → unresolved
        "nothing_here_at_all",  # unresolved
    ]
    for ref in refs:
        a = resolve_ref(ref, cands)
        b = resolve_prepared(ref, rows)
        assert (a.target_id, a.how, a.score, a.alternatives) == (
            b.target_id,
            b.how,
            b.score,
            b.alternatives,
        ), ref


def test_boilerplate_set_is_the_tunable_frozenset() -> None:
    assert isinstance(BOILERPLATE, frozenset)
    assert {"index", "handler", "submit", "config", "www"} <= BOILERPLATE


def test_empty_ref_or_no_candidates_is_unresolved() -> None:
    assert resolve_ref("", {"a": "x.py"}).how == "unresolved"
    assert resolve_ref("anything.py", {}).how == "unresolved"


def test_match_is_frozen() -> None:
    m = Match(target_id="a", how="exact", score=1.0)
    try:
        m.target_id = "b"  # type: ignore[misc]
    except Exception:
        return
    raise AssertionError("Match should be immutable (frozen)")
