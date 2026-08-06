"""member_id.py — the ONE canonical member identity + resolver (P1 keystone, docs/design H3).

Pins that every one of the five historical member representations (relative id, absolute workspace path,
bare basename, ``.unpacked/``-prefixed path, decompiled ``from::rel`` id) folds to the SAME canonical id,
so the orphan/duplicate-node class of bug is impossible by construction. NOTHING fuzzy at this layer."""

from __future__ import annotations

from autopsy.domain.member_id import MemberIndex, strip_to_relative


def _idx() -> MemberIndex:
    return MemberIndex(
        [
            "app/play.exe",
            "app/params208.txt",
            "movie/front.dir",
            "sub/index.html",
            "lib/util.jar",
            "other/util.jar",  # basename collision with lib/util.jar
        ]
    )


def test_exact_relative_id_is_canonical() -> None:
    assert _idx().resolve("app/play.exe") == "app/play.exe"


def test_backslashes_normalised() -> None:
    assert _idx().resolve("app\\play.exe") == "app/play.exe"


def test_absolute_workspace_path_folds_via_unpacked_marker() -> None:
    raw = "/state/jobs/j/work.zip.unpacked/app/play.exe"
    assert _idx().resolve(raw) == "app/play.exe"


def test_unpacked_prefixed_path_folds() -> None:
    assert _idx().resolve("work.zip.unpacked/movie/front.dir") == "movie/front.dir"


def test_unpacked_root_prefix_folds_when_no_marker() -> None:
    idx = _idx()
    assert idx.resolve("/ws/root/app/play.exe", unpacked_root="/ws/root") == "app/play.exe"


def test_decompiled_from_rel_id_reduces_to_owning_member() -> None:
    # {owning_member}::{path_inside_decompile_outdir} → the jar is the real member
    assert _idx().resolve("lib/util.jar::com/foo/Bar.java") == "lib/util.jar"


def test_bare_basename_resolves_to_member() -> None:
    assert _idx().resolve("play.exe") == "app/play.exe"


def test_dot_segments_collapsed() -> None:
    assert _idx().resolve("app/../app/play.exe") == "app/play.exe"


def test_basename_collision_is_deterministic_shallowest_then_alpha() -> None:
    # 'util.jar' exists at lib/ and other/ — both depth 2, so alphabetical: lib < other
    assert _idx().resolve("util.jar") == "lib/util.jar"


def test_unknown_member_is_none_never_fuzzy() -> None:
    idx = _idx()
    assert idx.resolve("does_not_exist.bin") is None
    assert idx.resolve("") is None
    # a name that only PARTIALLY overlaps a member must NOT fuzzy-match — structural layer is exact-only
    assert idx.resolve("play") is None  # no member basename 'play'


def test_resolve_or_basename_miss_returns_basename_string() -> None:
    idx = _idx()
    assert idx.resolve_or_basename("nested/dir/newthing.cfg") == "newthing.cfg"
    # a hit still returns the canonical id
    assert idx.resolve_or_basename("play.exe") == "app/play.exe"


def test_strip_to_relative_is_pure_string_fold_no_membership() -> None:
    # strip_to_relative does NOT check membership — it only folds representation
    assert strip_to_relative("x.zip.unpacked/a/b/c.txt") == "a/b/c.txt"
    assert strip_to_relative("a/b.jar::deep/Class.java") == "a/b.jar"
    assert strip_to_relative("") == ""
    assert strip_to_relative("/abs/only", unpacked_root="/abs") == "only"
