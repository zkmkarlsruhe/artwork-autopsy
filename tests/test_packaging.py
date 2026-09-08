"""Lockfile guard for the optional path dependencies (issue #2).

`poetry.lock` once carried `url = "../vmctl/vmctl-core"` for the `vmctl-core`
directory dependency while `pyproject.toml` declared `../vmctl-core`, so
`poetry install --extras drive` aborted with "Path .../vmctl/vmctl-core for
vmctl-core does not exist". `poetry check --lock` does not compare those paths,
and the drive tests importorskip, so the breakage stayed invisible in CI.
"""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _pyproject_path_deps() -> dict[str, str]:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = cfg["tool"]["poetry"]["dependencies"]
    return {n: s["path"] for n, s in deps.items() if isinstance(s, dict) and "path" in s}


def _lock_directory_sources() -> dict[str, str]:
    lock = tomllib.loads((ROOT / "poetry.lock").read_text(encoding="utf-8"))
    return {
        p["name"]: p["source"]["url"]
        for p in lock["package"]
        if p.get("source", {}).get("type") == "directory"
    }


def test_lock_directory_paths_match_pyproject():
    declared, locked = _pyproject_path_deps(), _lock_directory_sources()
    assert declared, "expected at least one path dependency (vmctl-core, tree-sitter-lingo)"
    for name, path in declared.items():
        assert locked.get(name) == path, f"{name}: lock says {locked.get(name)!r}, want {path!r}"


def test_path_dependencies_resolve_from_the_documented_checkout():
    # ../vmctl-core is a sibling submodule of the vmctl superproject; the vendored
    # grammar is in-tree. A missing sibling is a checkout problem, not a lock problem.
    for name, path in _pyproject_path_deps().items():
        target = (ROOT / path).resolve()
        if name == "vmctl-core" and not target.exists():
            continue  # standalone clone without the superproject siblings
        assert (target / "pyproject.toml").is_file(), f"{name}: no pyproject at {target}"
