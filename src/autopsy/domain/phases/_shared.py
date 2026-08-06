"""Cross-phase filesystem helpers (module-split-review §P3 ``phases/_shared.py``).

These resolve the member frame (the ``*.unpacked/`` root, member ids, absolute member paths) and
are used by 2+ phases (scope / static / quickpass / codesem / deepread / causal / the orchestrator).
They live here — not in any one phase module — so the phases stay acyclic.

PURE domain logic: imports only the graph package (for :func:`is_cruft_member`) and the stdlib.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.graph import is_cruft_member


def _under_any_root(member: str, roots: list[str]) -> bool:
    """Whether ``member`` sits at or under any of the ``roots`` (POSIX prefix)."""
    return any(member == r or member.startswith(r + "/") for r in roots)


def _unpacked_root(workspace: Path) -> Path:
    """The member root: the single ``*.unpacked/`` subtree if present, else the workspace itself."""
    roots = sorted(p for p in workspace.glob("*.unpacked") if p.is_dir())
    return roots[0] if roots else workspace


def _unpacked_members(workspace: Path) -> list[str]:
    """Member ids = POSIX paths relative to the ``*.unpacked/`` root (the entry-point tool's frame).

    Drops OS/FS cruft + our own outputs (:func:`is_cruft_member`) so they never become analysis
    targets / graph nodes."""
    base = _unpacked_root(workspace)
    if not base.exists():
        return []
    return [
        rel
        for f in base.rglob("*")
        if f.is_file() and not is_cruft_member(rel := f.relative_to(base).as_posix())
    ]


def _member_target(workspace: Path, rel: str) -> str:
    """ABSOLUTE path of an unpacked member ``rel`` (so ``_run_static_tools`` never re-prefixes it).

    Usually ``rel`` is a path relative to the unpacked root. But a deterministic entry point can be
    recorded as a BARE basename (e.g. ``launcher.jar`` for a jar nested at ``work/launcher.jar``);
    a literal join then points at a non-existent file and the deep-readers see nothing. So when the
    direct join is missing we fall back to a single basename match under the unpacked tree — the
    deep-read then operates on the REAL member (the shallowest match, deterministic).
    """
    root = _unpacked_root(workspace)
    direct = (root / rel).resolve()
    if direct.exists() or "/" in rel or "\\" in rel:
        return str(direct)
    base = Path(rel).name
    matches = sorted(
        (p for p in root.rglob(base) if p.is_file()),
        key=lambda p: (len(p.relative_to(root).parts), str(p)),
    )
    return str(matches[0].resolve()) if matches else str(direct)
