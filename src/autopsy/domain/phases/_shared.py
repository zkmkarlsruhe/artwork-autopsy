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


#: Sidecar suffixes an HFS extraction writes beside a classic-Mac file whose content lives in the
#: RESOURCE fork. Order matters only for determinism; a member carries at most one of them.
_FORK_SIDECARS = (".rsrc", ".bin", ".as")
#: ...and the AppleDouble form (``._name``) that ``unpack``'s HFS reader / unar / a macOS zip write.
_APPLEDOUBLE_PREFIX = "._"


def deep_read_carrier(abspath: str) -> str:
    """The file that actually CARRIES the content for ``abspath`` — usually itself.

    A classic-Mac program keeps its code in the resource fork, so an HFS extraction writes the data
    fork as a ZERO-byte file with the whole program in a ``.rsrc`` sidecar beside it. The deep-read
    seam resolved the member path literally and handed a decompiler an empty file: every routing
    decision was correct, the content scan found nothing in nothing, and the reader returned an
    empty list. Observed on a 1994 Max installation, where that empty file is the ENTRY POINT
    (``MAXplay 3.0`` = 0 bytes, ``MAXplay 3.0.rsrc`` = 589 KB) — the report named the entry point
    and then deep-read nothing at all, silently, until the coverage guard called it out.

    Only an EMPTY data fork redirects: a file with bytes of its own is read as itself, and the
    sidecar is a member in its own right that the static tools read separately.
    """
    p = Path(abspath)
    try:
        if p.is_file() and p.stat().st_size > 0:
            return abspath
    except OSError:
        return abspath
    candidates = [p.with_name(p.name + s) for s in _FORK_SIDECARS]
    for fork in [*candidates, p.with_name(_APPLEDOUBLE_PREFIX + p.name)]:
        try:
            if fork.is_file() and fork.stat().st_size > 0:
                return str(fork)
        except OSError:
            continue
    return abspath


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
