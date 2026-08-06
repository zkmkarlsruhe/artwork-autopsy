"""Shared persistence-root mapping for deep-readers (``analysis/<runtime>/<artifact>/``).

Every side-car deep-reader that persists tool output (decompiled source, dumped chunks, reports)
maps its workspace ``target`` to a durable dir under the drive's ``analysis/`` tree — never /tmp —
so the conservation record survives the run. The mapping and the collision-free artifact key are
runtime-agnostic; each reader passes its own ``runtime`` segment (``java``, ``director``, …).
"""

from __future__ import annotations

from hashlib import sha1
from pathlib import Path


def artifact_key(rel: Path) -> str:
    """A stable, filesystem-safe, COLLISION-FREE dir key for a member's persistence root.

    Encodes the full relative path INCLUDING the suffix (``sub/foo.jar`` → ``sub__foo.jar``) so
    same-basename members in different subtrees — and ``foo.jar`` vs ``foo.class`` — never overwrite
    each other. A short hash of the full path is appended so any residual sanitisation collision
    (odd characters mapped to ``_``) still resolves to distinct dirs.
    """
    posix = rel.as_posix()
    safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in posix.replace("/", "__"))
    digest = sha1(posix.encode("utf-8", "replace")).hexdigest()[:8]
    return f"{safe or 'artifact'}-{digest}"


def analysis_root(target: str, runtime: str) -> Path:
    """Map a workspace ``target`` → the drive's ``analysis/<runtime>/<artifact>/`` persistence dir.

    Drive layout (``storage/drive.py``): ``<drive>/{artwork,unpacked,analysis}``. The artifact
    lives under ``unpacked/``; its tool output belongs under ``analysis/<runtime>/<key>/``. A local
    job workspace unpacks to ``<archive>.unpacked/`` instead — that component counts too, so the
    output lands BESIDE the artwork tree (never inside it: the unpacked tree is the artwork copy,
    and injected output would surface as members on a later static round). Falls back to a sibling
    ``analysis/`` next to the file when the path carries no unpacked component (standalone/tests).
    """
    p = Path(target).resolve()
    parts = p.parts
    unpacked = [
        i for i, part in enumerate(parts) if part == "unpacked" or part.endswith(".unpacked")
    ]
    if unpacked:
        i = unpacked[-1]  # the LAST unpacked component
        drive = Path(*parts[:i])
        # Key on the FULL unpacked-relative path (not just p.stem): same-basename members in
        # different subtrees must NOT overwrite each other's output trees.
        rel = Path(*parts[i + 1 :])
        return drive / "analysis" / runtime / artifact_key(rel)
    # Standalone/test runs (no 'unpacked' component): keep the FULL name (incl. suffix) so
    # same-stem members with different suffixes in the same dir don't collide.
    return p.parent / "analysis" / runtime / artifact_key(Path(p.name))


def read_tree_text(root: Path, patterns: tuple[str, ...], cap: int) -> tuple[str, int]:
    """Concatenate the text of files under ``root`` matching ``patterns`` → ``(text, file_count)``.

    The host-side harvest of a side-car's persisted output tree (decompiled ``.cs``/``.as``/
    exported scenes) over the shared mount — bounded to ``cap`` characters total so a huge export
    never OOMs the scan; ``file_count`` counts ALL matches (even past the cap) so the produced-tree
    accounting stays honest. Deterministic order (sorted), never raises (unreadable files skipped).
    """
    files: set[Path] = set()
    for pat in patterns:
        try:
            files.update(p for p in root.rglob(pat) if p.is_file())
        except OSError:
            continue
    parts: list[str] = []
    total = 0
    for p in sorted(files):
        if total >= cap:
            break
        try:
            text = p.read_text(errors="replace")[: cap - total]
        except OSError:
            continue
        parts.append(text)
        total += len(text)
    return "\n".join(parts), len(files)


__all__ = ["analysis_root", "artifact_key", "read_tree_text"]
