"""Read-only filesystem access to a job's unpacked members and recovered analysis files."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path


def files(root: Path, pattern: str = "*") -> Iterator[Path]:
    return (path for path in root.rglob(pattern) if path.is_file())


def unpacked_root(workspace: Path) -> Path:
    roots = sorted(p for p in workspace.glob("*.unpacked") if p.is_dir())
    return roots[0] if roots else workspace


def path_exists(path: Path) -> bool:
    return path.exists()


def regular_file(path: Path) -> bool:
    return path.is_file()


def directory(path: Path) -> bool:
    return path.is_dir()


def file_size(path: Path) -> int:
    return path.stat().st_size


def resolved_path(path: Path) -> Path:
    return path.resolve()


def read_prefix(path: str | Path, size: int) -> bytes:
    if size < 0:
        raise ValueError("read size must be non-negative")
    with open(path, "rb") as stream:
        return stream.read(size)


@contextmanager
def read_ranges(path: str | Path) -> Iterator[Callable[[int, int], bytes]]:
    """Keep one file open while a chunk parser reads bounded ranges by offset."""
    with open(path, "rb") as stream:

        def read_at(offset: int, size: int) -> bytes:
            if size < 0:
                raise ValueError("read size must be non-negative")
            stream.seek(offset)
            return stream.read(size)

        yield read_at


def digest_member(path: Path, sidecar: Path | None = None) -> str:
    """sha256 of a member's bytes (streamed, so a large asset never loads whole), or '' on error.

    Content identity: byte-identical copies of a file (the same patch shipped in several folders)
    share a digest, so the report graph can fold them into one node; a same-named file with different
    bytes gets a different digest and stays a distinct node (a different version, not a copy). A
    folded AppleDouble ``sidecar`` (resource fork + Finder info) is part of the file, so it is hashed
    too: two same-named files with one data fork but different resource forks are not copies."""
    h = hashlib.sha256()
    try:
        for part in (path, sidecar):
            if part is None:
                continue
            if part is sidecar:
                h.update(b"\0appledouble\0")
            with part.open("rb") as fh:
                while chunk := fh.read(1 << 20):
                    h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def sha256_file(path: str) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
