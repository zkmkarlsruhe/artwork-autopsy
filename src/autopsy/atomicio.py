"""Atomic file writes: write to a temp file in the SAME directory, fsync, then ``os.replace``.

A crash mid-write can otherwise leave a TRUNCATED ``manifest.json`` / runbook / staged blob. A
rename within a directory is atomic on POSIX, so a reader sees either the old file or the whole new
one — never a half-written one. On an artwork ``DriveStorage`` the ``analysis/`` dir is the artwork's
durable record, so a partial write there is data loss.

``os.replace`` (not ``os.rename``) is used so the swap is atomic AND overwrites an existing target
on every platform.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path


class UploadTooLarge(Exception):
    """A streamed upload exceeded its byte ceiling (the API maps this to HTTP 413)."""

    def __init__(self, limit: int) -> None:
        super().__init__(f"upload exceeds the {limit}-byte ceiling")
        self.limit = limit


async def stream_bytes_atomic(
    path: str | Path, chunks: AsyncIterator[bytes], *, max_bytes: int = 0
) -> int:
    """Stream ``chunks`` to ``path`` atomically, never buffering the whole payload in RAM.

    Writes to a temp file in the same directory (fsync + ``os.replace``, same guarantees as
    :func:`write_bytes_atomic`) and enforces ``max_bytes`` AS IT WRITES — a hostile upload is
    aborted (and its partial temp file unlinked) the moment it crosses the ceiling, so the API
    never reads an unbounded body into memory. ``max_bytes <= 0`` disables the cap. Returns the
    total bytes written.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
    written = 0
    try:
        with os.fdopen(fd, "wb") as fh:
            async for chunk in chunks:
                if not chunk:
                    continue
                written += len(chunk)
                if 0 < max_bytes < written:
                    raise UploadTooLarge(max_bytes)
                fh.write(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(
            tmp, 0o644
        )  # mkstemp forces 0600; match a plain write's 0644 (see write_bytes_atomic)
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return written


def write_bytes_atomic(path: str | Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically (temp file in the same dir + fsync + ``os.replace``)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        # mkstemp forces 0600; restore the normal 0644 a plain write would have produced so a file
        # written by one uid (the autopsy container runs as root) stays readable by the drive's
        # other consumers (host-side rvmc as a different user). No secrets live in these files.
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)  # atomic within the directory; overwrites any existing target
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_text_atomic(path: str | Path, text: str, *, encoding: str = "utf-8") -> None:
    """Write ``text`` to ``path`` atomically (see :func:`write_bytes_atomic`)."""
    write_bytes_atomic(path, text.encode(encoding))


__all__ = ["UploadTooLarge", "stream_bytes_atomic", "write_bytes_atomic", "write_text_atomic"]
