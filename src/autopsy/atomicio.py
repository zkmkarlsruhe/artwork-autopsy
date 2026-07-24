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
from pathlib import Path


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
        os.replace(tmp, p)  # atomic within the directory; overwrites any existing target
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_text_atomic(path: str | Path, text: str, *, encoding: str = "utf-8") -> None:
    """Write ``text`` to ``path`` atomically (see :func:`write_bytes_atomic`)."""
    write_bytes_atomic(path, text.encode(encoding))


__all__ = ["write_bytes_atomic", "write_text_atomic"]
