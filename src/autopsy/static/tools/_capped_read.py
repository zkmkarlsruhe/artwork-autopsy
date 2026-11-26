"""Bounded whole-file reads — the ONE capped ``read`` the static tools share.

Every static tool is handed an UNTRUSTED bundle member, so no tool may pull a file fully into
memory on the strength of its extension: a hostile (or merely enormous) carrier OOMs the runner,
and the runner container carries no ``mem_limit``, so the kill lands on the host.

Each caller keeps its OWN ceiling — a Director projector is legitimately 128 MiB where a
classic-Mac resource fork is 16 MiB, and a magic-byte probe wants 4 — so this module supplies only
the read that HONOURS a ceiling, never the ceiling itself. It is the copy that used to live twice,
in ``director_cast`` and ``mac_resource``.

Underscore-prefixed so the ``autopsy.static.tools`` auto-import never mistakes it for a tool module
(same convention as ``_sidecar_http``).
"""

from __future__ import annotations

from pathlib import Path


def read_capped(path: Path, cap: int) -> bytes:
    """The first ``cap`` bytes of ``path`` — never more, whatever the file turns out to be.

    Raises ``OSError`` exactly as a plain open/read would; each caller decides whether an
    unreadable target degrades to empty or is fatal.
    """
    with path.open("rb") as fh:
        return fh.read(cap)


__all__ = ["read_capped"]
