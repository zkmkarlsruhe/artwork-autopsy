"""Local-filesystem ``Storage`` adapter (DESIGN §2.1 default; the degrade-to-disk path).

Implements the ``Storage`` port over ``state/jobs/<id>/`` (configurable root). Inputs, the
unpacked workspace, and artifacts all live here when no S3 is configured.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from autopsy.atomicio import write_bytes_atomic
from autopsy.domain.ports import Storage


class LocalStorage(Storage):
    """Store bytes under a local root; ``workspace_path`` is a real dir tools can shell out into."""

    def __init__(self, root: str = "state") -> None:
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, key: str) -> Path:
        # is_relative_to (not a string prefix): a string startswith lets a SIBLING dir bypass the
        # guard (root ``state`` vs ``state-x``) and admits ``../`` traversal — reject both.
        path = (self._root / key).resolve()
        if not path.is_relative_to(self._root.resolve()):
            raise ValueError(f"storage key escapes root: {key!r}")
        return path

    async def put(self, key: str, data: bytes) -> str:
        path = self._resolve(key)
        # Atomic write (temp + os.replace): a crash mid-put can't leave a truncated input/blob.
        await asyncio.to_thread(write_bytes_atomic, path, data)
        return str(path)

    async def get(self, key: str) -> bytes:
        return await asyncio.to_thread(self._resolve(key).read_bytes)

    async def exists(self, key: str) -> bool:
        return self._resolve(key).exists()

    def workspace_path(self, job_id: str) -> str:
        ws = self._root / "jobs" / job_id
        ws.mkdir(parents=True, exist_ok=True)
        return str(ws)

    def reports_path(self, job_id: str) -> str:
        rp = self._root / "jobs" / job_id / "analysis"
        rp.mkdir(parents=True, exist_ok=True)
        return str(rp)
