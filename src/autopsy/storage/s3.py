"""S3 / MinIO ``Storage`` adapter (charter / DESIGN §2.1 object-storage seam).

Implements the ``Storage`` port against any S3-compatible object store (AWS S3, MinIO, …) using
``boto3`` — the locked S3 client in this project's dependency tree. Endpoint, bucket, and
credentials are read from the injected ``StorageSettings`` (never read ad-hoc; charter "Config").

Blocking boto3 calls are pushed onto a worker thread via ``asyncio.to_thread`` so the async port
methods stay non-blocking — same shape as ``LocalStorage``. ``workspace_path`` materializes a
local scratch dir (under ``settings.root``) so the deterministic ``static`` tools can still shell
out to characterization binaries against real files (DESIGN §4); objects are streamed down into
that dir on demand.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING, Any

import boto3
from botocore.exceptions import ClientError

from autopsy.config import StorageSettings
from autopsy.domain.ports import Storage

if TYPE_CHECKING:
    from collections.abc import Callable


class S3Storage(Storage):
    """Store bytes in an S3/MinIO bucket; ``workspace_path`` is a real local scratch dir.

    Drop-in for ``LocalStorage`` (selected by ``StorageSettings.backend == 's3'``): identical
    method signatures and semantics. ``put`` returns the canonical ``s3://bucket/key`` URI;
    ``get``/``exists`` address objects by their key.
    """

    def __init__(self, settings: StorageSettings) -> None:
        if not settings.bucket:
            raise ValueError("S3Storage requires storage.bucket to be set")
        self._settings = settings
        self._bucket = settings.bucket
        # Local scratch root where the workspace is materialized for shell-out tools.
        self._root = Path(settings.root)
        self._root.mkdir(parents=True, exist_ok=True)
        self._client = boto3.client(
            "s3",
            endpoint_url=settings.endpoint,
            aws_access_key_id=settings.access_key,
            aws_secret_access_key=settings.secret_key,
            region_name=settings.region,
        )

    async def _run(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run a blocking boto3 call off the event loop."""
        return await asyncio.to_thread(fn, *args, **kwargs)

    async def put(self, key: str, data: bytes) -> str:
        await self._run(self._client.put_object, Bucket=self._bucket, Key=key, Body=data)
        return f"s3://{self._bucket}/{key}"

    async def get(self, key: str) -> bytes:
        resp = await self._run(self._client.get_object, Bucket=self._bucket, Key=key)
        body = resp["Body"]
        try:
            return await self._run(body.read)
        finally:
            body.close()

    async def exists(self, key: str) -> bool:
        try:
            await self._run(self._client.head_object, Bucket=self._bucket, Key=key)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"404", "NoSuchKey", "NotFound"}:
                return False
            raise
        return True

    def workspace_path(self, job_id: str) -> str:
        ws = self._root / "jobs" / job_id
        ws.mkdir(parents=True, exist_ok=True)
        return str(ws)

    def reports_path(self, job_id: str) -> str:
        rp = self._root / "jobs" / job_id / "analysis"
        rp.mkdir(parents=True, exist_ok=True)
        return str(rp)
