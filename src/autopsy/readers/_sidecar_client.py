"""HTTP transport to the OpenAPI deep-read side-cars — replaces the ``docker exec`` seam.

Every deep-reader used to shell into its side-car with ``docker exec`` over a shared ``/state``
mount (``_sidecar_exec.container_exec``). That coupling silently failed whenever the job workspace
wasn't literally at the container's mount point (a bare CLI run) — the decompiler wrote its output
where the host-side harvest couldn't see it, yielding an empty tree and no error. This module is the
replacement: POST the artifact BYTES to a stateless HTTP side-car, get its output tree back as a
tar, and extract it into the SAME ``analysis_root`` path the harvest already reads — so the harvest
functions are unchanged and the fleet-vs-CLI parity bug is gone.

Inline transport only (bytes in the request body, tar in the response). An S3 transport (POST an
``s3_key`` the side-car pulls, for large artifacts) needs the S3 storage backend, which is not
implemented yet.

Imports NO ``pydantic_ai`` (charter rule #1); lives in ``reason/`` (the RE layer).
"""

from __future__ import annotations

import io
import json
import logging
import os
import shutil
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

# This module is the deep-read transport SEAM (async, tar-returning) — the sibling of
# static.tools._sidecar_http (sync, JSON). It is a sanctioned httpx owner (SEAMS + the ruff ban).
import httpx  # noqa: TID251
from pydantic import BaseModel, ConfigDict, ValidationError

_log = logging.getLogger(__name__)

# Ceiling for one transfer in EITHER direction (upload artifact / returned tar). The seam
# buffers whole bodies in RAM (inline transport by design — see module docstring), so without
# a ceiling a huge artifact or a runaway side-car response OOMs the worker. Oversize raises
# ValueError, which every reader's existing degrade-to-flagged-note guard absorbs. Generous:
# real decompile targets are tens of MB; anything bigger needs a higher AUTOPSY_SIDECAR_MAX_BYTES.
_MAX_XFER_BYTES = int(os.environ.get("AUTOPSY_SIDECAR_MAX_BYTES", str(512 * 1024 * 1024)))


class _SidecarMeta(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    version: str = ""
    log: str = ""
    status: str = ""
    jdeps: str = ""
    authored: list[dict[str, str]] = []


@dataclass(frozen=True)
class SidecarResult:
    """What a side-car returned: the on-disk output tree + the tool's version/log/status.

    ``meta`` is the full ``_meta.json`` the server folded into the tar — version/log/status plus any
    runtime-specific extras (e.g. java's parsed ``jdeps`` stdout) the client harvest reads directly.
    """

    outdir: Path
    version: str = ""
    log: str = ""
    status: str = ""  # "ok" | "empty" | "unsupported"
    meta: dict = field(default_factory=dict)


def sidecar_availability(url: str | None) -> tuple[bool, str]:
    """``(available?, reason)`` for an HTTP side-car — mirrors the old docker-exec availability
    contract so ``routing.availability`` + the analyst's ``deep_read`` tool surface are unchanged.
    ``available`` is url-set (a lazy call-time reachability check degrades to a flagged note, exactly
    like an absent container did) — no eager health probe, matching the ghidra/MCP HTTP readers."""
    if not url:
        return False, "url not configured"
    return True, f"side-car {url}"


def _safe_extract(tar: tarfile.TarFile, member: tarfile.TarInfo, outdir: Path) -> None:
    """Write one tar member under ``outdir``, refusing any path that escapes it (cast names come from
    the artwork and are untrusted). Skips non-files."""
    if not member.isfile():
        return
    dest = (outdir / member.name).resolve()
    if os.path.commonpath([str(dest), str(outdir.resolve())]) != str(outdir.resolve()):
        _log.warning("side-car tar member escapes outdir, skipped: %s", member.name)
        return
    src = tar.extractfile(member)
    if src is None:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    with src, dest.open("wb") as output:
        shutil.copyfileobj(src, output)


def _check_response_tar(tar: tarfile.TarFile) -> dict:
    from autopsy.static.tools.unpack import _caps

    unpack_bytes, max_entries = _caps(None)
    max_bytes = min(unpack_bytes, _MAX_XFER_BYTES)
    total = 0
    meta: dict = {}
    # Iterate headers directly: getmembers() buffers every header before checking the count.
    for count, member in enumerate(tar, start=1):
        if count > max_entries:
            raise ValueError(f"side-car tar entry count exceeds {max_entries}")
        if member.size < 0:
            raise ValueError("side-car tar contains a negative member size")
        if member.isfile():
            total += member.size
            if total > max_bytes:
                raise ValueError(f"side-car tar uncompressed size exceeds {max_bytes} bytes")
        if member.name == "_meta.json":
            if not member.isfile() or (src := tar.extractfile(member)) is None:
                raise ValueError("side-car _meta.json must be a regular file")
            with src:
                try:
                    parsed = _SidecarMeta.model_validate_json(src.read())
                except ValidationError as exc:
                    raise ValueError("invalid side-car _meta.json") from exc
            meta = parsed.model_dump(exclude_unset=True)
    return meta


async def decompile(
    url: str,
    target: str,
    runtime: str,
    *,
    outdir: Path,
    timeout: float,
    options: dict | None = None,
) -> SidecarResult:
    """POST ``target``'s bytes to the ``runtime`` side-car at ``url``; extract the returned tar tree
    into ``outdir`` (cleared first, as the docker-exec path did). Returns the version/log/status the
    server folded into the tar's ``_meta.json``. Raises ``httpx.HTTPError`` on transport failure — the
    reader's existing degrade-to-flagged-note guard turns that into a note, never a crash."""
    outdir = Path(outdir)
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    tp = Path(target)
    # A DIRECTORY target (unity's bundle root) is uploaded as a tar the server expands; a single file
    # is uploaded as-is. Same endpoint — the server knows which runtimes take a directory input.
    if tp.is_dir():
        tree_bytes = sum(f.stat().st_size for f in tp.rglob("*") if f.is_file())
        if tree_bytes > _MAX_XFER_BYTES:
            raise ValueError(
                f"side-car upload of {tp.name} refused: directory tree is {tree_bytes} bytes "
                f"(cap {_MAX_XFER_BYTES}; raise AUTOPSY_SIDECAR_MAX_BYTES)"
            )
        body = io.BytesIO()
        with tarfile.open(fileobj=body, mode="w") as tar:
            tar.add(str(tp), arcname=".")
        upload = body.getvalue()
        # The pre-check counts file DATA only; tar adds ~512B header+padding per member, so a
        # tree of very many tiny/empty files can pass the pre-check yet serialize far past the
        # ceiling. Check what was actually built.
        if len(upload) > _MAX_XFER_BYTES:
            raise ValueError(
                f"side-car upload of {tp.name} refused: serialized tar is {len(upload)} bytes "
                f"(cap {_MAX_XFER_BYTES}; raise AUTOPSY_SIDECAR_MAX_BYTES)"
            )
    else:
        file_bytes = tp.stat().st_size
        if file_bytes > _MAX_XFER_BYTES:
            raise ValueError(
                f"side-car upload of {tp.name} refused: artifact is {file_bytes} bytes "
                f"(cap {_MAX_XFER_BYTES}; raise AUTOPSY_SIDECAR_MAX_BYTES)"
            )
        upload = tp.read_bytes()
    async with (
        httpx.AsyncClient(timeout=timeout) as client,
        client.stream(
            "POST",
            url.rstrip("/") + "/decompile",
            files={"file": (tp.name, upload, "application/octet-stream")},
            data={"filename": tp.name, "options": json.dumps(options or {})},
        ) as resp,
    ):
        if resp.status_code == 422:  # not this side-car's format — not an error
            return SidecarResult(outdir, status="unsupported")
        resp.raise_for_status()
        resp_headers = resp.headers
        buf = bytearray()
        async for chunk in resp.aiter_bytes():
            buf += chunk
            if len(buf) > _MAX_XFER_BYTES:
                raise ValueError(
                    f"side-car response for {tp.name} exceeds the {_MAX_XFER_BYTES}-byte cap"
                )
    with tarfile.open(fileobj=io.BytesIO(buf), mode="r") as tar:
        meta = _check_response_tar(tar)
        for member in tar:
            if member.name != "_meta.json":
                _safe_extract(tar, member, outdir)
    version = meta.get("version", resp_headers.get("X-Sidecar-Version", ""))
    status = meta.get("status", resp_headers.get("X-Sidecar-Status", ""))
    log = meta.get("log", "")
    _log.info("side-car %s decompiled %s -> %s (%s)", runtime, tp.name, outdir, status)
    return SidecarResult(outdir, version=version, log=log, status=status, meta=meta)


__all__ = ["SidecarResult", "decompile", "sidecar_availability"]
