"""The ONE place the deep-read side-car container transport lives (charter: side-car transport seam).

Every deep-reader (:class:`~autopsy.reason.java.JavaDeepReader`,
:class:`~autopsy.reason.director.DirectorDeepReader`, …) shells into its JVM/C++ side-car the same
way: ``docker exec <container> <argv>`` over the shared workspace, bounded by a timeout, capturing
stdout as ``utf-8``/``replace`` text. That transport is a SEAM, not a per-reader detail — so it is
factored out here and the ``"docker", "exec"`` literal is kept ONLY in this module. Swapping the
container runtime (podman / kubectl exec / the docker HTTP API) is therefore a one-file change; no
reader needs to know how the command reaches the side-car.

Imports NO ``pydantic_ai`` (charter rule #1); lives in ``reason/`` (the RE layer).
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from collections.abc import Sequence

_log = logging.getLogger(__name__)


def _argv_summary(argv: Sequence[str], *, cap: int = 200) -> str:
    """A single-line, truncated rendering of ``argv`` for a log line (never a secret carrier)."""
    joined = " ".join(str(a) for a in argv)
    return joined if len(joined) <= cap else joined[:cap] + "…"


def worker_user() -> str | None:
    """The worker's ``uid:gid`` for a side-car exec (``None`` on platforms without ``getuid``).

    EVERY side-car whose tool WRITES onto the shared workspace mount must pass this as
    ``container_exec(..., user=worker_user())`` — otherwise the output tree is owned by the
    image's default user (usually root), survives the worker's stale-clear + cleanup sweeps,
    and EACCESes agent-driven re-runs.
    """
    if hasattr(os, "getuid"):
        return f"{os.getuid()}:{os.getgid()}"
    return None


def sidecar_availability(container: str | None) -> tuple[bool, str]:
    """``(available?, reason)`` for a docker side-car reader — the per-runtime availability contract.

    The reason string is the actionable diagnosis the analyst's ``deep_read`` tool surfaces
    (``"container not configured"`` / ``"docker missing"``), mirroring each reader's boolean
    ``available`` property exactly.
    """
    if not container:
        return False, "container not configured"
    if shutil.which("docker") is None:
        return False, "docker missing"
    return True, f"side-car container '{container}'"


async def container_exec(
    container: str,
    argv: Sequence[str],
    *,
    timeout: float,
    check: bool = True,
    user: str | None = None,
) -> str:
    """``docker exec <container> <argv>`` → stdout text (bounded, timeout-guarded).

    Runs ``argv`` inside ``container`` and returns its stdout decoded as ``utf-8``/``replace``.
    ``TimeoutError`` (after ``timeout`` seconds) kills the process and propagates — the caller's
    degrade-to-flagged-note guard turns that into a note, never a crash. Tools like ``jdeps`` exit
    non-zero on missing deps but still print useful output, so ``check`` only raises when the tool
    failed AND produced nothing to parse.

    ``user`` (``uid:gid``) runs the command as that user instead of the image default — a reader
    whose tool WRITES onto the shared workspace passes the worker's own uid so the output stays
    worker-owned (root-owned side-car output survives the worker's cleanup sweeps and pollutes
    re-runs).
    """
    user_args = ("-u", user) if user else ()
    _log.info("side-car exec in %s: %s", container, _argv_summary(argv))
    proc = await asyncio.create_subprocess_exec(
        "docker",
        "exec",
        *user_args,
        container,
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        _log.warning(
            "side-car exec TIMEOUT after %.0fs in %s: %s",
            timeout,
            container,
            _argv_summary(argv),
        )
        raise
    text = stdout.decode("utf-8", "replace")
    if check and proc.returncode not in (0, None) and not text.strip():
        stderr_text = stderr.decode("utf-8", "replace")
        _log.warning(
            "side-car exec FAILED in %s: %s exited %s — stderr: %s",
            container,
            argv[0],
            proc.returncode,
            stderr_text[:200],
        )
        raise RuntimeError(f"{argv[0]} exited {proc.returncode}: {stderr_text[:200]}")
    return text


__all__ = ["container_exec"]
