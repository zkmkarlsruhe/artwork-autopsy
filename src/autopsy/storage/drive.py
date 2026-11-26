"""Artwork-drive ``Storage`` adapter — run a job rooted at a per-artwork drive.

The sibling vmctl platform keeps one directory per artwork (the *drive*). The
layout + manifest schema are OWNED by ``vmctl_core.drive`` (the shared family
contract) — this adapter no longer re-declares them, it uses ``ArtworkDrive``:

    <drives_root>/<artwork_id>/
      drive.yaml   the DriveManifest (identity, stage, AnalysisRef, …)
      artwork/     the ORIGINAL bundle, immutable — this adapter never writes here
      unpacked/    the derived working tree  -> the job's workspace
      analysis/    the deliverables          -> the job's reports dir

The pipeline expects the bundle at ``<workspace>/<filename>`` and the unpack tool
derives a ``<filename>.unpacked/`` sibling next to it, so :meth:`stage_bundle`
hardlinks (falls back to copying) the original out of ``artwork/`` into
``unpacked/`` before the run. The derived tree then lands inside ``unpacked/``
and ``artwork/`` stays pristine — no domain change needed.

When the run finishes, :meth:`finalize_analysis` records the stage-1 result in
``drive.yaml`` as a typed ``AnalysisRef`` (status + base-VM pick) — so the vmctl
workbench reads a schema, not a scraped path. ``job_id == artwork_id`` by
convention: the drive IS the job.

This module is imported ONLY when ``storage.backend == "drive"`` (via the lazy
import in ``storage.build_storage``), so the ``vmctl_core`` dependency never
loads for standalone local/s3 runs — it is the optional ``drive`` extra.
"""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

try:
    from vmctl_core.drive import AnalysisRef, ArtworkDrive
except ModuleNotFoundError as exc:  # pragma: no cover - clear hint over an opaque ImportError
    raise ModuleNotFoundError(
        "the 'drive' storage backend requires vmctl-core (the shared artwork-drive schema). "
        "Install the drive extra: `poetry install --extras drive`, or check out vmctl-core as a "
        "sibling of artwork-autopsy."
    ) from exc

from autopsy.atomicio import write_bytes_atomic
from autopsy.domain.ports import Storage


class DriveStorage(Storage):
    """``Storage`` over ``<drives_root>/<artwork_id>/`` (one artwork per job)."""

    def __init__(self, root: str = "drives") -> None:
        # root == the drives root; each job id names one drive under it.
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    # --- shared key space (bundle uploads land in artwork/) ----------------
    def _resolve(self, key: str) -> Path:
        # is_relative_to (not a string prefix): a string startswith lets a SIBLING drives root
        # bypass the guard (``drives`` vs ``drives-x``) and admits ``../`` traversal — reject both.
        path = (self._root / key).resolve()
        if not path.is_relative_to(self._root.resolve()):
            raise ValueError(f"storage key escapes root: {key!r}")
        return path

    async def put(self, key: str, data: bytes) -> str:
        path = self._resolve(key)
        # Atomic write (temp + os.replace): a crash mid-put can't leave a truncated blob.
        await asyncio.to_thread(write_bytes_atomic, path, data)
        return str(path)

    async def get(self, key: str) -> bytes:
        return await asyncio.to_thread(self._resolve(key).read_bytes)

    async def exists(self, key: str) -> bool:
        return self._resolve(key).exists()

    # --- drive layout (owned by vmctl_core.drive.ArtworkDrive) --------------
    def drive_path(self, job_id: str) -> Path:
        if not job_id or "/" in job_id or job_id in (".", ".."):
            raise ValueError(f"invalid artwork/job id {job_id!r}")
        return self._root / job_id

    def _drive(self, job_id: str) -> ArtworkDrive:
        """The shared drive wrapper for ``job_id`` (validated). A cheap path object —
        nothing touches disk until a property/finalize is used."""
        return ArtworkDrive(self.drive_path(job_id))

    def artwork_path(self, job_id: str) -> Path:
        return self._drive(job_id).artwork_dir

    def workspace_path(self, job_id: str) -> str:
        ws = self._drive(job_id).unpacked_dir
        ws.mkdir(parents=True, exist_ok=True)
        return str(ws)

    def reports_path(self, job_id: str) -> str:
        rp = self._drive(job_id).analysis_dir
        return str(rp)

    # --- typed stage-1 handoff -----------------------------------------------
    def finalize_analysis(self, job_id: str, *, status: str, base_suggestion: str = "") -> str:
        """Record the stage-1 result in ``drive.yaml`` as a typed ``AnalysisRef`` — the
        analysis→workbench handoff the vmctl controller reads (``base_suggestion`` pre-fills
        rvmc's "start VM" with the recommended catalog base). Ensures the drive skeleton +
        manifest exist (idempotent), never touches an already-present ``artwork/`` bundle, and
        advances the ``intake`` marker to ``analysis``. Returns the manifest path.
        """
        self.drive_path(job_id)  # validate the id before create()
        drive = ArtworkDrive.create(self._root, job_id)
        manifest = drive.load()
        manifest.analysis = AnalysisRef(
            job_id=job_id, status=status, base_suggestion=base_suggestion or ""
        )
        if manifest.stage == "intake":
            manifest.stage = "analysis"
        drive.save(manifest)
        return str(drive.manifest_path)

    # --- staging --------------------------------------------------------------
    def resolve_bundle(self, job_id: str, filename: str | None = None) -> str:
        """Validate + name the bundle in ``artwork/`` WITHOUT touching the workspace.

        The API's pre-submit gate (codex CX5 P1): a rejected resubmission must never have staged
        anything into a live workspace, so validation and staging are separate steps. Picks
        ``filename`` (or, unnamed, the largest file — the bundle dwarfs any stray readme).
        """
        adir = self.artwork_path(job_id)
        if filename:
            # A NAME, never a path. `adir / "/etc/passwd"` is "/etc/passwd" in pathlib, so an
            # absolute filename passed is_file() and was returned verbatim — stage_bundle then
            # hardlinked that file into the workspace and the pipeline analysed it as the
            # artwork. Everything downstream treats the return value as "a file inside
            # artwork/", so this is where it has to be true.
            if filename != Path(filename).name or filename in (".", ".."):
                raise ValueError(f"bundle filename must be a bare name, got {filename!r}")
            if not (adir / filename).is_file():
                raise FileNotFoundError(f"{filename!r} not found in {adir}")
            return filename
        candidates = [p for p in adir.iterdir() if p.is_file()] if adir.is_dir() else []
        if not candidates:
            raise FileNotFoundError(f"no artwork bundle in {adir}")
        return max(candidates, key=lambda p: p.stat().st_size).name

    def stage_bundle(self, job_id: str, filename: str | None = None) -> str:
        """Make the original bundle visible in a CLEAN workspace; return its filename.

        Hardlinked when the filesystem allows (zero copy), else copied. Never modifies
        ``artwork/``. Stale ``*.unpacked`` trees from a previous run are removed first — a rerun
        (job_id == artwork_id supersedes) must analyze THIS bundle, not the last run's leftover
        tree (codex CX5 P1; mirrors the CLI's clean-workspace rule). The staged file is replaced
        on every call: a bundle corrected under the same name in ``artwork/`` would otherwise be
        analysed from the stale hardlink's old inode.
        """
        name = self.resolve_bundle(job_id, filename)
        src = self.artwork_path(job_id) / name
        workspace = Path(self.workspace_path(job_id))
        for stale in workspace.glob("*.unpacked"):
            shutil.rmtree(stale, ignore_errors=True)
        dest = workspace / name
        dest.unlink(missing_ok=True)
        try:
            dest.hardlink_to(src)
        except OSError:
            shutil.copy2(src, dest)
        return name
