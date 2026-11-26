"""Storage adapters (charter Storage port): local fs (working), artwork drive.

:func:`build_storage` is the ONE place ``settings.storage.backend`` is consulted —
the CLI, API, web UI and worker all build their adapter here so they can never
disagree about where a job's files live.
"""

from __future__ import annotations

from autopsy.config import Settings
from autopsy.domain.ports import Storage


def build_storage(settings: Settings) -> Storage:
    backend = settings.storage.backend
    if backend == "drive":
        from autopsy.storage.drive import DriveStorage

        return DriveStorage(root=settings.storage.root)
    if backend == "s3":
        # No S3 adapter ships (the pipeline needs a local materialization step before one
        # is usable end-to-end) — refuse loudly rather than run a job that finds no bundle
        # in its scratch workspace.
        raise NotImplementedError("storage backend 's3' is not wired end-to-end yet")
    from autopsy.storage.local import LocalStorage

    return LocalStorage(root=settings.storage.root)
