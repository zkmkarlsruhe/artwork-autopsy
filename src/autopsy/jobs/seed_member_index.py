"""Seed the cross-corpus member index from a directory of work archives, without running jobs.

    python -m autopsy.jobs.seed_member_index ~/artwork-corpus/

One work per ``*.zip``, keyed like a job keys it (``sha256:<archive sha256>``, so a renamed copy is
the same work and a later job run replaces the seed rows): every entry is hashed with the same rules
as the prevalence phase (empty / oversized entries skipped) and recorded with its ``name@version``
key; an AppleDouble ``._name`` (also under ``__MACOSX/``) is folded into its data fork exactly as
the run graph folds it. Entries inside NESTED archives (an ISO inside the zip) are not opened — a
job run on that work records them. The database is ``AUTOPSY_JOBSTORE__DATABASE_URL`` (config).
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

from autopsy.domain.phases.prevalence import _MAX_HASH_BYTES, name_key
from autopsy.jobs.store import JobStore


def zip_rows(path: Path) -> list[tuple[str, str]]:
    """``(digest, name_key)`` per non-empty file entry of one work archive."""
    rows: set[tuple[str, str]] = set()
    with zipfile.ZipFile(path) as zf:
        files = {i.filename: i for i in zf.infolist() if not i.is_dir()}
        sidecar_of: dict[str, zipfile.ZipInfo] = {}
        for name, info in files.items():
            head, _, base = name.removeprefix("__MACOSX/").rpartition("/")
            fork = f"{head}/{base[2:]}" if head else base[2:]
            if base.startswith("._") and len(base) > 2 and fork in files:
                sidecar_of[fork] = info
        folded = {i.filename for i in sidecar_of.values()}
        for name, info in files.items():
            sc = sidecar_of.get(name)
            if (
                name in folded
                or not 0 < info.file_size + (sc.file_size if sc else 0) <= _MAX_HASH_BYTES
            ):
                continue
            h = hashlib.sha256()  # the run graph's digest: data fork, marker, AppleDouble fork
            for part in (info, sc):
                if part is None:
                    continue
                if part is sc:
                    h.update(b"\0appledouble\0")
                with zf.open(part) as fh:
                    for chunk in iter(lambda fh=fh: fh.read(1 << 20), b""):
                        h.update(chunk)
            rows.add((h.hexdigest(), name_key(name)))
    return sorted(rows)


def main(argv: list[str] | None = None) -> int:
    from autopsy.config import get_settings

    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print(__doc__)
        return 2
    store = JobStore(get_settings().jobstore.database_url)
    store.ensure_schema()
    try:
        for z in sorted(Path(args[0]).expanduser().glob("*.zip")):
            try:
                rows = zip_rows(z)
            except (zipfile.BadZipFile, OSError) as exc:
                print(f"skip {z.name}: {exc}")
                continue
            with z.open("rb") as fh:
                work = "sha256:" + hashlib.file_digest(fh, "sha256").hexdigest()
            store.record_members(work, rows)
            print(f"{z.name}: {len(rows)} member(s)")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
