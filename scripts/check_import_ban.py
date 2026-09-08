#!/usr/bin/env python3
"""Enforce the framework-isolation seams (charter): every swappable concrete dependency may be
imported ONLY inside the one adapter that owns it.

The domain core stays framework-free and each "moving part" hides behind a seam, so a version bump
or a vendor swap is a one-file change instead of a tree-wide edit. This is the belt-and-braces gate
alongside ruff's flake8-tidy-imports banned-api (``[tool.ruff.lint.flake8-tidy-imports.banned-api]``
+ per-file-ignores in ``pyproject.toml``) — but it is PER-LIBRARY precise where ruff's per-file
TID251 ignore is coarse, so THIS is the authoritative check wired into pre-commit + CI
(``make import-ban``).

Greps the source tree and FAILS (exit 1) on any import of a seam-owned library outside its allowed
path(s). Adding a new moving part = one row in ``SEAMS`` below (and the matching ruff ban).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "autopsy"

#: lib (top-level import name) -> the path(s), RELATIVE TO src/autopsy, allowed to import it.
#: A trailing "/" means "this directory and everything under it"; otherwise it is an exact file.
#: Everything NOT listed here is unrestricted (stdlib, pydantic, the domain's own modules, …).
SEAMS: dict[str, tuple[str, ...]] = {
    # the LLM agent loop — the exemplar seam (charter rule #1)
    "pydantic_ai": ("ai/",),
    # the queue engine — the client lib, the redis driver it owns, and the retired engine's guard
    "taskiq": ("queue.py",),
    "taskiq_redis": ("queue.py",),
    "arq": ("queue.py",),  # retired engine — kept as a guard so it can't creep back in
    "redis": ("queue.py",),  # the redis driver belongs to the queue engine, nowhere else
    # the job store — the postgres driver belongs to the jobs adapter, nowhere else
    "psycopg": ("jobs/",),
    "psycopg_pool": ("jobs/",),
    # object storage (local / S3 / drive behind the Storage port)
    "boto3": ("storage/",),
    "botocore": ("storage/",),
    # side-car HTTP: the JHOVE/Tika JSON client, the MCP transport's Host-rewrite client (the
    # DNS-rebinding workaround for a localhost-frozen MCP side-car — see autopsy.mcp.local_host_client),
    # and the deep-read transport client (async, tar-returning — replaces the docker-exec seam)
    "httpx": (
        "static/tools/_sidecar_http.py",
        "mcp/__init__.py",
        "readers/_sidecar_client.py",
    ),
    # the web framework — the REST API + HTMX UI adapters only
    "fastapi": ("api/", "web/"),
    # the Amiga container parser (hunk executables) — the amiga adapter owns it, nothing else
    "amitools": ("static/tools/amiga.py",),
}


def _pattern(lib: str) -> re.Pattern[str]:
    """Match ``import lib`` / ``import lib.x`` / ``from lib(.x) import`` — but never a LONGER name
    (so ``taskiq`` never matches ``taskiq_redis``, and vice-versa)."""
    return re.compile(rf"^\s*(?:from|import)\s+{re.escape(lib)}(?:\.|\s|$)", re.MULTILINE)


def _allowed(rel_posix: str, allows: tuple[str, ...]) -> bool:
    """Whether ``rel_posix`` (a path relative to src/autopsy) is one of the seam's allowed owners."""
    for allow in allows:
        if allow.endswith("/"):
            if rel_posix == allow.rstrip("/") or rel_posix.startswith(allow):
                return True
        elif rel_posix == allow:
            return True
    return False


def main() -> int:
    patterns = {lib: _pattern(lib) for lib in SEAMS}
    violations: list[str] = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        text = path.read_text(encoding="utf-8")
        for lib, pat in patterns.items():
            if pat.search(text) and not _allowed(rel, SEAMS[lib]):
                allowed = ", ".join(SEAMS[lib])
                violations.append(f"{lib}  in  src/autopsy/{rel}  (allowed only in: {allowed})")

    if violations:
        print(
            "IMPORT-BAN VIOLATION (charter framework-isolation): a seam-owned library was imported"
        )
        print(
            "outside the adapter that owns it. Move it behind the seam (or, if this is a deliberate"
        )
        print("new owner, widen SEAMS in scripts/check_import_ban.py + the ruff ban in pyproject):")
        for v in sorted(violations):
            print(f"  - {v}")
        return 1

    print(f"import-ban OK: {len(SEAMS)} seam-owned libs each confined to their adapter.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
