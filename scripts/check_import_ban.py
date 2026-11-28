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
path(s). Domain imports of adapters are checked with the AST, including local and relative imports.
Adding a new moving part = one row in ``SEAMS`` below (and the matching ruff ban).
"""

from __future__ import annotations

import ast
import re
import sys
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "autopsy"

#: lib (top-level import name) -> the path(s), RELATIVE TO src/autopsy, allowed to import it.
#: A trailing "/" means "this directory and everything under it"; otherwise it is an exact file.
#: Everything NOT listed here is unrestricted (stdlib, pydantic, the domain's own modules, …).
SEAMS: dict[str, tuple[str, ...]] = {
    # the LLM agent loop — the exemplar seam (charter rule #1)
    "pydantic_ai": ("ai/",),
    # the job store — the postgres driver belongs to the jobs adapter, nowhere else
    "psycopg": ("jobs/",),
    "psycopg_pool": ("jobs/",),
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
    # the PDF layout engine (report.pdf) — the PDF adapter owns it, nothing else
    "weasyprint": ("report/pdf.py",),
    # the 68k disassembler (classic-Mac code resources) — the mac_code tool owns it, nothing else
    "capstone": ("static/tools/mac_code.py",),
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


DOMAIN_ADAPTERS = {"static", "readers", "storage", "ai", "jobs", "api", "web"}


def domain_adapter_imports(source: str, relative: Path) -> list[str]:
    package = ".".join(("autopsy", *relative.parent.parts))
    violations = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), package)
            names = [f"{module}.{alias.name}" for alias in node.names]
        else:
            continue
        for name in names:
            parts = name.split(".")
            if parts[0] == "autopsy" and len(parts) > 1 and parts[1] in DOMAIN_ADAPTERS:
                violations.append(f"{name} in src/autopsy/{relative}:{node.lineno}")
    return violations


def main() -> int:
    patterns = {lib: _pattern(lib) for lib in SEAMS}
    violations: list[str] = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        text = path.read_text(encoding="utf-8")
        if rel.startswith("domain/"):
            violations.extend(domain_adapter_imports(text, path.relative_to(SRC)))
        for lib, pat in patterns.items():
            if pat.search(text) and not _allowed(rel, SEAMS[lib]):
                allowed = ", ".join(SEAMS[lib])
                violations.append(f"{lib}  in  src/autopsy/{rel}  (allowed only in: {allowed})")

    if violations:
        print("IMPORT-BAN VIOLATION: dependency outside its allowed boundary")
        for v in sorted(violations):
            print(f"  - {v}")
        return 1

    print(
        f"import-ban OK: {len(SEAMS)} seam-owned libs each confined to their adapter; domain imports no adapters."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
