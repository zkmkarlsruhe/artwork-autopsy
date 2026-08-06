"""Shared low-level helpers for the ``domain.graph`` package (framework-free).

Holds the small pieces used by more than one of ``build`` / ``edges`` / ``metrics`` /
``projection`` so those clusters do not have to import each other for a one-liner.
"""

from __future__ import annotations

import logging

#: Keep the original single-file logger channel name so log output is unchanged by the split.
_log = logging.getLogger("autopsy.domain.graph")

#: Cap bytes read/decoded per member when scanning for cross-references (recon, not exhaustive).
_XREF_MAX_BYTES = 4 * 1024 * 1024


def _under_any(member: str, roots: list[str]) -> bool:
    """Whether ``member`` sits at or under any of ``roots`` (POSIX prefix)."""
    return any(member == r or member.startswith(r + "/") for r in roots)
