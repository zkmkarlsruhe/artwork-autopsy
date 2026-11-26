"""Autopsy's OWN record — the files the job writes into its ``analysis/`` dir — is never evidence.

``analysis/`` holds two different things side by side: the deep readers' decompiled output
(``analysis/<runtime>/<key>/`` — derived FROM the work, real evidence) and the record autopsy writes
ABOUT the work (manifest, behaviour map, KB docs, report, runbook…). Reading the second back as
evidence feeds the job its own conclusions: the catalog's tool suggestions (a decompiler's project
URL) inside ``manifest.checkpoint.json`` came back as "observed" artwork endpoints. Every reader of
``analysis/`` filters through :func:`is_own_record`; ``tests/test_own_records.py`` pins that every
file the writers produce (``report/artifacts.py``, ``report/pdf.py``, ``jobs/execute.py``) is in
:data:`OWN_RECORDS`.
"""

from __future__ import annotations

import re
from itertools import pairwise
from pathlib import PurePath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from autopsy.domain.model import Finding

#: Every top-level name the record writers create under ``analysis/`` (files and dirs).
OWN_RECORDS = frozenset(
    {
        "manifest.json",
        "manifest.checkpoint.json",
        "behavior-map.json",
        "behavior-map.checkpoint.json",
        "understand.md",
        "runbook.json",
        "runbook.md",
        "suggestions.json",
        "network-config.json",
        "kb",
        "finder-layout",
        "report.html",
        "report.pdf",
        "researcher-report.html",
        "researcher-report.pdf",
        "preflight.json",
        "preflight.confirmed",
    }
)

_SPLIT = re.compile(r"[/\\:]")


def _own_name(name: str) -> bool:
    # ``.<name>.<rand>.tmp`` — an atomic write of a record still in flight (atomicio / pdf export)
    return name in OWN_RECORDS or (
        name.startswith(".")
        and name.endswith(".tmp")
        and any(name[1:].startswith(f"{n}.") for n in OWN_RECORDS)
    )


def is_own_record(path: str | PurePath) -> bool:
    """True if ``path`` (absolute, workspace-relative, or a ``analysis:rel`` citation label) names
    one of autopsy's own record files under an ``analysis`` dir. Decompiled trees
    (``analysis/<runtime>/…``) are NOT own records and stay visible.

    ponytail: keyed on the ``analysis`` dir name every storage backend uses (local/s3/drive and the
    standalone readers); a work's own folder named ``analysis`` holding e.g. ``manifest.json`` is
    hidden too — pass the reports dir explicitly if that ever matters."""
    parts = _SPLIT.split(str(path))
    return any(a == "analysis" and _own_name(b) for a, b in pairwise(parts))


def from_own_record(finding: Finding) -> bool:
    """A finding whose provenance (``target_path``) is one of autopsy's own records — never a fact
    about the work. The finding folds drop these (defence in depth behind the readers' filters)."""
    return bool(finding.target_path) and is_own_record(str(finding.target_path))
