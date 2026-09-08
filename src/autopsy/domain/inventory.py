"""Researcher-facing SYNTHESIS views over the accumulated findings — NO new extraction (charter):

  * DEPENDENCY MANIFEST — what the artwork BRINGS WITH IT: the bundled runtimes / installers /
    vendored subtrees it ships (``kb.opaque_subtrees``), the runtimes it REQUIRES (runtime findings
    from the catalog), and the dead servers it phones home to (dead-link findings). A conservator's
    provisioning + replacement list — an SBOM in spirit (purl added once hashlookup identifies a
    component).
  * ASSET CATALOGUE — the work's OWN media/data, grouped by kind (casts/movies/images/audio/fonts/
    data/code/docs), EXCLUDING the bundled-dependency subtrees + machine-generated files. "What is
    actually in the piece."

Both are pure functions of the ``IntakeReport``; ``domain.kb`` renders them as KB docs. Reuses the
scoping opaque set + the format-ID / runtime / network findings already in the KB.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any

from autopsy.domain.model import IntakeReport
from autopsy.domain.scoping import is_generated_file


def _conf(value: Any) -> str:
    return getattr(value, "value", None) or str(value)


def _opaque_roots(kb: IntakeReport) -> list[str]:
    return [r.root for r in kb.opaque_subtrees if r.opaque]


def _under_any(path: str, roots: list[str]) -> bool:
    return any(path == r or path.startswith(r + "/") for r in roots)


# ── dependency manifest ──────────────────────────────────────────────────────────────────────


def dependency_manifest(kb: IntakeReport) -> list[dict[str, Any]]:
    """The dependencies the artwork carries — bundled (opaque subtrees), required (runtime findings),
    and network (dead servers). Deduped; ordered bundled → required → network."""
    deps: list[dict[str, Any]] = []
    for r in kb.opaque_subtrees:
        if not r.opaque:
            continue
        deps.append(
            {
                "class": "bundled",
                "kind": r.kind,
                "name": r.label,
                "root": r.root,
                "members": r.member_count,
                "confidence": _conf(r.confidence),
                "judged_by": r.judged_by,
                "note": r.reason,
            }
        )
    seen_rt: set[str] = set()
    for f in kb.findings:
        if f.kind != "runtime" or "opaque_subtree" in f.detail:  # bundled ones already listed above
            continue
        name = str(f.detail.get("runtime") or f.summary)
        key = name.lower()
        if key in seen_rt:
            continue
        seen_rt.add(key)
        deps.append(
            {
                "class": "required",
                "kind": "runtime",
                "name": name,
                "base_vm": str(f.detail.get("base_vm", "")),
                "note": f.evidence,
            }
        )
    for ep in kb.layers.network.endpoints:
        deps.append(
            {
                "class": "network",
                "kind": "endpoint",
                "name": ep.url,
                "status": ep.status,
                "handling": ep.handling,
            }
        )
    return deps


# ── asset catalogue ──────────────────────────────────────────────────────────────────────────

#: format/content-type "group" (or a coarse mime prefix) → a researcher-facing asset category.
_ASSET_KIND: dict[str, str] = {
    "image": "images",
    "audio": "audio",
    "video": "video",
    "font": "fonts",
    "text": "text/data",
    "application": "data",
    "archive": "archives",
}
#: finding kinds that describe a concrete member (what we catalogue).
_CATALOGUE_KINDS = frozenset({"format", "content-type", "media", "director-cast"})


def _asset_group(detail: dict[str, Any]) -> str:
    """Coarse researcher category from a format/content-type finding's group + mime."""
    group = str(detail.get("group") or "").lower()
    if group in _ASSET_KIND:
        return _ASSET_KIND[group]
    mime = str(detail.get("mime_type") or detail.get("mime") or "").lower()
    prefix = mime.split("/", 1)[0]
    return _ASSET_KIND.get(prefix, "other")


def asset_catalogue(kb: IntakeReport) -> dict[str, list[dict[str, str]]]:
    """The work's OWN assets grouped by kind, EXCLUDING bundled-dependency subtrees + generated files.
    One entry per member (deduped by path), from the deterministic format-ID / media findings."""
    opaque = _opaque_roots(kb)
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen: set[str] = set()
    for f in kb.findings:
        if f.kind not in _CATALOGUE_KINDS or not f.target_path:
            continue
        rel = PurePosixPath(f.target_path).as_posix()
        # normalise to the member-relative tail (target_path is often absolute)
        tail = rel.split(".unpacked/", 1)[-1] if ".unpacked/" in rel else PurePosixPath(rel).name
        if tail in seen or _under_any(tail, opaque) or is_generated_file(tail):
            continue
        seen.add(tail)
        fmt = str(
            f.detail.get("format") or f.detail.get("label") or f.detail.get("mime_type") or f.kind
        )
        kind = "casts/movies" if f.kind == "director-cast" else _asset_group(f.detail)
        groups[kind].append({"path": tail, "format": fmt})
    return {k: sorted(v, key=lambda e: e["path"]) for k, v in sorted(groups.items())}
