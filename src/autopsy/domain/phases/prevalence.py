"""Cross-corpus member PREVALENCE — the commodity-vs-authored signal by redistribution.

A library's bytes recur across independent works; the artist's own file is unique to its work
(the forensic known-file filter, ``autopsy-commodity-vs-authored``). This phase hashes every
member once, asks the job store's member index in how many OTHER works each digest (or, for a
version-named file, its normalised ``name@version``) occurs, stores the counts on the KB
(``member_prevalence``) and feeds the index with this work's rows. The counts are read by the
commodity classifier (:func:`~autopsy.domain.scoping.anchors.commodity_signal`), the network
classification and the runtime dispatch. No index wired (CLI / tests) = no counts, nothing changes.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from autopsy.domain.model import IntakeReport
from autopsy.domain.phases._shared import _unpacked_members, _unpacked_root
from autopsy.domain.ports import SessionHost
from autopsy.domain.workspace import digest_member, file_size, regular_file

#: A release version in a file name: ``-1.4.2`` / ``_2.0.1`` / ``.13.0.2`` before the extension(s).
#: Three or more parts: a two-part ``app-2.1.js`` is too common a name to identify one library.
_NAME_VERSION = re.compile(r"[-_.]v?(\d+(?:\.\d+){2,})(?=\.[a-z]|$)", re.IGNORECASE)
#: Placeholder versions every unversioned build carries — never a library identity.
_DEFAULT_VERSION = re.compile(r"^[01](?:\.0)*$")
#: Files larger than this are not hashed (a disc image's video is no library; bounded I/O).
# ponytail: fixed cap; make it a Limits knob if a real library ever exceeds it.
_MAX_HASH_BYTES = 512 * 1024 * 1024


def name_key(rel: str) -> str:
    """``jquery.min.js@1.4.2``-style key for a member whose NAME carries a non-default release
    version (``jquery-1.4.2.min.js``), else ``""``. A name alone is never a key: two works'
    ``main.js`` are not one library."""
    name = PurePosixPath(rel).name.lower()
    m = _NAME_VERSION.search(name)
    if m is None or _DEFAULT_VERSION.match(m.group(1)):
        return ""
    return f"{name[: m.start()] + name[m.end() :]}@{m.group(1)}"


def member_digest(path: str | Path, sidecar: Path | None = None) -> str:
    """The member's content digest — the run graph's (:func:`~autopsy.domain.workspace.digest_member`: data fork + a folded
    AppleDouble resource fork, so two files sharing a data fork but not their authored resource
    fork are different files). ``""`` for an empty, unreadable or oversized file (an empty file's
    hash is shared by every work and says nothing)."""
    try:
        p = Path(path)
        size = file_size(p) + (file_size(sidecar) if sidecar is not None else 0)
        if not regular_file(p) or not 0 < size <= _MAX_HASH_BYTES:
            return ""  # (an empty data fork with a resource fork is a classic-Mac program: kept)
    except OSError:
        return ""
    return digest_member(p, sidecar)


def work_key(kb: IntakeReport, job_id: str = "") -> str:
    """The WORK a job analyses, for the index: the submitted archive's sha256 (the top-level
    ``tree`` finding) — the same copy uploaded under another name is ONE work, and a re-run
    replaces its rows. Without it the submitted file name, else the job id."""
    for f in kb.findings:
        d = f.detail if isinstance(f.detail, dict) else {}
        if f.kind == "tree" and d.get("sha256") and str(d.get("dest", "")).count(".unpacked") == 1:
            return f"sha256:{d['sha256']}"
    return (kb.source.filename or job_id or kb.job_id).strip().casefold()


def prevalence_phase(kb: IntakeReport, workspace: Path, host: SessionHost, job_id: str = "") -> int:
    """Hash EVERY unpacked member (opaque bundled subtrees included: they are the commodity the
    index exists for), look them up, store ``kb.member_prevalence``, feed the index. Returns the
    number of members that occur in at least one other work."""
    from autopsy.domain.graph.build import _fold_sidecars

    root = _unpacked_root(workspace)
    members, sidecar_of = _fold_sidecars(_unpacked_members(workspace))
    keys: dict[str, tuple[str, str]] = {}
    for rel in members:
        sc = sidecar_of.get(rel)
        digest = member_digest(root / rel, root / sc if sc else None)
        if digest:
            keys[rel] = (digest, name_key(rel))
    work = work_key(kb, job_id)
    if not keys:
        host.record_members(work, [])  # a re-run that hashes nothing must not keep stale rows
        return 0
    counts = host.member_prevalence(work, {k for pair in keys.values() for k in pair if k})
    kb.member_prevalence = {
        rel: n
        for rel, (digest, nk) in keys.items()
        if (n := max(counts.get(digest, 0), counts.get(nk, 0) if nk else 0))
    }
    host.record_members(work, sorted(set(keys.values())))
    kb.phase_trace.append(
        f"prevalence: {len(keys)} member(s) hashed, {len(kb.member_prevalence)} occur in other "
        f"works of the corpus"
    )
    return len(kb.member_prevalence)
