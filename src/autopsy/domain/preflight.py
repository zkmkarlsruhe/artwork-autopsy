"""Preflight — STEP 1.5: a human-in-the-loop checkpoint BEFORE the expensive autopsy.

The flow (marc, 2026-07-19): step 1 = upload the files + metadata; **step 1.5 = this preflight
unpacks and reports back** ("we found what looks like a runtime installer — are you sure the upload
is only the artwork and not its runtime files?"); the researcher confirms; step 2 = run the autopsy.

WHY this exists (a bundled Director projector work, live): a 140MB upload that shipped a full ``Shockwave_Installer_Full.exe``
+ a ``Director MX 2004`` install tree + ``javascript15.zip`` (704 members) drowned the analysis —
the entry resolved to the *installer*, net_probe dumped 200+ vendor-boilerplate URLs, 0 real
components. The artwork's OWN files (its Director cast + projector ``.exe``) were a
minority. A born-digital projector EMBEDS its runtime; shipping the runtime's installer/install tree
ALONGSIDE it is redundant, and it makes the autopsy analyse the runtime instead of the art.

DOCTRINE (charter): preflight does NOT decide and does NOT reject — an installer CAN be the artwork
(a self-installing / Python-packed work is legitimate). It only DETECTS generic structural signals
(magic-gated installer containers, a runtime-install subtree dominating the member count) and hands
the researcher a plain-language report to confirm. The human — who knows whether it's a self-
installing artwork or bundled runtime — makes the call. Pure, deterministic, framework-free.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from autopsy.domain.model import IntakeReport
from autopsy.domain.scoping import shared_programs


@dataclass
class PreflightReport:
    """What preflight found + the question to put to the researcher (never a verdict)."""

    #: Installer-packaged members found (dest → installer kind, e.g. "installer:nsis"). Reused from
    #: the deterministic unpack ``tree`` findings — magic-gated, generic, no filenames/vendors.
    installers: dict[str, str] = field(default_factory=dict)
    #: Total unpacked members vs members living under an installer/runtime subtree.
    total_members: int = 0
    installer_members: int = 0
    #: True when the signals warrant putting the question to the researcher (not an abort).
    needs_confirmation: bool = False
    #: The plain-language message shown to the researcher at step 1.5.
    message: str = ""
    #: Installers of the work's own program (installer -> the programs it shares with the work):
    #: part of the work, never a reason to pause.
    work_installers: dict[str, str] = field(default_factory=dict)


def _installer_trees(kb: IntakeReport) -> list[tuple[str, str, int]]:
    """(dest, kind, member_count) for every finding whose container is an installer.

    Scans ALL findings, not just successful ``tree`` unpacks: an installer whose EXTRACTION FAILED
    still emits a flagged ``re-deep-read`` finding carrying ``detail["container"]="installer:<kind>"``
    (a bundled work's projector ``.exe`` / installer ``.exe`` — 7z couldn't unpack them, but they ARE
    detected installers). Keying on the ``installer:`` container tag catches both — the magic-gated
    detection fired regardless of whether extraction succeeded. Deduped by (dest, target)."""
    out: list[tuple[str, str, int]] = []
    seen: set[str] = set()
    for f in kb.findings:
        route = str(f.detail.get("container") or "")
        if not route.startswith("installer:"):
            continue
        dest = str(f.detail.get("dest") or f.detail.get("target") or "")
        # The same tree can be reported with a relative AND an absolute dest (a relative storage
        # root) — one installer, keyed by its path below the bundle's own ``.unpacked/`` root (the
        # nested archive path is kept, so two discs' ``setup.msi`` stay two installers).
        key = f"{dest.split('.unpacked/', 1)[-1]}|{route}"
        if key in seen:
            continue
        seen.add(key)
        m = f.detail.get("members")
        out.append((dest, route, m if isinstance(m, int) else 0))
    return out


def _under_dest(member: str, dest: str) -> bool:
    """Whether the RELATIVE member id lies under an unpack ``dest``, which is usually ABSOLUTE
    (``/…/job/x.zip.unpacked/disc.iso.unpacked/setup.msi.unpacked``): some ancestor directory of
    the member must be a path-boundary suffix of ``dest``. A nested installer is matched too, not
    only one sitting at the bundle root."""
    tail = "/" + dest.strip("/")
    parts = member.split("/")
    return any(tail.endswith("/" + "/".join(parts[:i])) for i in range(1, len(parts)))


def preflight(kb: IntakeReport, members: list[str]) -> PreflightReport:
    """STEP 1.5: inspect the unpacked tree and, if it looks like bundled runtime, ask the researcher.

    Signals (all generic/structural — never a vendor or filename match):
      * an installer-packaged member is present (magic-gated ``installer:*`` from unpack), AND
      * the material under installer subtrees is a large share of the whole upload.

    Returns a :class:`PreflightReport`; ``needs_confirmation`` True means the caller should show the
    ``message`` and require the researcher to confirm before running the autopsy. It NEVER decides —
    an installer may legitimately BE the artwork.
    """
    trees = _installer_trees(kb)
    total = len([m for m in members if m])
    report = PreflightReport(total_members=max(total, 0))
    # An installer that installs the work's OWN program (the same .scr/.exe the disc ships beside
    # it — an artist's MSI) is part of the work, not a bundled runtime: no question to ask.
    for dest, route, _ in list(trees):
        inside = [m for m in members if dest and _under_dest(m, dest)]
        if own := shared_programs(inside, [m for m in members if m not in inside]):
            trees.remove((dest, route, _))
            report.work_installers[dest.split(".unpacked/", 1)[-1].removesuffix(".unpacked")] = (
                ", ".join(sorted({m.rsplit("/", 1)[-1] for m in own}))
            )
    if not trees:
        return report

    # Shown to the researcher: the installer as a path inside THEIR upload, not the runner's disk.
    report.installers = {
        (dest.split(".unpacked/", 1)[-1].removesuffix(".unpacked") if dest else route): route
        for dest, route, _ in trees
    }
    # Members that live UNDER an installer subtree (its dest dir) — the redundant-runtime payload.
    dests = [d for d, _, _ in trees if d]
    installer_members = sum(1 for m in members if any(_under_dest(m, d) for d in dests))
    report.installer_members = installer_members
    share = (installer_members / total) if total else 0.0

    kinds = sorted({route.split(":", 1)[-1] for _, route, _ in trees})
    n_inst = len(trees)
    report.needs_confirmation = True
    # Only quote the member-share when the installer(s) actually expanded a subtree (share > 0); a
    # detected-but-unextracted installer (7z failed) has no subtree, so "0%" would mislead.
    share_txt = (
        f" — {installer_members} of {total} members ({share:.0%}) are inside them.\n"
        if installer_members > 0 and total
        else ".\n"
    )
    report.message = (
        f"Preflight found {n_inst} installer-packaged item(s) ({', '.join(kinds)}) in this upload"
        + share_txt
        + "\nAre you sure the upload contains ONLY the artwork, and not its runtime's installer /\n"
        "install files? A born-digital work usually EMBEDS its runtime (e.g. a Director projector\n"
        ".exe already contains the player); shipping the runtime's installer or a full runtime\n"
        "install tree ALONGSIDE the work is redundant, and it makes the autopsy analyse the RUNTIME\n"
        "instead of the art (wrong entry point, hundreds of vendor-boilerplate URLs, no real\n"
        "components). Upload the artwork's OWN files — the projector/app + its casts/data.\n"
        "\nIf this installer IS the artwork (a self-installing / packed work), that's fine — proceed."
    )
    return report
