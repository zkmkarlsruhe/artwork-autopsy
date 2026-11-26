"""Reference static tool: ``unpack`` — extract an archive + build the file tree (DESIGN §4).

This is the canonical proof of the plugin pattern (charter "A new static tool = a ~50-line file
+ one registry line"): a plain callable matching the ``Tool`` port, self-registering via
``@register_tool``, returning evidence-linked ``Finding`` objects, with a fixture-based test in
``tests/test_unpack.py``.

Phase 1 + 3 tool. It now unwraps THREE families of distribution wrapper so a trapped payload
reaches the pipeline's deep readers (Director/Flash/Java/Ghidra/content-scan):

  * stdlib archives — ``.zip``/``.tar`` family + single-member ``gz``/``bz2``/``xz`` (safe, no tool);
  * Mac fork-carriers — StuffIt/BinHex/MacBinary via ``unar`` (fork-preserving);
  * INSTALLER EXECUTABLES — InstallShield / Nullsoft-NSIS / Inno Setup / Wise / Mac VISE, and
    Microsoft/InstallShield CABs, detected by MAGIC (not filename) and expanded via whichever CLI
    is present (``7z`` / ``innoextract`` / ``cabextract`` / ``unar``);
  * DISK IMAGES — ``.dmg`` / ``.iso`` / ``.toast`` / ``.img`` / ``.hfs`` / ``.cdr`` (ISO-9660
    ``CD001``, DMG ``koly``, HFS/HFS+ signatures, Apple Partition Map), expanded via ``7z`` / ``unar`` /
    ``dmg2img``; a raw 2352-byte-sector CD dump (the ``.bin`` of a ``.bin``+``.cue`` pair, by its sector
    sync pattern) is first cooked to 2048-byte sectors, then read like any other image;
    a classic HFS / HFS+ volume first goes through the out-of-process ``_hfs`` reader, the one
    recipe that keeps resource forks AND Finder metadata (``._`` AppleDouble + a catalog dump).

Every shell extractor is OPTIONAL: availability is probed at runtime with ``shutil.which`` and a
missing (or failing) tool DEGRADES to a flagged ``re-deep-read`` note — the pipeline never crashes
(charter). AppleDouble ``._*`` sidecars and disk-image members are still flagged as fork-carriers
(DESIGN §9.1) so nothing is silently flattened; the extraction is confined to the workspace.
"""

from __future__ import annotations

import bz2
import contextlib
import functools
import gzip
import hashlib
import json
import logging
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path

from autopsy.domain.model import Budgets, Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools import _hfs

_log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Decompression-bomb backstop (applies to EVERY extraction path: stdlib zip/tar,
# single-member gz/bz2/xz, and the external installer/disk-image extractors).
# A small archive that expands to a petabyte (42.zip), an inode bomb (millions of
# tiny entries), or a huge accumulated payload must be REFUSED before it fills the
# workspace — degrade to a flagged note, never a crash (the tool's charter contract).
#
# These caps are PER ARCHIVE and re-arm on every call. The JOB is bounded separately by ONE
# cumulative allowance carried on ``kb.budgets`` (``unpack_bytes``/``unpack_entries``, from
# ``Limits``): every extraction narrows its ceiling to what is LEFT of it and then draws it down,
# so a bundle full of nested archives can no longer multiply these caps by breadth x rounds.
# ---------------------------------------------------------------------------
#: Total uncompressed bytes across all members. Generous (artwork bundles are large) but bounded.
_MAX_UNPACK_TOTAL_BYTES = 32 * 1024**3
#: Entry-count ceiling — guards an inode/entry bomb (millions of empty files).
_MAX_UNPACK_ENTRIES = 500_000
#: Uncompressed/compressed ratio ceiling — the classic zip-bomb signature.
_MAX_UNPACK_RATIO = 500
#: …but only enforce the ratio once the output is non-trivial, so a small highly-compressible file
#: (a sparse/zeroed asset) never trips a false positive.
_UNPACK_RATIO_FLOOR_BYTES = 64 * 1024 * 1024
#: Copy chunk for the bounded single-member decompressor.
_UNPACK_COPY_CHUNK = 1024 * 1024


class _DecompressionBomb(Exception):
    """A wrapper whose declared/extracted size, entry count, or ratio blew the unpack caps."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _JobUnpackBudgetExhausted(_DecompressionBomb):
    """Not a bomb: this archive fits the per-archive caps, but the JOB's shared allowance is spent.

    The caps above are per-archive and re-arm on every ``unpack`` call, so a bundle holding many
    nested archives could expand to breadth x rounds times them. ``kb.budgets`` carries ONE
    cumulative allowance for the job; when it runs out the recursion STOPS (the caller checks
    ``budgets.unpack_exhausted``) instead of flagging every remaining archive as a bomb.
    """


def _remaining(budgets: Budgets | None) -> tuple[int, int]:
    """What is LEFT of the job-wide unpack allowance (bytes, entries). ``None`` = no job budget
    wired (a direct tool call / a unit test): the per-archive caps then stand alone."""
    if budgets is None:
        return _MAX_UNPACK_TOTAL_BYTES, _MAX_UNPACK_ENTRIES
    return (
        max(0, budgets.unpack_bytes - budgets.unpack_bytes_used),
        max(0, budgets.unpack_entries - budgets.unpack_entries_used),
    )


def _caps(budgets: Budgets | None) -> tuple[int, int]:
    """The effective ceiling for ONE extraction: the per-archive cap, narrowed by what is left of
    the job allowance — so a single archive can never spend more than the job has."""
    rb, re_ = _remaining(budgets)
    return min(_MAX_UNPACK_TOTAL_BYTES, rb), min(_MAX_UNPACK_ENTRIES, re_)


def _blown(
    budgets: Budgets | None, what: str, *, nbytes: int = 0, entries: int = 0
) -> _DecompressionBomb:
    """Classify a blown cap: the JOB allowance being the binding constraint (this archive would fit
    on its own) is an EXHAUSTED budget — flag it and stop the job's unpacking; anything else is a
    per-archive bomb, flagged on its own while the rest of the job proceeds."""
    rb, re_ = _remaining(budgets)
    starved = (0 < nbytes <= _MAX_UNPACK_TOTAL_BYTES and nbytes > rb) or (
        0 < entries <= _MAX_UNPACK_ENTRIES and entries > re_
    )
    if budgets is not None and starved:
        budgets.unpack_exhausted = True
        return _JobUnpackBudgetExhausted(
            f"{what} exceeds the job unpack budget ({rb} byte(s) / {re_} entry(s) left of "
            f"{budgets.unpack_bytes} / {budgets.unpack_entries})"
        )
    return _DecompressionBomb(
        f"{what} exceeds the unpack caps ({_MAX_UNPACK_TOTAL_BYTES} bytes / "
        f"{_MAX_UNPACK_ENTRIES} entries)"
    )


def _charge(budgets: Budgets | None, archive: Path, *, nbytes: int, entries: int) -> None:
    """Draw an extraction's real cost down from the job allowance, ONCE per archive: the pipeline
    re-runs ``unpack`` over the same archive in later passes/phases and re-writes the same tree —
    charging that twice would make a benign two-pass run eat its own budget."""
    if budgets is None:
        return
    key = str(archive)
    if key in budgets.unpack_charged:
        return
    budgets.unpack_charged.append(key)
    budgets.unpack_bytes_used += nbytes
    budgets.unpack_entries_used += entries


def _guard_zip(zf: zipfile.ZipFile, budgets: Budgets | None = None) -> None:
    """Pre-scan a zip's central directory (declared sizes) and refuse a bomb BEFORE extractall.
    The ceiling is the per-archive cap narrowed by what is LEFT of the job allowance."""
    max_bytes, max_entries = _caps(budgets)
    total = 0
    comp = 0
    for entries, zi in enumerate(zf.infolist(), start=1):
        if entries > max_entries:
            raise _blown(budgets, f"zip entry count {entries}", entries=entries)
        total += zi.file_size
        comp += zi.compress_size
        if total > max_bytes:
            raise _blown(budgets, f"zip uncompressed size {total}", nbytes=total)
    if total > _UNPACK_RATIO_FLOOR_BYTES and comp > 0 and total / comp > _MAX_UNPACK_RATIO:
        raise _DecompressionBomb(
            f"zip compression ratio {total / comp:.0f}x exceeds {_MAX_UNPACK_RATIO}x"
        )


def _guard_tar(tf: tarfile.TarFile, budgets: Budgets | None = None) -> None:
    """Pre-scan a tar's member headers (declared sizes) and refuse a bomb BEFORE extractall."""
    max_bytes, max_entries = _caps(budgets)
    total = 0
    for entries, m in enumerate(tf.getmembers(), start=1):
        if entries > max_entries:
            raise _blown(budgets, f"tar entry count {entries}", entries=entries)
        if m.isfile():
            total += m.size
            if total > max_bytes:
                raise _blown(budgets, f"tar uncompressed size {total}", nbytes=total)


def _bounded_copy(src, out, *, max_bytes: int) -> None:
    """Copy a decompressed stream with a hard output ceiling (single-member gz/bz2/xz have no
    trustworthy declared size, so we bound AS WE WRITE and abort the moment the cap is crossed)."""
    written = 0
    while chunk := src.read(_UNPACK_COPY_CHUNK):
        written += len(chunk)
        if written > max_bytes:
            raise _DecompressionBomb(f"decompressed stream exceeds {max_bytes} bytes")
        out.write(chunk)


def _verify_tree(root: Path, budgets: Budgets | None = None) -> None:
    """Walk an already-extracted tree (external extractor output) and refuse it if it blew the
    total-byte or entry-count caps — the post-hoc guard for tools we can't bound mid-run."""
    max_bytes, max_entries = _caps(budgets)
    total = 0
    entries = 0
    for dirpath, dirnames, filenames in os.walk(root):
        entries += len(dirnames) + len(filenames)
        if entries > max_entries:
            raise _blown(budgets, f"extracted entry count {entries}", entries=entries)
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            try:
                total += fp.stat().st_size
            except OSError:
                continue
            if total > max_bytes:
                raise _blown(budgets, f"extracted size {total}", nbytes=total)


#: AppleDouble resource-fork sidecar prefix (DESIGN §9.1 — never flatten these away).
_APPLEDOUBLE_PREFIX = "._"
#: Disk-image extensions worth treating as images, not flattening (DESIGN §9.1, partial).
_DISK_IMAGE_EXTS = (".dmg", ".img", ".hfs", ".iso", ".toast", ".cdr")


def _appledouble_rsrc_len(fpath: Path) -> int | None:
    """Byte length of the RESOURCE fork declared in an AppleDouble/AppleSingle header.

    Returns ``0`` when the ``._`` sidecar carries NO resource fork (a modern-macOS FinderInfo-only
    artefact), ``>0`` for a genuine classic-Mac resource fork, or ``None`` when the file is not a
    parseable AppleDouble header (be conservative → the caller treats ``None`` as "not cruft").
    The header parse is ``mac_resource``'s, shared with the runtime dispatcher.
    """
    from autopsy.static.tools.mac_resource import appledouble_rsrc_len

    try:
        with open(fpath, "rb") as fh:
            hdr = fh.read(26)
            num = int.from_bytes(hdr[24:26], "big") if len(hdr) == 26 else 0
            return appledouble_rsrc_len(hdr + fh.read(num * 12))
    except OSError:
        return None


def _sound_only_in_fork(sidecar: Path) -> bool:
    """Whether an AppleDouble sidecar's data fork is empty and its resource fork holds 'snd '."""
    from autopsy.static.tools.mac_resource import carrier_verdict

    data_fork = sidecar.with_name(sidecar.name[len(_APPLEDOUBLE_PREFIX) :])
    try:
        if data_fork.stat().st_size:
            return False
    except OSError:
        return False
    types = (carrier_verdict(str(sidecar)) or {}).get("resource_types")
    return isinstance(types, list) and "snd " in types


def _is_macosx_cruft(fpath: Path, rel: str) -> bool:
    """Whether a fork-carrier is a modern-macOS ZIP artefact rather than classic-Mac evidence.

    macOS's own zip writes AppleDouble ``._`` sidecars under a top-level ``__MACOSX/`` folder that a
    classic-Mac archive never produces; and a bare ``._`` sidecar whose resource fork is empty is
    FinderInfo-only cruft. Either → NOT platform evidence. Disk images are always real carriers.
    """
    name = Path(rel).name
    if not name.startswith(_APPLEDOUBLE_PREFIX):
        return False  # a disk-image carrier (.dmg/.iso/…) is real, never cruft
    if "__MACOSX" in Path(rel).parts:
        return True  # the __MACOSX/ folder is emitted only by macOS's zip
    return _appledouble_rsrc_len(fpath) == 0  # FinderInfo-only sidecar = cruft


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract(archive: Path, dest: Path, budgets: Budgets | None = None) -> None:
    """Extract ``archive`` into ``dest`` using the stdlib (zip / tar family).

    Uses ``filter='data'`` on tar to refuse path-traversal members (the original is never
    altered, and we don't let an archive write outside the workspace).
    """
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            _guard_zip(zf, budgets)  # refuse a bomb BEFORE writing any member
            zf.extractall(dest)
        return
    if tarfile.is_tarfile(archive):  # also matches .tar.gz/.tgz/.tar.bz2/.tar.xz
        with tarfile.open(archive) as tf:
            _guard_tar(
                tf, budgets
            )  # refuse a bomb BEFORE extractall (filter='data' still refuses traversal)
            tf.extractall(dest, filter="data")
        return
    # Mac archives (StuffIt .sit/.sitx, BinHex .hqx, MacBinary .bin): the stdlib CANNOT open these,
    # and they carry RESOURCE FORKS that must survive (DESIGN §9.1). ``unar`` (The Unarchiver CLI) is
    # the fork-preserving expander the classic_mac env_recipe names — use it when present, else raise
    # a precise "needs unar" error the caller turns into a flagged note (never a crash).
    # ``unar`` is an external CLI: like the installer/disk-image extractors it cannot be bounded
    # mid-run, so it extracts into a STAGING dir that is verified against the caps and only then
    # promoted. (It used to write straight into ``dest`` with no _verify_tree at all — the one
    # extract path where a bomb's expanded tree reached the pipeline unchecked.)
    if _is_mac_archive(archive):
        _staged_extract(archive, dest, _unar_extract, budgets)
        return
    # Single-member gzip/bzip2/xz (a plain compressed file, not a tar) — the tool
    # advertises these extensions, so decompress to one output file. Detect by magic,
    # not extension, so a mislabelled file still routes correctly.
    opener = _single_member_opener(archive)
    if opener is not None:
        # Output name = archive name minus its compression suffix (fallback: <name>.out).
        out_name = archive.stem if archive.suffix.lower() in _COMPRESS_SUFFIXES else archive.name
        out_name = out_name or f"{archive.name}.out"
        dest.mkdir(parents=True, exist_ok=True)
        # Bound the output: a single-member bomb (a few-KB .gz → gigabytes) has no trustworthy
        # declared size, so cap it relative to the compressed size (ratio) with a sane floor, never
        # above the absolute total ceiling.
        try:
            comp_size = archive.stat().st_size
        except OSError:
            comp_size = 0
        max_bytes, _ = _caps(budgets)
        max_out = min(
            max_bytes,
            max(comp_size * _MAX_UNPACK_RATIO, _UNPACK_RATIO_FLOOR_BYTES),
        )
        out_path = dest / out_name
        try:
            with opener(archive, "rb") as src, out_path.open("wb") as out:
                _bounded_copy(src, out, max_bytes=max_out)
        except _DecompressionBomb:
            out_path.unlink(missing_ok=True)  # drop the partial before propagating
            # The stream blew ``max_out``; re-classify so a depleted JOB allowance reads as an
            # exhausted budget (stop the job's unpacking) and not as a bomb in this one file.
            raise _blown(
                budgets, f"decompressed stream exceeds {max_out} bytes", nbytes=max_out + 1
            ) from None
        return
    raise ValueError(f"unpack: unsupported archive format for {archive.name!r}")


#: Compression suffixes we strip to name the decompressed single-member output.
_COMPRESS_SUFFIXES = (".gz", ".bz2", ".xz")
#: Magic-byte prefixes for the single-member compressors the stdlib handles.
_MAGIC_OPENERS = (
    (b"\x1f\x8b", gzip.open),  # gzip
    (b"BZh", bz2.open),  # bzip2
    (b"\xfd7zXZ\x00", lzma.open),  # xz
)


#: Mac-archive magic → these need ``unar`` (fork-preserving), not the stdlib.
_MAC_ARCHIVE_MAGIC = (
    b"StuffIt",  # StuffIt 5+ (.sitx) — "StuffIt (c)..."
    b"SIT!",  # StuffIt classic (.sit)
    b"SITD",  # StuffIt Deluxe segment
    b"(This file must be converted with BinHex",  # BinHex 4.0 (.hqx)
)
#: Mac-archive extensions (fork-carrying) the tool advertises for routing. Deliberately EXCLUDES
#: ``.bin``: that suffix is generic (firmware/data blobs), so a bare-``.bin`` fallback would treat
#: every binary asset as a Mac archive. A REAL MacBinary file is caught by the header heuristic below.
_MAC_ARCHIVE_EXTS = (".sit", ".sitx", ".hqx")


def _is_mac_archive(archive: Path) -> bool:
    """A StuffIt/BinHex/MacBinary carrier (needs ``unar``).

    Detection is MAGIC-first (StuffIt/BinHex signatures + the MacBinary II header heuristic); the
    ``.sit``/``.sitx``/``.hqx`` suffix is only a last-resort fallback. ``.bin`` is NOT a suffix
    trigger — it is too generic — so a plain ``.bin`` asset is never misrouted here.
    """
    try:
        with archive.open("rb") as fh:
            head = fh.read(128)
    except OSError:
        return archive.suffix.lower() in _MAC_ARCHIVE_EXTS
    if any(head.startswith(m) or m in head[:16] for m in _MAC_ARCHIVE_MAGIC):
        return True
    # MacBinary II heuristic (no strong leading magic): byte0==0, byte74==0, byte122>=0x81. This is
    # what catches a genuine ``.bin`` MacBinary; a generic binary blob won't satisfy all three.
    if len(head) >= 123 and head[0] == 0 and head[74] == 0 and head[122] >= 0x81:
        return True
    return archive.suffix.lower() in _MAC_ARCHIVE_EXTS


def _unar_extract(archive: Path, dest: Path) -> None:
    """Fork-preserving expand of a Mac archive via ``unar`` (The Unarchiver CLI).

    Raises ``FileNotFoundError`` when ``unar`` is not installed — the caller degrades that to a
    flagged note (the classic_mac ``.sit``/``.hqx`` unpack gap) rather than crashing the pipeline.
    """
    if shutil.which("unar") is None:
        raise FileNotFoundError("unar")
    dest.mkdir(parents=True, exist_ok=True)
    # -force-overwrite: idempotent re-runs; -no-directory: extract INTO dest (unar else makes a subdir).
    subprocess.run(
        ["unar", "-force-overwrite", "-no-directory", "-output-directory", str(dest), str(archive)],
        check=True,
        capture_output=True,
        timeout=300,
    )


def _mac_unpack_flag(target: str, name: str, reason: str, handling: str) -> Finding:
    """A single low-confidence note for a Mac archive that couldn't be expanded (never crashes)."""
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"Mac archive {name} not expanded: {reason}",
        detail={
            "target": name,
            "status": "flagged",
            "runtime": "classic_mac",
            "tool": "unar (The Unarchiver CLI)",
            "reason": handling,
        },
        evidence=f"unpack: {reason}",
        source_tool="unpack (unar seam)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def _single_member_opener(archive: Path):
    """Return the stdlib opener for a single-member gz/bz2/xz file, or None."""
    try:
        with archive.open("rb") as fh:
            head = fh.read(6)
    except OSError:
        return None
    for magic, opener in _MAGIC_OPENERS:
        if head.startswith(magic):
            return opener
    return None


# ---------------------------------------------------------------------------
# EXTRACTION BRIDGE #1 — installer executables (InstallShield/NSIS/Inno/Wise/VISE + CAB)
# EXTRACTION BRIDGE #2 — disk images (.dmg/.iso/.toast/.img/.hfs/.cdr + raw-sector CD .bin)
#
# Both are MAGIC-driven (an installer is often just ``setup.exe``; a disk image just ``foo.img``),
# with the extension only a secondary/fallback hint. Every extractor is an OPTIONAL external CLI —
# probed with ``shutil.which`` at runtime; absent or failing → a flagged note, NEVER a crash.
# ---------------------------------------------------------------------------

#: Installer extensions the tool advertises for routing (magic still decides — a bare ``setup.exe``
#: with no installer signature is NOT expanded, it falls through to the binary deep-readers).
_INSTALLER_EXTS = (".exe", ".cab", ".sea", ".msi", ".hdr")
#: Bounded head/tail scan windows for installer signatures (an overlay marker can sit near the end
#: of a PE, e.g. Inno's appended "Inno Setup Setup Data"); both are capped so a huge exe never hangs.
_INSTALLER_HEAD = 512 * 1024
_INSTALLER_TAIL = 256 * 1024
#: Installer magics anchored at offset 0.
_INSTALLER_MAGIC_AT0: tuple[tuple[bytes, str], ...] = (
    (b"MSCF", "mscab"),  # Microsoft Cabinet (also InstallShield/Wise data cabs)
    (b"ISc(", "installshield"),  # InstallShield cabinet (.cab/.hdr)
)
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
#: Installer signatures found ANYWHERE in the bounded head+tail window (order = specificity).
_INSTALLER_NEEDLES: tuple[tuple[bytes, str], ...] = (
    (b"NullsoftInst", "nsis"),  # NSIS — bytes 4.. are DE AD BE EF "NullsoftInst" (7z: offset=4)
    (b"Nullsoft Install", "nsis"),
    (b"Inno Setup", "inno"),  # Inno Setup loader / "Inno Setup Setup Data (x.y.z)"
    (b"InstallShield", "installshield"),
    (b"Wise Installation", "wise"),
    (b"WiseMain", "wise"),
    (b"Installer VISE", "vise"),  # MindVision Installer VISE (classic Mac)
    (b"MindVision", "vise"),
)


def installer_kind(archive: Path) -> str | None:
    """Public alias of :func:`_installer_kind` — magic-gated installer detection reused by the
    entry-point resolver (demote a bundled installer) and the preflight gate. Generic; no filenames."""
    return _installer_kind(archive)


def _installer_kind(archive: Path) -> str | None:
    """Identify an installer wrapper by MAGIC (offset-0 cabs + head/tail signature strings), or None.

    Filename is NOT trusted — a real installer is frequently ``setup.exe`` and a plain artwork
    executable is frequently ``play.exe``; only a positive signature triggers expansion, so a normal
    PE/ELF passes through untouched to the binary deep-readers.
    """
    try:
        with archive.open("rb") as fh:
            head = fh.read(_INSTALLER_HEAD)
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            tail = b""
            if size > _INSTALLER_HEAD:
                fh.seek(max(size - _INSTALLER_TAIL, _INSTALLER_HEAD))
                tail = fh.read(_INSTALLER_TAIL)
    except OSError:
        return None
    for magic, kind in _INSTALLER_MAGIC_AT0:
        if head.startswith(magic):
            return kind
    # Windows Installer: an OLE compound file — the same container as .doc/.xls, so the .msi suffix
    # gates it (7z, the default installer recipe, reads the File table + embedded cabinets).
    if head.startswith(_OLE_MAGIC) and archive.suffix.lower() == ".msi":
        return "msi"
    hay = head + tail
    for needle, kind in _INSTALLER_NEEDLES:
        if needle in hay:
            return kind
    return None


def _disk_image_kind(archive: Path) -> str | None:
    """Identify a disk image by MAGIC (ISO ``CD001`` / DMG ``koly`` / HFS sigs / APM ``ER``), or None.

    The ``.dmg``/``.iso``/``.toast``/``.img``/``.hfs`` extension is only a fallback: a magic hit wins,
    and the weak 2-byte Apple-Partition-Map ``ER`` signature is trusted ONLY with a disk-image ext.
    """
    ext = archive.suffix.lower()
    try:
        with archive.open("rb") as fh:
            head = fh.read(2048)  # covers offset-1024 HFS signature + APM block-0
            fh.seek(0x8000)
            iso_region = fh.read(8)  # ISO-9660 primary volume descriptor id at 0x8001
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            trailer = b""
            if size >= 512:
                fh.seek(size - 512)
                trailer = fh.read(512)
    except OSError:
        return "iso" if ext in _DISK_IMAGE_EXTS else None
    if trailer[:4] == b"koly" or head[:4] == b"koly":  # Apple Disk Image trailer (or koly-first)
        return "dmg"
    if head[:12] == _RAW_CD_SYNC and size % _RAW_SECTOR == 0:  # a .bin of a .bin+.cue pair
        return "rawcd"
    # A Mac filesystem wins over ISO-9660: a hybrid disc carries both views, and only the HFS one
    # holds the resource forks and Finder metadata (the ISO view is noted, see ``_iso9660_view``).
    if len(head) >= 1026:
        sig = head[1024:1026]
        if sig == b"BD":  # HFS
            return "hfs"
        if sig in (b"H+", b"HX"):  # HFS+ / HFSX
            return "hfsplus"
    iso = len(iso_region) >= 6 and iso_region[1:6] == b"CD001"
    if head[:2] == b"ER" and (iso or ext in _DISK_IMAGE_EXTS):  # Apple Partition Map (weak sig:
        return (
            "apm"  # trusted with an image ext or an ISO-9660 hybrid; the HFS recipe falls through)
        )
    if iso:  # ISO-9660 (also many .img/.toast)
        return "iso"
    if ext in _DISK_IMAGE_EXTS:  # ext fallback: let 7z/unar sniff the actual filesystem
        return "iso"
    return None


#: A raw CD sector (2352 bytes) opens with this 12-byte sync pattern; mode 1 carries its 2048 data
#: bytes at offset 16, mode 2 form 1 (CD-ROM XA) at offset 24.
_RAW_CD_SYNC = b"\x00" + b"\xff" * 10 + b"\x00"
_RAW_SECTOR = 2352


def _cook_raw_cd(raw: Path, cooked: Path) -> None:
    """Strip a raw 2352-byte-sector CD dump to its 2048-byte user data (the ``.iso`` view)."""
    with raw.open("rb") as src, cooked.open("wb") as out:
        while sector := src.read(_RAW_SECTOR):
            if len(sector) < _RAW_SECTOR:
                break
            off = 24 if sector[15] == 2 else 16
            out.write(sector[off : off + 2048])


def _x_rawcd(archive: Path, dest: Path) -> None:
    """A raw CD dump: cook it, then read the cooked image by ITS magic — the HFS reader for a Mac
    volume (forks + Finder metadata), else 7z (ISO-9660 and friends)."""
    tmp = dest / f".{archive.stem}.cooked.img"
    try:
        _cook_raw_cd(archive, tmp)
        if _disk_image_kind(tmp) in ("hfs", "hfsplus", "apm"):
            with contextlib.suppress(_RecipeUnsupported):
                _x_hfs(tmp, dest)
                return
            _x_7z_mac(tmp, dest)
            return
        _x_7z(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def _iso9660_view(archive: Path) -> bool:
    """Whether the image ALSO carries an ISO-9660 volume (a hybrid disc read through its HFS view)."""
    try:
        with archive.open("rb") as fh:
            fh.seek(0x8001)
            return fh.read(5) == b"CD001"
    except OSError:
        return False


#: Timeout for any container extractor (a hostile/huge installer or image must never hang).
_CONTAINER_TIMEOUT = 600


class _RecipeUnsupported(Exception):
    """This recipe cannot read this input (an unsupported format/variant) — try the next one."""


class _ContainerFailed(Exception):
    """Every available recipe failed, or one found the container corrupt — flag it, stop."""


class _ContainerToolMissing(Exception):
    """No capable CLI for a detected installer/disk-image container — degrade to a flagged note."""

    def __init__(self, kind: str, tools: tuple[str, ...]) -> None:
        super().__init__(kind)
        self.kind = kind  # e.g. "installer:nsis" | "disk-image:iso"
        self.tools = tools  # the CLI(s) that WOULD have worked (so the note says what to install)


def _run_extractor(argv: list[str]) -> None:
    """Run one extractor argv with a hard timeout, raising on non-zero exit (caller degrades)."""
    subprocess.run(argv, check=True, capture_output=True, timeout=_CONTAINER_TIMEOUT)


def _x_7z(archive: Path, dest: Path) -> None:
    _run_extractor(["7z", "x", "-y", "-bso0", "-bsp0", "-bse0", f"-o{dest}", str(archive)])


def _x_cabextract(archive: Path, dest: Path) -> None:
    _run_extractor(["cabextract", "-q", "-d", str(dest), str(archive)])


def _x_innoextract(archive: Path, dest: Path) -> None:
    _run_extractor(["innoextract", "-e", "-s", "-q", "-d", str(dest), str(archive)])


def _x_unar(archive: Path, dest: Path) -> None:
    # Reuse the fork-preserving Mac expander (unar handles many installers/images too).
    _unar_extract(archive, dest)


def _x_7z_mac(archive: Path, dest: Path) -> None:
    # 7z writes a Mac resource fork as ``name:rsrc``; turn it into the ``._name`` AppleDouble sidecar
    # the rest of the pipeline reads (7z drops FinderInfo, so type/creator stay empty this way).
    _x_7z(archive, dest)
    _hfs.forks_to_appledouble(dest)


def _x_hfs(archive: Path, dest: Path, budgets: Budgets | None = None) -> None:
    """Classic HFS / HFS+ via the ``_hfs`` worker: OUT OF PROCESS (a hostile catalog can only cost
    the worker), under the container timeout and its own address-space rlimit, writing at most the
    remaining byte/entry allowance. Unsupported -> next recipe; corrupt -> stop; over the caps ->
    the same bomb/budget classification as every other extractor."""
    max_bytes, max_entries = _caps(budgets)
    argv = [sys.executable, "-I", _hfs.__file__, str(archive), str(dest)]
    proc = subprocess.run(
        [*argv, str(max_bytes), str(max_entries)],
        capture_output=True,
        timeout=_CONTAINER_TIMEOUT,
        check=False,
    )
    if proc.returncode == 0:
        return
    err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
    why = err[-1] if err else f"exit {proc.returncode}"
    if proc.returncode == _hfs.EXIT_BUDGET:
        spent = json.loads(proc.stdout or b"{}")
        raise _blown(
            budgets,
            f"HFS extraction ({spent.get('bytes', 0)} bytes / {spent.get('entries', 0)} entries)",
            nbytes=spent.get("bytes", 0),
            entries=spent.get("entries", 0),
        )
    if proc.returncode == _hfs.EXIT_CORRUPT:
        raise _ContainerFailed(f"HFS catalog corrupt: {why}")
    raise _RecipeUnsupported(f"HFS reader: {why}")


def _x_dmg2img_7z(archive: Path, dest: Path) -> None:
    # Compressed DMGs 7z cannot open directly: convert to a raw image, then extract the filesystem.
    tmp = dest / f"{archive.stem}.converted.img"
    _run_extractor(["dmg2img", "-i", str(archive), "-o", str(tmp)])
    try:
        _x_7z(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


#: A recipe = (required CLIs, runner). The first recipe whose CLIs are ALL present is used; if none
#: are present the container degrades to a flagged note listing every CLI that could have helped.
_Recipe = tuple[tuple[str, ...], Callable[[Path, Path], None]]
_INSTALLER_RECIPES: dict[str, tuple[_Recipe, ...]] = {
    "nsis": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "inno": ((("innoextract",), _x_innoextract), (("7z",), _x_7z)),
    "installshield": ((("7z",), _x_7z), (("cabextract",), _x_cabextract), (("unar",), _x_unar)),
    "wise": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "vise": ((("unar",), _x_unar), (("7z",), _x_7z)),
    "mscab": ((("cabextract",), _x_cabextract), (("7z",), _x_7z)),
    "msi": ((("7z",), _x_7z),),
}
#: The ``_hfs`` worker needs no CLI (``()``) and comes first for every Mac filesystem: it is the only
#: recipe that keeps type/creator + Finder metadata. 7z is the fallback (forks only, no FinderInfo).
_MAC_FS_RECIPES: tuple[_Recipe, ...] = ((), _x_hfs), (("7z",), _x_7z_mac), (("unar",), _x_unar)
_DISK_IMAGE_RECIPES: dict[str, tuple[_Recipe, ...]] = {
    "iso": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "dmg": ((("7z",), _x_7z), (("unar",), _x_unar), (("dmg2img", "7z"), _x_dmg2img_7z)),
    "hfs": _MAC_FS_RECIPES,
    "hfsplus": _MAC_FS_RECIPES,
    "apm": _MAC_FS_RECIPES,
    "rawcd": ((("7z",), _x_rawcd),),
}
#: Recipes whose output carries ``._`` sidecars WE generated from a real Mac volume (never cruft).
_MAC_FS_RUNNERS = frozenset({"_x_hfs", "_x_7z_mac"})


def _recipes_for(route: str) -> tuple[_Recipe, ...]:
    cat, _, sub = route.partition(":")
    if cat == "installer":
        return _INSTALLER_RECIPES.get(sub, (((("7z",), _x_7z)),))
    return _DISK_IMAGE_RECIPES.get(sub, ((("7z",), _x_7z), (("unar",), _x_unar)))


def _staged_extract(
    archive: Path, dest: Path, runner: Callable[[Path, Path], None], budgets: Budgets | None
) -> None:
    """Run an EXTERNAL extractor into an isolated staging dir, VERIFY the tree against the caps, and
    only then promote it into ``dest``.

    An external CLI (7z/unar/innoextract/…) can't be bounded mid-run, so a bomb is caught
    post-extract and its expanded tree is discarded — never handed to the pipeline. The staging dir
    is a sibling of ``dest`` so the promote is a cheap same-filesystem rename.
    """
    dest.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=dest.parent, prefix=f".{archive.name}.x."))
    try:
        runner(archive, staging)
        _verify_tree(staging, budgets)
        for item in staging.iterdir():
            # RE-ENTRANT promote: the pipeline re-runs unpack over the same archive each round,
            # so ``dest`` may already hold the prior pass's tree. ``shutil.move`` into an existing
            # directory NESTS the source inside it (dest/x/x — wrong dest); into an existing file
            # it raises. Replace the prior entry first so a second pass overwrites cleanly.
            target_path = dest / item.name
            if target_path.is_dir() and not target_path.is_symlink():
                shutil.rmtree(target_path, ignore_errors=True)
            elif target_path.exists() or target_path.is_symlink():
                target_path.unlink(missing_ok=True)
            shutil.move(str(item), str(target_path))
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _container_extract(
    archive: Path, dest: Path, route: str, budgets: Budgets | None = None
) -> str:
    """Expand a detected installer/disk-image ``route`` with the first recipe that can read it;
    returns that recipe's runner name.

    A recipe that cannot read the input (a CLI exiting non-zero — 7z/unar on classic HFS — or the
    HFS worker finding no volume) falls through to the next; its staging tree is already discarded.
    A timeout, a corrupt catalog or a bomb/budget stop ends it. Raises ``_ContainerToolMissing`` when
    NO capable CLI is installed, ``_ContainerFailed`` when every present one failed — the caller
    turns either into a flagged note (never a crash).
    """
    recipes = _recipes_for(route)
    failures: list[str] = []
    for tools, runner in recipes:
        if not all(shutil.which(t) is not None for t in tools):
            continue
        run = functools.partial(_x_hfs, budgets=budgets) if runner is _x_hfs else runner
        try:
            _staged_extract(archive, dest, run, budgets)
            return runner.__name__
        except subprocess.CalledProcessError as exc:
            failures.append(f"{runner.__name__}: exit {exc.returncode}")
        except _RecipeUnsupported as exc:
            failures.append(f"{runner.__name__}: {exc}")
    if failures:
        raise _ContainerFailed("; ".join(failures))
    wanted = tuple(dict.fromkeys(t for tools, _ in recipes for t in tools))
    raise _ContainerToolMissing(route, wanted)


def _classify(archive: Path) -> str | None:
    """Route ``archive`` to an extraction family, or None if it is not a wrapper we expand.

    Order matters:
      * a real ZIP (strong EOCD signature), Mac archive, or single-member gz/bz2/xz is taken first;
      * DISK-IMAGE magic is probed BEFORE the tar check — an ISO-9660 image has a zeroed 32 KiB
        "system area", which ``tarfile.is_tarfile`` falsely accepts as an empty tar (0 members),
        so the tar test cannot be trusted ahead of the disk-image magic;
      * the INSTALLER probe (a needle scan) runs LAST, after the tar test — an installer is a PE or
        MSCF cab, never a tar, so a real tar that merely BUNDLES an installer stays a tar.
    A plain executable / data blob returns None so it flows on to the binary deep-readers untouched.
    """
    if zipfile.is_zipfile(archive):
        return "stdlib"
    if (
        _disk_image_kind(archive) == "rawcd"
    ):  # strong 12-byte sync — ahead of the weak MacBinary test
        return "disk-image:rawcd"
    if _is_mac_archive(archive):
        return "mac"
    if _single_member_opener(archive) is not None:
        return "single"
    dk = _disk_image_kind(archive)
    if dk is not None:
        return f"disk-image:{dk}"
    if tarfile.is_tarfile(archive):  # also matches .tar.gz/.tgz/.tar.bz2/.tar.xz
        return "stdlib"
    ik = _installer_kind(archive)
    if ik is not None:
        return f"installer:{ik}"
    return None


def _container_missing_flag(target: str, name: str, exc: _ContainerToolMissing) -> Finding:
    """A single low-confidence note for a container detected-but-not-extracted (no capable CLI)."""
    cat, _, sub = exc.kind.partition(":")
    tools = ", ".join(exc.tools)
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"{cat} {name} not extracted: no capable tool installed",
        detail={
            "target": name,
            "status": "flagged",
            "container": exc.kind,
            "tool": f"one of: {tools}",
            "reason": (
                f"{sub} {cat} detected by magic — install one of [{tools}] to reach the payload"
            ),
        },
        evidence=f"unpack: detected {exc.kind} by magic; no extractor CLI present",
        source_tool="unpack (container seam)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def _bomb_flag(target: str, name: str, route: str, reason: str) -> Finding:
    """A single note for a wrapper refused by the decompression-bomb caps (extraction aborted)."""
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"{route} {name} not extracted: decompression-bomb guard tripped",
        detail={
            "target": name,
            "status": "flagged",
            "container": route,
            "reason": f"refused by unpack size/entry/ratio caps: {reason}",
            "bomb_guard": True,
        },
        evidence=f"unpack: decompression-bomb guard — {reason}",
        source_tool="unpack (bomb guard)",
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _budget_flag(target: str, name: str, route: str, reason: str) -> Finding:
    """A single note for an archive left unexpanded because the JOB's shared unpack allowance ran
    out. Distinct from ``_bomb_flag``: the archive itself is fine, the job has simply spent its
    budget — so the KB says so instead of looking complete."""
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"{route} {name} not extracted: job unpack budget exhausted",
        detail={
            "target": name,
            "status": "flagged",
            "container": route,
            "reason": (
                f"the job's cumulative unpack allowance is spent ({reason}) — this container was "
                "NOT expanded and its content is NOT analysed; raise budgets.max_unpack_bytes / "
                "max_unpack_entries to go deeper"
            ),
            "unpack_budget_exhausted": True,
        },
        evidence=f"unpack: job unpack budget exhausted — {reason}",
        source_tool="unpack (job budget)",
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _container_failed_flag(target: str, name: str, route: str, reason: str) -> Finding:
    """A single low-confidence note for a container whose (present) extractor CLI failed/timed out."""
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"{route} {name} not extracted: extractor failed",
        detail={
            "target": name,
            "status": "flagged",
            "container": route,
            "reason": f"extractor failed or timed out: {reason}",
        },
        evidence=f"unpack: {route} extractor error",
        source_tool="unpack (container seam)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def _extract_failed_flag(target: str, name: str, route: str, reason: str) -> Finding:
    """A single low-confidence note for a stdlib extraction that errored (corrupt/truncated archive,
    short read, disk-full, EACCES). The partial ``.unpacked`` tree has been discarded — flagged, not
    silently treated as a complete extraction."""
    return Finding(
        kind="re-deep-read",
        layer=Layer.HOST,
        summary=f"{name} not extracted: archive read/extraction failed",
        detail={
            "target": name,
            "status": "flagged",
            "container": route,
            "reason": f"extraction failed (partial tree discarded): {reason}",
        },
        evidence=f"unpack: {route} extraction error",
        source_tool="unpack (stdlib)",
        confidence=Confidence.LOW,
        target_path=target,
    )


@register_tool(
    name="unpack",
    phases=(1, 3),
    handles_ext=(
        ".zip",
        ".tar",
        ".tar.gz",
        ".tgz",
        ".gz",
        ".bz2",
        ".xz",
        ".sit",
        ".sitx",
        ".hqx",
        # installer executables (magic still decides — a bare .exe with no signature is not expanded)
        ".exe",
        ".cab",
        ".sea",
        ".msi",
        ".hdr",
        # disk images (magic-driven; ext is a secondary hint)
        ".dmg",
        ".iso",
        ".toast",
        ".img",
        ".hfs",
        ".cdr",
        ".bin",  # only a raw-sector CD dump (sync pattern) is expanded; other .bin pass through
    ),
    handles_mime=(
        "application/zip",
        "application/x-tar",
        "application/gzip",
        "application/x-stuffit",
        "application/x-dosexec",
        "application/vnd.ms-cab-compressed",
        "application/x-msi",
        "application/x-iso9660-image",
        "application/x-apple-diskimage",
    ),
    description=(
        "Extract an archive, installer (InstallShield/NSIS/Inno/Wise/VISE) or disk image "
        "(dmg/iso/toast/img/hfs/cdr, raw CD .bin) — stdlib + unar/7z/innoextract/cabextract — and build the tree."
    ),
)
def unpack(target: str, context: IntakeReport) -> list[Finding]:
    """Extract ``target`` (an archive/installer/disk-image path) alongside itself and report the tree.

    Returns one ``tree`` finding summarizing the extracted members plus one ``fork-carrier`` finding
    per resource-fork/disk-image member detected (so they are NOT silently flattened). A file that is
    NOT an expandable wrapper (a plain executable / data blob) returns ``[]`` so it flows on to the
    binary deep-readers untouched. A Mac archive with no ``unar`` — or an installer/disk-image with no
    capable CLI, or a present CLI that fails — degrades to a flagged note (never crashes).
    """
    archive = Path(target)
    route = _classify(archive)
    if route is None:
        # Not a wrapper we expand (plain PE/ELF, data blob, unrecognized bytes). Leave it for the
        # binary deep-readers (Ghidra/content-scan) — do NOT create an empty .unpacked dir.
        return []
    # ONE cumulative allowance for the whole job, carried on the KB (``kb.budgets``): every
    # extraction draws it down instead of re-arming the per-archive caps from scratch.
    budgets = context.budgets
    if budgets.unpack_exhausted:
        # Already spent earlier in this job — do not start another extraction, say so.
        return [_budget_flag(target, archive.name, route, "allowance spent earlier in this job")]
    dest = archive.parent / f"{archive.name}.unpacked"
    dest.mkdir(parents=True, exist_ok=True)
    extractor = ""
    try:
        if route in ("stdlib", "mac", "single"):
            _extract(archive, dest, budgets)
        else:
            extractor = _container_extract(archive, dest, route, budgets)
    except _JobUnpackBudgetExhausted as exc:
        # The archive fits the per-archive caps; the JOB's allowance is what ran out. Discard the
        # partial tree and flag it — the caller (``_recursively_unpack``) stops on
        # ``budgets.unpack_exhausted`` rather than flagging every remaining archive as a bomb.
        _log.warning("unpack: job unpack budget exhausted on %s (%s): %s", archive.name, route, exc)
        shutil.rmtree(dest, ignore_errors=True)
        return [_budget_flag(target, archive.name, route, exc.reason)]
    except _DecompressionBomb as exc:
        # A bomb (huge declared/extracted size, inode flood, or extreme ratio). Discard whatever
        # partial tree exists so the recursion doesn't treat a half-written .unpacked as complete,
        # and flag it — never a crash.
        _log.warning(
            "unpack: decompression-bomb guard tripped on %s (%s): %s", archive.name, route, exc
        )
        shutil.rmtree(dest, ignore_errors=True)
        return [_bomb_flag(target, archive.name, route, exc.reason)]
    except FileNotFoundError:
        # Mac archive but ``unar`` absent — the classic_mac .sit/.hqx unpack gap. Flag, don't crash.
        _log.warning(
            "unpack: unar (The Unarchiver CLI) not installed — %s (%s) left unexpanded",
            archive.name,
            route,
        )
        return [
            _mac_unpack_flag(
                target,
                archive.name,
                "unar (The Unarchiver CLI) not installed",
                "StuffIt/BinHex/MacBinary carrier — install unar to expand fork-preserving",
            )
        ]
    except _ContainerToolMissing as exc:
        # Installer/disk-image detected by magic, but NO capable extractor CLI is installed. Flag it
        # (with what to install to reach the payload) instead of aborting the static pass.
        _log.warning("unpack: no capable extractor CLI for %s (%s): %s", archive.name, route, exc)
        with contextlib.suppress(OSError):
            dest.rmdir()  # nothing was extracted: no empty dest for the recursion to count
        return [_container_missing_flag(target, archive.name, exc)]
    except _ContainerFailed as exc:
        # Every recipe failed, or the filesystem is corrupt. Nothing was promoted.
        _log.warning("unpack: extraction failed on %s (%s): %s", archive.name, route, exc)
        with contextlib.suppress(OSError):
            dest.rmdir()
        return [_container_failed_flag(target, archive.name, route, str(exc))]
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        # A present CLI FAILED on this input (corrupt/unsupported/timeout). The never-crash contract
        # still holds: degrade to a flagged note instead of aborting the static pass.
        _log.warning("unpack: extractor failed on %s (%s): %s", archive.name, route, exc)
        with contextlib.suppress(OSError):
            dest.rmdir()
        if route.startswith(("installer:", "disk-image:")):
            return [_container_failed_flag(target, archive.name, route, str(exc))]
        return [
            _mac_unpack_flag(
                target,
                archive.name,
                f"unar failed to expand this archive: {exc}",
                "corrupt or unsupported Mac archive — manual expansion needed",
            )
        ]
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError) as exc:
        # An extraction-TIME failure from the stdlib path (corrupt/truncated zip-tar, short read,
        # disk-full, EACCES) — previously UNCAUGHT: it crashed the static pass, or left a HALF-written
        # ``.unpacked`` that the graph builder / a later pass treats as a COMPLETE extraction. Discard the
        # partial tree (like the bomb guard) and degrade to a flagged note. (FileNotFoundError — the
        # unar-absent case — is an OSError subclass but handled by its own clause above, which wins.)
        _log.warning("unpack: extraction failed on %s (%s): %s", archive.name, route, exc)
        shutil.rmtree(dest, ignore_errors=True)
        return [_extract_failed_flag(target, archive.name, route, str(exc))]

    findings: list[Finding] = []
    member_count = 0
    member_bytes = 0
    fork_carriers: list[tuple[str, bool]] = []  # (rel, is_macosx_cruft)
    # Sidecars generated from a real HFS volume — by this run, or by a nested image's run (its tree
    # carries the catalog dump; a re-walk of an outer archive passes through it) — are the volume's
    # own forks + FinderInfo: never cruft, and reported as ONE carrier finding (a disc holds
    # thousands of them).
    generated = extractor in _MAC_FS_RUNNERS
    hfs_trees: list[str] = []
    sidecars = forks = 0  # generated sidecars / those carrying a real resource fork
    fork_sound: list[str] = []  # files whose only content is 'snd ' resources (empty data fork)

    for root, _dirs, files in os.walk(dest):  # top-down: a tree's root is seen before its files
        if _hfs.CATALOG_NAME in files:
            hfs_trees.append(root)
        in_hfs_tree = generated or any(root == t or root.startswith(t + os.sep) for t in hfs_trees)
        for fname in files:
            member_count += 1
            fpath = Path(root) / fname
            rel = fpath.relative_to(dest).as_posix()
            if not fpath.is_symlink():
                with contextlib.suppress(OSError):
                    member_bytes += fpath.stat().st_size
            if in_hfs_tree and fname.startswith(_APPLEDOUBLE_PREFIX):
                sidecars += 1
                if _appledouble_rsrc_len(fpath):
                    forks += 1
                    if _sound_only_in_fork(fpath):
                        fork_sound.append(rel[: -len(fname)] + fname[2:])
            elif fname.startswith(_APPLEDOUBLE_PREFIX) or fpath.suffix.lower() in _DISK_IMAGE_EXTS:
                fork_carriers.append((rel, _is_macosx_cruft(fpath, rel)))

    # Charge what this extraction actually produced against the job allowance (the walk above is
    # the measurement — no second pass over the tree).
    _charge(budgets, archive, nbytes=member_bytes, entries=member_count)

    _log.info(
        "unpack: %s (%s) → %d member(s), %d fork-carrier(s)",
        archive.name,
        route,
        member_count,
        len(fork_carriers),
    )
    # Truthful provenance in the tree finding: stdlib for zip/tar, else the container seam.
    src_tool = (
        "unpack (stdlib zipfile/tarfile)"
        if route in ("stdlib", "mac", "single")
        else f"unpack (container seam: {route})"
    )

    detail: dict[str, object] = {
        "dest": str(dest),
        "members": member_count,
        "sha256": _sha256(archive),
        "container": route,
    }
    if extractor:
        detail["extractor"] = extractor
    if sidecars:
        detail["sidecars"] = sidecars
    catalog = dest / _hfs.CATALOG_NAME
    if extractor == "_x_hfs" and catalog.is_file():
        # The raw catalog (files AND folders, Finder metadata) the extraction could not put on disk.
        with contextlib.suppress(OSError, ValueError):
            dump = json.loads(catalog.read_text(encoding="utf-8"))
            detail["hfs_catalog"] = str(catalog)
            detail["filesystem"] = dump["filesystem"]
            detail["volume_notes"] = dump["notes"][:20]
        if _iso9660_view(archive):
            detail["other_views"] = ["iso9660 (hybrid disc; the HFS view was extracted)"]
    findings.append(
        Finding(
            kind="tree",
            layer=Layer.GUEST,
            summary=f"unpacked {archive.name}: {member_count} member(s)",
            detail=detail,
            evidence=f"extracted {archive.name} to {dest.name}/",
            source_tool=src_tool,
            target_path=target,
        )
    )
    if forks:
        # Only a REAL resource fork is classic-Mac evidence; FinderInfo alone is written by modern
        # macOS too (an HFS+ disc of OS X content carries type/creator and no forks).
        findings.append(
            Finding(
                kind="fork-carrier",
                layer=Layer.HOST,
                summary=(
                    f"{forks} resource fork(s) as AppleDouble ._ sidecars from Mac volume(s) in "
                    f"{archive.name} ({sidecars} sidecar(s) in all)"
                ),
                detail={
                    "path": str(dest),
                    "sidecars": sidecars,
                    "forks": forks,
                    "macosx_cruft": False,
                },
                evidence="generated from the HFS catalog by unpack — do not flatten",
                source_tool=src_tool,
                target_path=target,
            )
        )

    if fork_sound:
        findings.append(
            Finding(
                kind="packaging",
                layer=Layer.GUEST,
                summary=(
                    f"{len(fork_sound)} file(s) on Mac volume(s) in {archive.name} hold their audio "
                    "ONLY as 'snd ' resources in the resource fork (empty data fork) — a data-fork-"
                    "only copy loses all of it"
                ),
                detail={
                    "path": str(dest),
                    "sound_only_in_fork": len(fork_sound),
                    "sample": fork_sound[:5],
                },
                evidence="'snd ' resource type in the generated AppleDouble sidecar; 0-byte data fork",
                source_tool=src_tool,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )

    for carrier, is_cruft in fork_carriers:
        kind = (
            "macosx-zip-cruft (FinderInfo-only ._ sidecar)"
            if is_cruft
            else "resource-fork / disk-image carrier"
        )
        evidence = (
            "modern-macOS ZIP artefact (__MACOSX/ or empty-resource-fork ._ sidecar) — recorded, "
            "NOT classic-Mac platform evidence"
            if is_cruft
            else "AppleDouble sidecar or disk-image extension — do not flatten (DESIGN §9.1)"
        )
        findings.append(
            Finding(
                kind="fork-carrier",
                layer=Layer.HOST,
                summary=f"{kind}: {carrier}",
                # ``macosx_cruft`` lets the classic-Mac platform heuristic (graph._classic_mac_evidence)
                # skip modern-zip sidecars instead of forcing a mac-os-9 base VM on a non-Mac work.
                detail={"path": carrier, "macosx_cruft": is_cruft},
                evidence=evidence,
                source_tool=src_tool,
                target_path=carrier,
            )
        )

    return findings
