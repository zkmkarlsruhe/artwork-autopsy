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
  * DISK IMAGES — ``.dmg`` / ``.iso`` / ``.toast`` / ``.img`` / ``.hfs`` (ISO-9660 ``CD001``, DMG
    ``koly``, HFS/HFS+ signatures, Apple Partition Map), expanded via ``7z`` / ``unar`` / ``dmg2img``.

Every shell extractor is OPTIONAL: availability is probed at runtime with ``shutil.which`` and a
missing (or failing) tool DEGRADES to a flagged ``re-deep-read`` note — the pipeline never crashes
(charter). AppleDouble ``._*`` sidecars and disk-image members are still flagged as fork-carriers
(DESIGN §9.1) so nothing is silently flattened; the extraction is confined to the workspace.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import logging
import lzma
import os
import shutil
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_log = logging.getLogger(__name__)

#: AppleDouble resource-fork sidecar prefix (DESIGN §9.1 — never flatten these away).
_APPLEDOUBLE_PREFIX = "._"
#: Disk-image extensions worth treating as images, not flattening (DESIGN §9.1, partial).
_DISK_IMAGE_EXTS = (".dmg", ".img", ".hfs", ".iso", ".toast")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract(archive: Path, dest: Path) -> None:
    """Extract ``archive`` into ``dest`` using the stdlib (zip / tar family).

    Uses ``filter='data'`` on tar to refuse path-traversal members (the original is never
    altered, and we don't let an archive write outside the workspace).
    """
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
        return
    if tarfile.is_tarfile(archive):  # also matches .tar.gz/.tgz/.tar.bz2/.tar.xz
        with tarfile.open(archive) as tf:
            tf.extractall(dest, filter="data")
        return
    # Mac archives (StuffIt .sit/.sitx, BinHex .hqx, MacBinary .bin): the stdlib CANNOT open these,
    # and they carry RESOURCE FORKS that must survive (DESIGN §9.1). ``unar`` (The Unarchiver CLI) is
    # the fork-preserving expander the classic_mac env_recipe names — use it when present, else raise
    # a precise "needs unar" error the caller turns into a flagged note (never a crash).
    if _is_mac_archive(archive):
        _unar_extract(archive, dest)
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
        with opener(archive, "rb") as src, (dest / out_name).open("wb") as out:
            shutil.copyfileobj(src, out)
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
# EXTRACTION BRIDGE #2 — disk images (.dmg/.iso/.toast/.img/.hfs)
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
    if len(iso_region) >= 6 and iso_region[1:6] == b"CD001":  # ISO-9660 (also many .img/.toast)
        return "iso"
    if len(head) >= 1026:
        sig = head[1024:1026]
        if sig == b"BD":  # HFS
            return "hfs"
        if sig in (b"H+", b"HX"):  # HFS+ / HFSX
            return "hfsplus"
    if head[:2] == b"ER" and ext in _DISK_IMAGE_EXTS:  # Apple Partition Map (weak — ext-gated)
        return "apm"
    if ext in _DISK_IMAGE_EXTS:  # ext fallback: let 7z/unar sniff the actual filesystem
        return "iso"
    return None


#: Timeout for any container extractor (a hostile/huge installer or image must never hang).
_CONTAINER_TIMEOUT = 600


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
}
_DISK_IMAGE_RECIPES: dict[str, tuple[_Recipe, ...]] = {
    "iso": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "dmg": ((("7z",), _x_7z), (("unar",), _x_unar), (("dmg2img", "7z"), _x_dmg2img_7z)),
    "hfs": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "hfsplus": ((("7z",), _x_7z), (("unar",), _x_unar)),
    "apm": ((("7z",), _x_7z), (("unar",), _x_unar)),
}


def _recipes_for(route: str) -> tuple[_Recipe, ...]:
    cat, _, sub = route.partition(":")
    if cat == "installer":
        return _INSTALLER_RECIPES.get(sub, (((("7z",), _x_7z)),))
    return _DISK_IMAGE_RECIPES.get(sub, ((("7z",), _x_7z), (("unar",), _x_unar)))


def _container_extract(archive: Path, dest: Path, route: str) -> None:
    """Expand a detected installer/disk-image ``route`` with the first available recipe.

    Raises ``_ContainerToolMissing`` when NO capable CLI is installed; propagates
    ``CalledProcessError``/``TimeoutExpired`` when a present CLI fails — the caller turns either into
    a flagged note (never a crash).
    """
    recipes = _recipes_for(route)
    for tools, runner in recipes:
        if all(shutil.which(t) is not None for t in tools):
            dest.mkdir(parents=True, exist_ok=True)
            runner(archive, dest)
            return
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
        "(dmg/iso/toast/img/hfs) — stdlib + unar/7z/innoextract/cabextract — and build the tree."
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
    dest = archive.parent / f"{archive.name}.unpacked"
    dest.mkdir(parents=True, exist_ok=True)
    try:
        if route in ("stdlib", "mac", "single"):
            _extract(archive, dest)
        else:
            _container_extract(archive, dest, route)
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
        return [_container_missing_flag(target, archive.name, exc)]
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        # A present CLI FAILED on this input (corrupt/unsupported/timeout). The never-crash contract
        # still holds: degrade to a flagged note instead of aborting the static pass.
        _log.warning("unpack: extractor failed on %s (%s): %s", archive.name, route, exc)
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

    findings: list[Finding] = []
    member_count = 0
    fork_carriers: list[str] = []

    for root, _dirs, files in os.walk(dest):
        for fname in files:
            member_count += 1
            fpath = Path(root) / fname
            rel = fpath.relative_to(dest).as_posix()
            if fname.startswith(_APPLEDOUBLE_PREFIX) or fpath.suffix.lower() in _DISK_IMAGE_EXTS:
                fork_carriers.append(rel)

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

    findings.append(
        Finding(
            kind="tree",
            layer=Layer.GUEST,
            summary=f"unpacked {archive.name}: {member_count} member(s)",
            detail={
                "dest": str(dest),
                "members": member_count,
                "sha256": _sha256(archive),
                "container": route,
            },
            evidence=f"extracted {archive.name} to {dest.name}/",
            source_tool=src_tool,
            target_path=target,
        )
    )

    for carrier in fork_carriers:
        findings.append(
            Finding(
                kind="fork-carrier",
                layer=Layer.HOST,
                summary=f"resource-fork / disk-image carrier: {carrier}",
                detail={"path": carrier},
                evidence="AppleDouble sidecar or disk-image extension — do not flatten (DESIGN §9.1)",
                source_tool=src_tool,
                target_path=carrier,
            )
        )

    return findings
