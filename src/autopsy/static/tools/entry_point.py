"""Static tool: ``entry_point`` — THE deterministic, AUTHORITATIVE entry-point resolver.

DESIGN §3 / Part B #2: **deterministic OWNS the entry point.** A header/manifest parse wins;
the LLM is a fallback + intent-disambiguator only, and a contradicting header is a HARD override.
This tool is the machine-readable half of that rule — it reads the launch file from the most
authoritative source available and stamps the result with ``Authority.DETERMINISTIC`` whenever it
comes from a real manifest/header, ``Authority.LLM_FALLBACK`` only when nothing better than a
top-level/largest-executable *guess* exists (so the LLM is genuinely eligible to step in).

Precedence (highest authority first — DESIGN §4 ``entry_point`` row):
  1. ``autorun.inf``  ``open=`` / ``shellexecute=``           (Windows CD-ROM autostart)
  2. PE ``AddressOfEntryPoint`` (via ``LIEF``)                (the launcher is a Windows binary)
  3. ELF ``e_entry``                                          (a Linux/Unix executable)
  4. JAR ``Main-Class`` in ``META-INF/MANIFEST.MF``           (a Java application)
  5. ``package.json`` ``main``                                (a Node/Electron app)
  6. ``.desktop`` ``Exec=``                                   (a Linux desktop launcher)
  7. fallback: the top-level / largest executable             (a heuristic GUESS — llm-fallback)

The tool walks the unpacked workspace (the ``unpack`` tool's ``<archive>.unpacked/`` dir if it
exists, else ``target`` treated as the workspace root) and emits exactly ONE ``entry-point``
``Finding`` carrying the resolved ``EntryPoint`` in ``detail['entry_point']`` (the domain folds it
into ``IntakeReport.entry_point``; see how ``phase1_static`` / ``_apply_entry_point`` consume it).
``layer = Layer.GUEST`` — the entry point is the guest-layer launch question (DESIGN §1B).

Parse, never execute (DESIGN §2.2 / §4): every source here is read as bytes/text; the artwork and
its installers are NEVER run.
"""

from __future__ import annotations

import configparser
import contextvars
import json
import struct
import zipfile
from pathlib import Path
from typing import Literal

from autopsy.domain.graph import is_cruft_member
from autopsy.domain.model import (
    Authority,
    Confidence,
    EntryPoint,
    Finding,
    IntakeReport,
    Layer,
)
from autopsy.domain.scoping import is_library_artifact_name, is_vendored_artifact
from autopsy.static.registry import register_tool
from autopsy.static.tools.java_fingerprint import jar_self_declared_library

_TOOL = "entry_point (header/manifest parse)"

#: Executable extensions used by the last-resort largest-executable heuristic.
_EXEC_EXTS = (".exe", ".app", ".bat", ".cmd", ".com", ".jar", ".sh", ".bin", ".run")

# PE / ELF magic bytes (we never need a full parse just to recognise the format).
_PE_MAGIC = b"MZ"
_ELF_MAGIC = b"\x7fELF"

# Director / Flash content magic + extensions (a bare movie/cast IS the entry when no projector
# .exe/.app wraps it — those are caught earlier by _from_pe/_from_mac_app).
_DIRECTOR_MAGIC = (b"RIFX", b"XFIR")
_DIRECTOR_EXTS = (".dcr", ".dxr", ".dir", ".cxt", ".cst")
_FLASH_MAGIC = (b"FWS", b"CWS", b"ZWS")


def _workspace_root(target: str) -> Path:
    """Resolve the directory to scan.

    ``target`` may be the archive path (so the unpacked tree lives next to it as
    ``<name>.unpacked/``, matching the ``unpack`` tool) or already a directory.
    """
    p = Path(target)
    if p.is_dir():
        return p
    unpacked = p.parent / f"{p.name}.unpacked"
    if unpacked.is_dir():
        return unpacked
    return p.parent if p.parent.exists() else p


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


#: Roots the entry-point search must NOT descend into — the bundle's OPAQUE dependency subtrees (a
#: bundled runtime/installer). Set per-call by ``entry_point`` so a demo applet INSIDE a bundled JRE
#: (a Java-bundled work's ``SunSphereMRJ.jar`` in the MRJ tree) is never elected as the artwork's entry. A
#: ContextVar keeps the single ``_files`` choke point the ONE place this is enforced, so every
#: resolver honours it without threading the exclusion through each signature.
_EXCLUDE_ROOTS: contextvars.ContextVar[tuple[str, ...]] = contextvars.ContextVar(
    "entry_point_exclude_roots", default=()
)


def _under_excluded(rel: str) -> bool:
    roots = _EXCLUDE_ROOTS.get()
    # A file whose OWN ``.unpacked`` extraction is an excluded installer subtree is that installer's
    # SOURCE executable — the same redistributable, never the artwork. Exclude it too, so the resolver
    # doesn't elect the raw ``Shockwave_Installer_Full….exe`` once its ``.exe.unpacked/`` tree is opaque
    # (the wrapped-director installer-trap: excluding the tree alone left the .exe beside it electable).
    if (rel + ".unpacked") in roots:
        return True
    return any(rel == r or rel.startswith(r + "/") for r in roots)


def _files(root: Path, pred=None) -> list[Path]:
    """All non-cruft, non-OPAQUE-subtree files under ``root``, shallowest-first.

    Filters through :func:`autopsy.domain.graph.is_cruft_member` — the SAME filter the member scan
    uses — so OS junk and our own ``analysis/`` output (persisted decompile trees, a prior run's
    report.html) never become entry-point candidates; and through ``_EXCLUDE_ROOTS`` so a file inside
    a bundled-runtime/installer subtree (``autopsy.domain.scoping``) is never a candidate either.
    """
    return sorted(
        (
            f
            for f in root.rglob("*")
            if f.is_file()
            and not is_cruft_member(rel := _rel(root, f))
            and not _under_excluded(rel)
            and not is_vendored_artifact(rel)
            and (pred is None or pred(f))
        ),
        key=lambda f: (len(f.relative_to(root).parts), f.as_posix().lower()),
    )


def _find_one(root: Path, name: str) -> Path | None:
    """First file named ``name`` (case-insensitive), shallowest-first."""
    matches = _files(root, lambda f: f.name.lower() == name.lower())
    return matches[0] if matches else None


# ---------------------------------------------------------------------------
# Per-source resolvers — each returns an EntryPoint or None (deterministic only)
# ---------------------------------------------------------------------------


def _from_autorun_inf(root: Path) -> EntryPoint | None:
    """``autorun.inf`` ``open=`` / ``shellexecute=`` — Windows CD-ROM autostart (highest authority)."""
    inf = _find_one(root, "autorun.inf")
    if inf is None:
        return None
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(inf.read_text(encoding="utf-8", errors="replace"))
    except (configparser.Error, OSError):
        return None
    for section in parser.sections():
        if section.lower() != "autorun":
            continue
        for key in ("open", "shellexecute"):
            if parser.has_option(section, key):
                raw = parser.get(section, key).strip().strip('"')
                if not raw:
                    continue
                launch = raw.split()[0]  # drop trailing CLI args
                return EntryPoint(
                    path=launch.replace("\\", "/"),
                    kind="windows-autorun",
                    authority=Authority.DETERMINISTIC,
                    evidence=f"autorun.inf [{section}] {key}={raw}",
                    confidence=Confidence.HIGH,
                )
    return None


def _from_pe(root: Path) -> EntryPoint | None:
    """First PE binary with a valid ``AddressOfEntryPoint`` (via ``LIEF``)."""
    try:
        import lief  # declared dependency
    except ImportError:
        return None
    lief.logging.disable()  # LIEF's per-parse stderr warnings are noise here

    from autopsy.static.tools.unpack import installer_kind

    def _pe_entry(cand: Path, *, installer: bool) -> EntryPoint | None:
        try:
            if cand.read_bytes()[:2] != _PE_MAGIC:
                return None
            pe = lief.PE.parse(str(cand))
        except Exception:  # OSError + LIEF's varied parse errors on a malformed PE
            return None
        if pe is None:
            return None
        opt = getattr(pe, "optional_header", None)
        if opt is None:
            return None
        aoe = opt.addressof_entrypoint
        subval = int(opt.subsystem)
        kind = "windows-gui" if subval == 2 else "windows-exe"  # subsystem 2=GUI, 3=console
        note = " (self-installing — no plain projector present)" if installer else ""
        return EntryPoint(
            path=_rel(root, cand),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"PE AddressOfEntryPoint=0x{aoe:x}; subsystem={subval}{note}",
            confidence=Confidence.HIGH,
        )

    # TWO passes: a NON-installer PE (a plain projector .exe) wins over a bundled RUNTIME installer
    # sitting next to the artwork (a bundled Director projector: the projector .exe beats Shockwave_Installer_Full.exe). But
    # an installer is NOT excluded per se — some artworks ship AS a self-installing package (a
    # Python-packed installer IS the work), so if the only launchable PE is an installer, keep it.
    candidates = list(_files(root, lambda f: f.suffix.lower() == ".exe"))
    deferred_installers: list[Path] = []
    for cand in candidates:
        if installer_kind(cand) is not None:
            deferred_installers.append(cand)
            continue
        ep = _pe_entry(cand, installer=False)
        if ep is not None:
            return ep
    for cand in deferred_installers:  # only reached when NO plain projector exists
        ep = _pe_entry(cand, installer=True)
        if ep is not None:
            return ep
    return None


def _from_elf(root: Path) -> EntryPoint | None:
    """First ELF executable with a non-zero ``e_entry`` (parsed from the header directly)."""
    for cand in _files(root):
        try:
            data = cand.read_bytes()[:32]
        except OSError:
            continue
        if data[:4] != _ELF_MAGIC or len(data) < 32:
            continue
        is_64 = data[4] == 2  # EI_CLASS: 1=32-bit, 2=64-bit
        little = data[5] == 1  # EI_DATA: 1=LE, 2=BE
        e_type = int.from_bytes(data[16:18], "little" if little else "big")
        # e_entry: 8 bytes @ 0x18 (ELF64) / 4 bytes @ 0x18 (ELF32).
        order: Literal["little", "big"] = "little" if little else "big"
        e_entry = (
            int.from_bytes(data[24:32], order) if is_64 else int.from_bytes(data[24:28], order)
        )
        if e_entry == 0:
            continue
        # e_type 2 = ET_EXEC, 3 = ET_DYN (PIE executables); both are launchable.
        kind = "elf-executable" if e_type == 2 else "elf-pie" if e_type == 3 else "elf"
        return EntryPoint(
            path=_rel(root, cand),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"ELF e_entry=0x{e_entry:x} (e_type={e_type})",
            confidence=Confidence.HIGH,
        )
    return None


def _is_library_jar(cand: Path) -> bool:
    """Whether ``cand`` is a THIRD-PARTY LIBRARY by the shared CONTENT commodity signal (a self-declared
    Maven coordinate / vendor manifest — :func:`jar_self_declared_library`). Position-INDEPENDENT: it
    holds even when the picker scans a jar out of its ``lib/`` context (the per-member static pass, where
    ``byte-buddy-1.15.11.jar`` is seen with no ``lib/`` ancestor). This is the signal system deciding
    library-vs-artwork, not a filename or path guess — so an identified library is NEVER the work's entry."""
    return jar_self_declared_library(str(cand))


def _from_jar(root: Path) -> EntryPoint | None:
    """JAR ``Main-Class`` from ``META-INF/MANIFEST.MF``.

    TWO passes: an AUTHORED jar wins over a bundled third-party LIBRARY jar. A library is identified by
    the shared CONTENT commodity signal (``_is_library_jar``: self-declared Maven coordinate / vendor
    manifest) — so a lib is deferred no matter WHERE it sits (a versioned jar in ``lib/`` OR a loose
    byte-buddy / agent jar at the bundle root that DOES carry a runnable Main-Class) and is never elected
    over the artist's own ``Work.jar``. ``is_library_artifact_name`` stays as a filename fallback for a
    bare lib with no coordinate (antlr). A library jar is still kept as a last resort (a work delivered
    AS a single runnable versioned jar must not be dropped)."""

    def _jar_entry(cand: Path) -> EntryPoint | None:
        try:
            with zipfile.ZipFile(cand) as zf:
                try:
                    manifest = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                    main_class = _manifest_main_class(manifest)
                except KeyError:
                    main_class = None
                if main_class:
                    return EntryPoint(
                        path=_rel(root, cand),
                        kind="jar",
                        authority=Authority.DETERMINISTIC,
                        evidence=f"META-INF/MANIFEST.MF Main-Class: {main_class}",
                        confidence=Confidence.HIGH,
                    )
                # No manifest Main-Class (a JDK-1.x jar run as `java -cp x.jar Klass`, an applet-era
                # bundle). Resolve deterministically from the bytecode: the class that declares a
                # `public static void main(String[])`. Unambiguous when exactly one exists; a class
                # whose name matches the jar basename (launcher.jar -> launcher) wins any tie.
                mains = _jar_main_classes(zf)
        except (zipfile.BadZipFile, OSError):
            return None
        if not mains:
            return None
        stem = cand.stem.lower()
        chosen = next((m for m in mains if m.split(".")[-1].lower() == stem), None)
        confident = chosen is not None or len(mains) == 1
        chosen = chosen or sorted(mains)[0]
        return EntryPoint(
            path=_rel(root, cand),
            kind="jar",
            authority=Authority.DETERMINISTIC,
            evidence=f"bytecode main(String[]) in {chosen} (no manifest Main-Class)",
            confidence=Confidence.HIGH if confident else Confidence.MEDIUM,
        )

    deferred_libs: list[Path] = []
    for cand in _files(root, lambda f: f.suffix.lower() == ".jar"):
        if _is_library_jar(cand):
            # A jar that SELF-DECLARES a third-party identity (foreign Maven coordinate / vendor manifest)
            # is definitively NOT the work — dropped entirely, never elected even as a last resort. This
            # is what stops a bundled byte-buddy/agent jar (which carries its own runnable Main-Class) from
            # becoming the entry when the artist's jpackage app jar has NO Main-Class (its main class lives
            # in bin/<Name>.cfg) — resolution then falls through to the bin/ launcher, which is correct.
            continue
        if is_library_artifact_name(cand.name):
            # NAME-only deferral: a bare version-named jar with no content self-declaration MIGHT be the
            # work delivered as a single runnable jar — kept as a last resort, below.
            deferred_libs.append(cand)
            continue
        ep = _jar_entry(cand)
        if ep is not None:
            return ep
    for cand in deferred_libs:  # only reached when NO authored (non-library) runnable jar exists
        ep = _jar_entry(cand)
        if ep is not None:
            return ep
    return None


def _class_declares_main(data: bytes) -> bool:
    """True if this ``.class`` bytecode declares ``public static void main(String[])`` — parsed from
    the constant pool + method table (access flags + name/descriptor), not a byte-grep, so a class
    that merely references the descriptor is not a false hit. Malformed input → False."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return False
    try:
        off = 8
        (cp_count,) = struct.unpack_from(">H", data, off)
        off += 2
        utf8: dict[int, bytes] = {}
        i = 1
        while i < cp_count:
            tag = data[off]
            off += 1
            if tag == 1:  # Utf8
                (ln,) = struct.unpack_from(">H", data, off)
                off += 2
                utf8[i] = data[off : off + ln]
                off += ln
            elif tag in (5, 6):  # Long / Double occupy TWO cp slots
                off += 8
                i += 1
            elif tag == 15:  # MethodHandle
                off += 3
            elif tag in (7, 8, 16, 19, 20):  # Class/String/MethodType/Module/Package
                off += 2
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):  # Int/Float/refs/NameAndType/Dynamic
                off += 4
            else:
                return False
            i += 1
        off += 6  # access_flags, this_class, super_class
        (ic,) = struct.unpack_from(">H", data, off)
        off += 2 + ic * 2  # interfaces
        for _section in range(2):  # fields, then methods share the [count][entries...] shape
            (count,) = struct.unpack_from(">H", data, off)
            off += 2
            for _ in range(count):
                (acc,) = struct.unpack_from(">H", data, off)
                (ni,) = struct.unpack_from(">H", data, off + 2)
                (di,) = struct.unpack_from(">H", data, off + 4)
                off += 6
                (ac,) = struct.unpack_from(">H", data, off)
                off += 2
                for _a in range(ac):
                    (al,) = struct.unpack_from(">I", data, off + 2)
                    off += 6 + al
                if (
                    _section == 1
                    and (acc & 0x0009) == 0x0009  # ACC_PUBLIC | ACC_STATIC
                    and utf8.get(ni) == b"main"
                    and utf8.get(di) == b"([Ljava/lang/String;)V"
                ):
                    return True
        return False
    except (struct.error, IndexError):
        return False


def _jar_main_classes(zf: zipfile.ZipFile) -> list[str]:
    """Dotted names of every class in ``zf`` declaring a runnable ``main(String[])`` (bounded)."""
    out: list[str] = []
    for name in zf.namelist():
        if not name.endswith(".class") or name.count("/") > 12:
            continue
        try:
            if _class_declares_main(zf.read(name)):
                out.append(name[: -len(".class")].replace("/", "."))
        except (OSError, zipfile.BadZipFile):
            continue
        if len(out) >= 32:
            break
    return out


def _manifest_main_class(manifest: str) -> str | None:
    """Parse ``Main-Class:`` from a JAR manifest, honouring 72-byte continuation lines."""
    logical: list[str] = []
    for line in manifest.splitlines():
        if line.startswith(" ") and logical:
            logical[-1] += line[1:]  # continuation
        else:
            logical.append(line)
    for line in logical:
        if line.lower().startswith("main-class:"):
            value = line.split(":", 1)[1].strip()
            if value:
                return value
    return None


def _from_package_json(root: Path) -> EntryPoint | None:
    """``package.json`` ``main`` field (Node / Electron)."""
    pkg = _find_one(root, "package.json")
    if pkg is None:
        return None
    try:
        data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    main = data.get("main")
    if not isinstance(main, str) or not main.strip():
        return None
    base = pkg.parent
    main_path = (base / main).resolve()
    rel = _rel(root, main_path) if main_path.exists() else f"{_rel(root, base)}/{main}".lstrip("/")
    return EntryPoint(
        path=rel,
        kind="node-package",
        authority=Authority.DETERMINISTIC,
        evidence=f"package.json main={main!r}",
        confidence=Confidence.HIGH,
    )


def _from_desktop(root: Path) -> EntryPoint | None:
    """``.desktop`` ``Exec=`` launcher (Linux)."""
    for cand in _files(root, lambda f: f.suffix.lower() == ".desktop"):
        parser = configparser.ConfigParser(strict=False, interpolation=None)
        try:
            parser.read_string(cand.read_text(encoding="utf-8", errors="replace"))
        except (configparser.Error, OSError):
            continue
        for section in parser.sections():
            if parser.has_option(section, "Exec"):
                raw = parser.get(section, "Exec").strip()
                if not raw:
                    continue
                # Drop field codes (%f %u …) and CLI args; keep the program token.
                program = raw.split()[0]
                return EntryPoint(
                    path=program,
                    kind="desktop-exec",
                    authority=Authority.DETERMINISTIC,
                    evidence=f".desktop [{section}] Exec={raw}",
                    confidence=Confidence.HIGH,
                )
    return None


def _from_dvd_video(root: Path) -> EntryPoint | None:
    """``VIDEO_TS/VIDEO_TS.IFO`` — the DVD-Video Video Manager (navigation root).

    A DVD-Video work has no PE/manifest — its "entry point" is the VMG IFO the player's
    navigation VM boots from (first-play PGC → menus/titles). The ``DVDVIDEO-VMG`` magic is as
    definitive as a PE header: deterministic + authoritative. The ``dvd_ifo`` static tool then
    decodes the navigation program itself.
    """
    ifo = _find_one(root, "VIDEO_TS.IFO")
    if ifo is None:
        return None
    try:
        with ifo.open("rb") as fh:
            magic = fh.read(12)
    except OSError:
        return None
    if magic != b"DVDVIDEO-VMG":
        return None
    return EntryPoint(
        path=_rel(root, ifo),
        kind="dvd-video",
        authority=Authority.DETERMINISTIC,
        evidence="VIDEO_TS.IFO with DVDVIDEO-VMG magic — DVD-Video Video Manager (navigation root)",
        confidence=Confidence.HIGH,
    )


def _from_mac_app(root: Path) -> EntryPoint | None:
    """A classic-Mac APPLICATION (or HyperCard stack) resolved from its resource fork.

    A Mac work has no PE/ELF/JAR header — its "entry point" is the application file whose resource
    fork carries a ``type APPL`` (a HyperCard stack is ``STAK``/creator ``WILD``). After ``unar``,
    the fork lands as an AppleDouble ``._name`` sidecar or a ``name.rsrc`` companion (Linux has no
    HFS), so we parse those carriers (via ``mac_resource.carrier_verdict`` — one parser, no dup) and
    point the entry at the DATA-FORK file the launcher actually runs. Deterministic + authoritative:
    a resource-fork type code is as definitive as a PE header for what this work is.
    """
    from autopsy.static.tools.mac_resource import carrier_verdict

    # Only the fork carriers unar/MacBinary produce — cheap to scan, avoids _analyze-ing every file.
    carriers = _files(
        root, lambda f: f.suffix.lower() in (".rsrc", ".bin") or f.name.startswith("._")
    )
    for carrier in carriers:
        verdict = carrier_verdict(str(carrier))
        if not verdict or verdict.get("kind") not in ("application", "hypercard"):
            continue
        # Map the carrier back to the DATA-FORK file the Mac OS launches.
        if carrier.name.startswith("._"):
            data_fork = carrier.with_name(carrier.name[2:])  # AppleDouble ._foo -> foo
        elif carrier.suffix.lower() == ".rsrc":
            data_fork = carrier.with_suffix("")  # foo.rsrc -> foo
        else:
            data_fork = carrier  # AppleSingle / MacBinary hold both forks in one file
        launch = data_fork if data_fork.is_file() else carrier
        kind = "hypercard-stack" if verdict["kind"] == "hypercard" else "classic-mac-app"
        arch = verdict.get("arch", "unknown")
        return EntryPoint(
            path=_rel(root, launch),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=(
                f"classic-Mac resource fork ({carrier.name}): type={verdict.get('type_code')}, "
                f"creator={verdict.get('creator_code')}, arch={arch}"
            ),
            confidence=Confidence.HIGH,
        )
    return None


def _has_web_host(root: Path) -> bool:
    """Whether the bundle is WEB-FRONTED — a shallow ``index.*`` HTML or an HTML frameset. In such a
    work the Flash/Director movies are EMBEDDED ASSETS of a page, not the entry; the HTML is the entry
    (``_from_web_index`` resolves it). Without this, a bundled ``.swf`` audio/asset (e.g. a Flash net-art work's
    a bundled ``.swf``, one of several Flash sound files) wrongly wins over ``index.html`` — stranding the whole
    frameset→JS→plugin graph as orphans because reachability roots at an asset that references nothing.
    """
    for f in _files(root, lambda p: p.suffix.lower() in (".html", ".htm", ".xhtml")):
        if f.stem.lower() == "index":
            return True
        try:
            if "<frameset" in f.read_text(encoding="utf-8", errors="replace")[:8000].lower():
                return True
        except OSError:
            continue
    return False


def _from_director_flash(root: Path) -> EntryPoint | None:
    """A Director movie/cast or a Flash movie as the entry (magic-confirmed) — for a bare-movie work
    with no projector ``.exe``/``.app`` (those are caught earlier by _from_pe/_from_mac_app) AND no web
    page hosting it (a web-fronted work embeds the movie as an asset — the HTML is the entry)."""
    if _has_web_host(root):
        return None  # web-fronted: the movie is an embedded asset, defer to _from_web_index
    cands = _files(root, lambda f: f.suffix.lower() in _DIRECTOR_EXTS or f.suffix.lower() == ".swf")
    for f in cands:
        try:
            head = f.open("rb").read(4)
        except OSError:
            continue
        ext = f.suffix.lower()
        if ext == ".swf" or head[:3] in _FLASH_MAGIC:
            kind, rt = "flash-movie", "Flash"
        elif ext in _DIRECTOR_EXTS or head in _DIRECTOR_MAGIC:
            kind, rt = "director-movie", "Director"
        else:
            continue
        return EntryPoint(
            path=_rel(root, f),
            kind=kind,
            authority=Authority.DETERMINISTIC,
            evidence=f"{rt} content file ({f.name}); no projector .exe/.app wraps it",
            confidence=Confidence.HIGH,
        )
    return None


#: Console / handheld ROM images — a bare ROM IS the work (an emulator hosts it).
_CONSOLE_ROMS: dict[str, str] = {
    ".nes": "NES / Famicom",
    ".fds": "Famicom Disk System",
    ".unf": "NES (UNIF)",
    ".sfc": "Super Famicom / SNES",
    ".smc": "SNES",
    ".gb": "Game Boy",
    ".gbc": "Game Boy Color",
    ".gba": "Game Boy Advance",
    ".md": "Sega Mega Drive / Genesis",
    ".gen": "Sega Genesis",
    ".sms": "Sega Master System",
    ".z64": "Nintendo 64",
    ".n64": "Nintendo 64",
    ".v64": "Nintendo 64",
    ".pce": "PC Engine / TurboGrafx-16",
    ".a26": "Atari 2600",
    ".nds": "Nintendo DS",
}


def _from_console_rom(root: Path) -> EntryPoint | None:
    """A bare console/handheld ROM image IS the work — an emulator hosts it — when no launcher
    ``.exe``/``.app`` (caught earlier by _from_pe/_from_mac_app) and no web page wraps it. NES is
    magic-confirmed (``NES\\x1a``); the other systems are resolved by extension."""
    if _has_web_host(root):
        return None
    for f in _files(root, lambda p: p.suffix.lower() in _CONSOLE_ROMS):
        ext = f.suffix.lower()
        conf = Confidence.MEDIUM
        try:
            if f.open("rb").read(4) == b"NES\x1a":
                conf = Confidence.HIGH
        except OSError:
            pass
        return EntryPoint(
            path=_rel(root, f),
            kind="console-rom",
            authority=Authority.DETERMINISTIC,
            evidence=f"{_CONSOLE_ROMS[ext]} ROM image ({f.name}); emulator-hosted, no launcher wraps it",
            confidence=conf,
        )
    return None


#: Interpreted-script languages — a bare script IS the work (an interpreter runs it). Common in the
#: runme.org / net.art corpus (a Perl forkbomb, a shell piece). package.json/.desktop/PE ran earlier.
_INTERP_SCRIPTS: dict[str, str] = {
    ".pl": "Perl",
    ".pm": "Perl",
    ".py": "Python",
    ".rb": "Ruby",
    ".sh": "shell",
    ".bash": "shell",
    ".tcl": "Tcl",
    ".lua": "Lua",
    ".php": "PHP",
    ".cgi": "CGI script",
    ".awk": "AWK",
    ".ps1": "PowerShell",
}
#: A root-level script with one of these stems is the launcher when several scripts sit side by side.
_LAUNCHER_STEMS: frozenset[str] = frozenset({"main", "run", "start", "index", "app", "__main__"})


def _from_interpreted_script(root: Path) -> EntryPoint | None:
    """A bare interpreted script IS the work — an interpreter runs it — when no compiled launcher
    (PE/ELF/.app/.jar caught earlier) and no web page wraps it. A ``#!`` shebang confirms it (HIGH);
    among several, a shebanged / launcher-named / root-level script wins."""
    if _has_web_host(root):
        return None  # web-fronted: the script is a backend, the HTML page is the entry
    cands = _files(root, lambda p: p.suffix.lower() in _INTERP_SCRIPTS)
    if not cands:
        return None

    def _shebang(f: Path) -> bool:
        try:
            return f.open("rb").read(2) == b"#!"
        except OSError:
            return False

    def _rank(f: Path) -> tuple[int, int, int]:
        # Prefer: has-shebang, launcher-named stem, shallower path (fewer separators).
        rel = _rel(root, f)
        return (_shebang(f), f.stem.lower() in _LAUNCHER_STEMS, -rel.count("/"))

    best = max(cands, key=_rank)
    lang = _INTERP_SCRIPTS[best.suffix.lower()]
    return EntryPoint(
        path=_rel(root, best),
        kind="interpreted-script",
        authority=Authority.DETERMINISTIC,
        evidence=f"{lang} script ({best.name}){'; #! shebang' if _shebang(best) else ''}; "
        "interpreter-hosted, no compiled launcher or web page wraps it",
        confidence=Confidence.HIGH if _shebang(best) else Confidence.MEDIUM,
    )


def _from_browser_extension(root: Path) -> EntryPoint | None:
    """A browser extension: an ``.xpi``/``.crx`` package, or an unpacked ``manifest.json``
    (WebExtension) / ``install.rdf`` (legacy XUL). package.json ran earlier, so a bare
    ``manifest.json`` here is an extension manifest, not npm."""
    for ext in (".xpi", ".crx"):
        f = next(iter(_files(root, lambda p, e=ext: p.suffix.lower() == e)), None)
        if f is not None:
            return EntryPoint(
                path=_rel(root, f),
                kind="browser-extension",
                authority=Authority.DETERMINISTIC,
                evidence=f"browser-extension package {f.name}",
                confidence=Confidence.HIGH,
            )
    for name in ("manifest.json", "install.rdf"):
        f = _find_one(root, name)
        if f is None:
            continue
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")[:8000]
        except OSError:
            continue
        if any(
            k in txt for k in ("manifest_version", "browser_specific_settings", "targetApplication")
        ):
            return EntryPoint(
                path=_rel(root, f),
                kind="browser-extension",
                authority=Authority.DETERMINISTIC,
                evidence=f"extension manifest {f.name}",
                confidence=Confidence.HIGH,
            )
    return None


def _from_web_index(root: Path) -> EntryPoint | None:
    """A web work: the shallowest ``index.*`` (else any) HTML — the applet/object host or the page
    a period browser opens. MEDIUM: which HTML is 'the' entry is a judgement, not a header fact."""
    htmls = sorted(
        _files(root, lambda f: f.suffix.lower() in (".html", ".htm", ".xhtml")),
        key=lambda f: (
            len(f.relative_to(root).parts),
            0 if f.stem.lower() == "index" else 1,
            f.as_posix().lower(),
        ),
    )
    if not htmls:
        return None
    f = htmls[0]
    try:
        low = f.read_text(encoding="utf-8", errors="replace")[:8000].lower()
    except OSError:
        low = ""
    kind = "web-applet-host" if "<applet" in low else "web-page"
    return EntryPoint(
        path=_rel(root, f),
        kind=kind,
        authority=Authority.DETERMINISTIC,
        evidence=f"top-level HTML entry ({f.name})",
        confidence=Confidence.MEDIUM,
    )


def _fallback_largest_executable(root: Path) -> EntryPoint | None:
    """Last resort: the top-level / largest executable — a HEURISTIC GUESS, not authoritative.

    Stamped ``Authority.LLM_FALLBACK`` so the LLM is genuinely eligible to override it (the
    deterministic-owns rule only protects header/manifest results, never this guess).
    """
    execs: list[Path] = []
    for f in _files(root):
        try:
            executable_bit = bool(f.stat().st_mode & 0o111)
        except OSError:
            executable_bit = False
        if f.suffix.lower() == ".jar" and _is_library_jar(f):
            continue  # a self-declared library is never the entry, even as a last-resort guess
        if f.suffix.lower() in _EXEC_EXTS or executable_bit:
            execs.append(f)
    if not execs:
        return None
    # Prefer the shallowest, then the largest, as the most-likely launcher.
    best = sorted(
        execs,
        key=lambda f: (len(f.relative_to(root).parts), -f.stat().st_size, f.as_posix().lower()),
    )[0]
    return EntryPoint(
        path=_rel(root, best),
        kind="executable-guess",
        authority=Authority.LLM_FALLBACK,
        evidence=(
            f"no manifest/header found; heuristic top-level/largest executable "
            f"({best.stat().st_size} bytes) — LLM may override"
        ),
        confidence=Confidence.LOW,
    )


#: Deterministic resolvers, in precedence order (DESIGN §4 entry_point row).
_RESOLVERS = (
    _from_autorun_inf,
    _from_dvd_video,
    _from_pe,
    _from_elf,
    _from_jar,
    _from_package_json,
    _from_desktop,
    _from_mac_app,
    _from_director_flash,
    _from_console_rom,
    _from_browser_extension,
    _from_web_index,
    _from_interpreted_script,
)


def _opaque_exclude_roots(context: IntakeReport, root: Path) -> tuple[str, ...]:
    """The opaque dependency subtree roots the entry-point search must skip. Prefer the scoping
    phase's RESOLVED set (``context.opaque_subtrees``); before that phase runs (this tool is
    static-1, ahead of the scoping specialist), fall back to the deterministic auto detection so a
    bundled runtime is excluded up front — the fix for electing a demo applet inside a JRE."""
    resolved = tuple(r.root for r in getattr(context, "opaque_subtrees", None) or () if r.opaque)
    if resolved:
        return resolved
    from autopsy.domain.scoping import detect_opaque_subtrees

    members = [
        rel for f in root.rglob("*") if f.is_file() and not is_cruft_member(rel := _rel(root, f))
    ]
    return tuple(s.root for s in detect_opaque_subtrees(members) if s.auto)


@register_tool(
    name="entry_point",
    phases=(1,),
    description="Authoritative deterministic entry-point resolver (header/manifest parse).",
)
def entry_point(target: str, context: IntakeReport) -> list[Finding]:
    """Resolve THE entry point from machine-readable sources, in precedence order (DESIGN §3).

    Emits exactly one ``entry-point`` ``Finding`` whose ``detail['entry_point']`` is the resolved
    :class:`~autopsy.domain.model.EntryPoint` (serialized), ready for the domain to fold into
    ``IntakeReport.entry_point``. Returns ``[]`` only when the workspace holds nothing launchable.

    WHOLE-BUNDLE resolver — resolves ONCE, from the bundle root. The phase-1 dispatcher (no
    ``handles_ext``) also invokes this on every unpacked MEMBER; a per-member call would resolve from
    that member's local dir, where a lib jar is seen WITHOUT its ``lib/`` ancestor (so it self-nominates
    a runnable Main-Class) and the ``bin/`` launcher is invisible. Skip those: only the bundle/archive
    target — which sits OUTSIDE any ``*.unpacked`` tree — resolves. The root pass ``rglob``s the whole
    tree, so nested members are still covered.
    """
    if any(part.endswith(".unpacked") for part in Path(target).parts):
        return []
    root = _workspace_root(target)
    if not root.exists():
        return []

    token = _EXCLUDE_ROOTS.set(_opaque_exclude_roots(context, root))
    try:
        ep: EntryPoint | None = None
        for resolver in _RESOLVERS:
            ep = resolver(root)
            if ep is not None:
                break
        if ep is None:
            ep = _fallback_largest_executable(root)
    finally:
        _EXCLUDE_ROOTS.reset(token)
    if ep is None:
        return []

    return [
        Finding(
            kind="entry-point",
            layer=Layer.GUEST,
            summary=f"entry point = {ep.path} ({ep.kind}, {ep.authority})",
            detail={
                "entry_point": ep.model_dump(),
                "path": ep.path,
                "kind": ep.kind,
                "authority": ep.authority.value,
            },
            evidence=ep.evidence,
            source_tool=_TOOL,
            confidence=ep.confidence,
            target_path=ep.path,
        )
    ]
